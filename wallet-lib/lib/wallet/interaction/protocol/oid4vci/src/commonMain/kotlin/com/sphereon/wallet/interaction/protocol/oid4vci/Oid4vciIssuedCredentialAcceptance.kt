/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.cbor.tDateToEpochSeconds
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.hasWellFormedPublicJwkMaterial
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.crypto.dataintegrity.resolution.VerificationMethodResolutionPolicy
import com.sphereon.crypto.jose.jws.JwsUtils
import com.sphereon.crypto.jose.jws.JwsCompact
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommand
import com.sphereon.crypto.resolution.extern.ExternalIdentifierX5cOpts
import com.sphereon.data.store.party.model.IdentityRole
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.mdoc.data.device.IssuerSignedCborCodec
import com.sphereon.mdoc.data.device.IssuerSignedCborCodecImpl
import com.sphereon.mdoc.data.mso.MobileSecurityObject
import com.sphereon.mdoc.data.mso.MobileSecurityObjectCborCodec
import com.sphereon.mdoc.data.mso.MobileSecurityObjectCborCodecImpl
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.openid.oid4vc.common.vcdm.VcdmClassifier
import com.sphereon.openid.oid4vc.common.vcdm.VcdmDocumentKind
import com.sphereon.openid.oid4vc.common.vcdm.VcdmClassification
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vc.common.vcdm.VcdmVersion
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerificationArgs
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerifier
import com.sphereon.openid.oid4vp.verifier.AuthenticatedDataIntegrityProof
import com.sphereon.sdjwt.SdJwt
import com.sphereon.sdjwt.SdJwtCodec
import com.sphereon.sdjwt.vc.IssuerMetadataResolutionError
import com.sphereon.sdjwt.vc.IssuerMetadataResolutionResult
import com.sphereon.sdjwt.vc.IssuerMetadataResolver
import com.sphereon.sdjwt.vc.SdJwtVcClaims
import com.sphereon.sdjwt.vc.SdJwtVcVerificationOpts
import com.sphereon.sdjwt.vc.VerifySdJwtVcArgs
import com.sphereon.sdjwt.vc.command.VerifySdJwtVcCommand
import com.sphereon.wallet.WalletIdentityResolver
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResult
import com.sphereon.wallet.interaction.admitForIssuer
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialSubjectExtractor
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.CredentialValidityWindow
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.IssuanceDiagnostic
import com.sphereon.wallet.credential.IssuanceDiagnosticCode
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlin.time.Instant

private val acceptanceIssuerSignedCborCodec: IssuerSignedCborCodec = IssuerSignedCborCodecImpl()
private val acceptanceMobileSecurityObjectCborCodec: MobileSecurityObjectCborCodec = MobileSecurityObjectCborCodecImpl()
private val acceptanceCoseSign1CborCodec: CoseSign1CborCodec = CoseSign1CborCodecImpl()

private fun admittedIssuerVerificationMethodPolicy(
    authentication: WalletIssuerAuthenticationResult,
    expectedIssuer: String,
): VerificationMethodResolutionPolicy? {
    val rawKeys = authentication.trustedJwks["keys"] as? JsonArray ?: return null
    val explicitIssuerPublicKeys = authentication.credentialIssuerPublicKeys
    if (rawKeys.isEmpty() && explicitIssuerPublicKeys.isNullOrEmpty()) return null
    val rawJwks = rawKeys.map { it as? JsonObject ?: return null }
    // Validate the original JSON before `admitForIssuer` normalizes it, so unknown private JWK
    // members such as `oth` cannot be silently discarded by typed JWK parsing.
    if (rawJwks.any { !hasWellFormedPublicJwkMaterial(it) }) return null
    val admitted = authentication.admitForIssuer(expectedIssuer) ?: return null

    if (expectedIssuer.startsWith("did:", ignoreCase = true)) {
        // DID resolution carries authoritative controller and assertionMethod relationships.
        // This admission does not rewrite that DID document or turn a DID method into an HTTPS one.
        return VerificationMethodResolutionPolicy.empty()
    }

    val admittedKeys = admitted.credentialIssuerPublicKeys ?: (admitted.trustedJwks["keys"] as? JsonArray)?.map { value ->
        val jwkObject = value as? JsonObject ?: return null
        runCatching { Jwk.fromJsonObject(jwkObject) }.getOrNull() ?: return null
    } ?: return null
    if (admittedKeys.isEmpty()) return null
    return runCatching {
        VerificationMethodResolutionPolicy.fromAdmittedIssuerCidDocument(
            controllerUrl = expectedIssuer,
            admittedPublicKeys = admittedKeys,
        )
    }.getOrNull()
}

/**
 * Receive-time verification must stay hermetic with respect to the issuer: signature,
 * disclosure-integrity, and typ/vct checks all work from the credential itself, while the
 * best-effort `/.well-known/jwt-vc-issuer` metadata fetch is an OUTBOUND trust lookup that
 * belongs to the flow's trust-review stage (which has already run by the time the receiver
 * stores). The OIDF conformance suite enforces this: an issuance test is interrupted with
 * "unexpected HTTP call to .well-known/jwt-vc-issuer" if the wallet phones back mid-issuance.
 */
private object ReceiveTimeNoFetchIssuerMetadataResolver : IssuerMetadataResolver {
    override suspend fun resolve(issuer: String): IssuerMetadataResolutionResult =
        IssuerMetadataResolutionResult.Failure(
            IssuerMetadataResolutionError.NetworkError(
                message = "Issuer metadata resolution is deliberately skipped during receive-time acceptance",
            ),
        )

    override fun supports(issuer: String): Boolean = true
}

/**
 * Storage-side acceptance checks the OID4VCI interaction-engine receiver runs on newly issued
 * credential instances before they are persisted, before `putCredential`.
 *
 * Three storage-side value-adds live here as a focused, independently testable collaborator
 * (rather than inlined into the receiver) so the receiver's `receiveCredentialResponse` stays
 * readable:
 *  1. VERIFY: issuer-signature verification of newly issued SD-JWT VC instances ([verify]).
 *  2. RECONCILE: actual (payload-derived) credential type-ref derivation, kept canonical on the
 *     record, reconciled against the issuer-metadata-derived expected refs with a mismatch
 *     diagnostic when they differ ([actualTypeRefs] / [diagnostics]).
 *  3. SUBJECTS: credential-subject extraction + identity resolution for newly created records
 *     ([resolveSubjects]).
 */
/** Metadata identity read only from a successfully verified SD-JWT instance. */
data class VerifiedSdJwtMetadataIdentity(val instanceId: String, val vct: String, val integrity: String?)
/** Per-instance Data Integrity evidence; never unioned across credentials in the same response. */
data class VerifiedLdpVcDataIntegrityIdentity(
    val instanceId: String,
    val credentialIssuer: String,
    val authenticatedProofs: List<AuthenticatedDataIntegrityProof>,
)

data class IssuedCredentialAcceptanceResult(
    val verifiedSdJwtMetadata: List<VerifiedSdJwtMetadataIdentity> = emptyList(),
    val verifiedLdpVcDataIntegrity: List<VerifiedLdpVcDataIntegrityIdentity> = emptyList(),
)

class Oid4vciIssuedCredentialAcceptance(
    private val verifySdJwtVcCommand: VerifySdJwtVcCommand,
    private val verifyJwsCommand: VerifyJwsCommand? = null,
    private val subjectExtractor: CredentialSubjectExtractor,
    private val identityResolvers: Set<WalletIdentityResolver>,
    /** Peer-aware DI verification seam; absent means ldp_vc receipt fails closed. */
    private val vcdmDataIntegrityVerifier: VcdmDataIntegrityVerifier? = null,
    /** Verifies the issuer COSE_Sign1 of a `vc+cose` credential; absent means vc+cose receipt fails closed. */
    private val coseCryptoService: CoseCryptoService? = null,
    /** Decodes a `vc+cose` credential (base64url COSE_Sign1 bytes). */
    private val coseSign1CborCodec: CoseSign1CborCodec = acceptanceCoseSign1CborCodec,
    /**
     * Resolves `/.well-known/jwt-vc-issuer` (IETF SD-JWT-VC §5.3) ONLY when the issuer is already
     * admitted by an active Trusted List / LOTL (`trustedX509Anchors` SAN match) and the issued
     * SD-JWT-VC carries `kid` or `jwk` rather than `x5c`.
     */
    private val trustedListIssuerMetadataResolver: IssuerMetadataResolver? = null,
) {
    constructor(
        verifySdJwtVcCommand: VerifySdJwtVcCommand,
        verifyJwsCommand: VerifyJwsCommand? = null,
        subjectExtractor: CredentialSubjectExtractor,
        identityResolver: WalletIdentityResolver,
        vcdmDataIntegrityVerifier: VcdmDataIntegrityVerifier? = null,
        coseCryptoService: CoseCryptoService? = null,
        coseSign1CborCodec: CoseSign1CborCodec = acceptanceCoseSign1CborCodec,
        trustedListIssuerMetadataResolver: IssuerMetadataResolver? = null,
    ) : this(
        verifySdJwtVcCommand = verifySdJwtVcCommand,
        verifyJwsCommand = verifyJwsCommand,
        subjectExtractor = subjectExtractor,
        identityResolvers = setOf(identityResolver),
        vcdmDataIntegrityVerifier = vcdmDataIntegrityVerifier,
        coseCryptoService = coseCryptoService,
        coseSign1CborCodec = coseSign1CborCodec,
        trustedListIssuerMetadataResolver = trustedListIssuerMetadataResolver,
    )
    /**
     * VERIFY: for SD-JWT VC formats, runs [VerifySdJwtVcCommand] per instance; a failed
     * verification rejects the whole store operation. Non-SD-JWT formats are not gated.
     */
    suspend fun verify(
        credentialConfigurationId: String,
        credentialFormat: CredentialFormat,
        instances: List<CredentialInstance>,
        issuerAuthentication: WalletIssuerAuthenticationResult? = null,
        expectedIssuer: String? = null,
    ): IdkResult<IssuedCredentialAcceptanceResult, IdkError> {
        if (credentialFormat == CredentialFormat.VC_COSE) {
            return verifyVcCose(credentialConfigurationId, instances, issuerAuthentication, expectedIssuer)
        }
        if (credentialFormat == CredentialFormat.W3C_VC_SD_JWT) {
            return verifyVcSdJwt(credentialConfigurationId, instances, issuerAuthentication, expectedIssuer)
        }
        if (credentialFormat.isDataIntegrity) {
            val ldp = verifyLdpVc(
                credentialConfigurationId = credentialConfigurationId,
                credentialFormat = credentialFormat,
                instances = instances,
                issuerAuthentication = issuerAuthentication,
                expectedIssuer = expectedIssuer,
            )
            return if (ldp.isErr) Err(ldp.error) else Ok(IssuedCredentialAcceptanceResult(verifiedLdpVcDataIntegrity = ldp.value))
        }
        if (credentialFormat.isCompactVcdmJwt()) {
            val suppliedAuthentication = issuerAuthentication ?: return verificationFailure(
                credentialConfigurationId,
                IssuedCredentialVerificationReason.ISSUER_KEYS_MISSING, "issuer authentication keys are unavailable",
            )
            val authentication = suppliedAuthentication.admitForIssuer(suppliedAuthentication.issuer)
                ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_REFUSED, "issuer authentication admission failed")
            if (expectedIssuer != null && authentication.issuer != expectedIssuer) {
                return verificationFailure(
                    credentialConfigurationId,
                    IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_MISMATCH, "resolved issuer authentication is not bound to the credential issuer",
                )
            }
            val verifier = verifyJwsCommand ?: return verificationFailure(
                credentialConfigurationId,
                IssuedCredentialVerificationReason.JWS_COMMAND_MISSING, "JWS verification command is unavailable",
            )
            for (instance in instances) {
                val raw = instance.requireRaw()
                val classification = acceptedVcdmCredential(credentialFormat, raw)
                    ?: return jwtFormatVersionMismatch(credentialFormat, raw)?.let { mismatch ->
                        verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.FORMAT_VERSION_MISMATCH, mismatch)
                    } ?: verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.CREDENTIAL_PROFILE_MISMATCH, "credential does not match its VCDM profile")
                val verifyResult = verifier.execute(
                    VerifyJwsArgs(
                        jws = JwsCompact(raw),
                        trustedJwks = authentication.trustedJwks,
                    ),
                )
                if (verifyResult.isErr) {
                    return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.JWS_COMMAND_FAILED,
                        "issuer JWS verification failed", verifyResult.error)
                }
                val verified = verifyResult.value
                val refusal = when {
                    !verified.isValid -> IssuedCredentialVerificationReason.JWS_INVALID
                    !verified.trustEstablished -> IssuedCredentialVerificationReason.JWS_UNTRUSTED
                    verified.cryptoVerified != true -> IssuedCredentialVerificationReason.JWS_CRYPTO_UNVERIFIED
                    else -> null
                }
                if (refusal != null) {
                    return verificationFailure(credentialConfigurationId, refusal, "issuer JWS verification failed")
                }
                val verifiedPayload = verifyResult.value.parsedPayload
                val verifiedDocument = if (classification.document.version.value == "1.1") {
                    verifiedPayload["vc"] as? JsonObject
                } else {
                    verifiedPayload
                }
                val credentialIssuer = verifiedDocument?.get("issuer")?.issuerIdentifier()
                val jwtIssuer = verifiedPayload["iss"]?.stringValue()
                if (credentialIssuer == null || credentialIssuer != authentication.credentialIssuer ||
                    (jwtIssuer != null && jwtIssuer != authentication.credentialIssuer)
                ) {
                    return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.CREDENTIAL_ISSUER_MISMATCH, "credential issuer does not match resolved issuer authentication")
                }
            }
            return Ok(IssuedCredentialAcceptanceResult())
        }
        if (!credentialFormat.isSdJwt) return Ok(IssuedCredentialAcceptanceResult())
        val verifiedMetadata = mutableListOf<VerifiedSdJwtMetadataIdentity>()
        // The issuer signature verifies only against the admitted issuer keys and credential issuer.
        val suppliedAuthentication = issuerAuthentication ?: return verificationFailure(
            credentialConfigurationId,
            IssuedCredentialVerificationReason.ISSUER_KEYS_MISSING, "issuer authentication keys are unavailable",
        )
        val authentication = suppliedAuthentication.admitForIssuer(suppliedAuthentication.issuer)
            ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_REFUSED, "issuer authentication admission failed")
        if (expectedIssuer != null && authentication.issuer != expectedIssuer) {
            return verificationFailure(
                credentialConfigurationId,
                IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_MISMATCH, "resolved issuer authentication is not bound to the credential issuer",
            )
        }
        var resolvedTrustedListJwks: JsonObject? = null
        var attemptedTrustedListJwks = false
        for (instance in instances) {
            val raw = instance.requireRaw()
            val x5cHeader = extractJwsHeaderX5c(raw)
            val x509Anchors = authentication.trustedX509Anchors
            val useX5cVerification = !x5cHeader.isNullOrEmpty() && !x509Anchors.isNullOrEmpty()
            if (useX5cVerification) {
                val leafMatch = verifyLeafX509IssuerBinding(
                    leafCertBase64 = x5cHeader!!.first(),
                    expectedIssuer = authentication.credentialIssuer,
                    trustedAnchors = x509Anchors!!,
                )
                if (!leafMatch) {
                    return verificationFailure(
                        credentialConfigurationId,
                        IssuedCredentialVerificationReason.CREDENTIAL_ISSUER_MISMATCH,
                        "SD-JWT VC x5c leaf certificate SAN does not match the credential issuer",
                    )
                }
            }
            val effectiveTrustedJwks =
                when {
                    useX5cVerification -> null
                    authentication.trustedJwks.hasJwksKeys() -> authentication.trustedJwks
                    trustedListIssuerMetadataResolver != null &&
                        trustedListMatchesIssuer(x509Anchors, authentication.credentialIssuer) -> {
                        if (!attemptedTrustedListJwks) {
                            attemptedTrustedListJwks = true
                            resolvedTrustedListJwks = resolveTrustedListIssuerSigningJwks(
                                resolver = trustedListIssuerMetadataResolver,
                                issuer = authentication.credentialIssuer,
                            )
                        }
                        resolvedTrustedListJwks ?: authentication.trustedJwks
                    }
                    else -> authentication.trustedJwks
                }
            val verifyResult =
                verifySdJwtVcCommand.execute(
                    VerifySdJwtVcArgs(
                        sdJwt = raw,
                        opts =
                            SdJwtVcVerificationOpts(
                                validateTypeMetadata = false,
                                validateStatus = false,
                                issuerMetadataResolver = ReceiveTimeNoFetchIssuerMetadataResolver,
                                identifier = if (useX5cVerification) {
                                    ExternalIdentifierX5cOpts(
                                        identifier = x5cHeader!!,
                                        verify = true,
                                        trustAnchors = x509Anchors!!,
                                    )
                                } else {
                                    null
                                },
                                trustedJwks = effectiveTrustedJwks,
                                expectedIssuer = authentication.credentialIssuer,
                            ),
                    ),
                )
            if (verifyResult.isErr) {
                return Err(
                    IssuedCredentialVerificationError(
                        reason = IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED,
                        credentialConfigurationId = credentialConfigurationId,
                        description = "issuer-signature verification failed: ${verifyResult.error.message.defaultMessage}",
                        providerError = verifyResult.error,
                    ),
                )
            }
            val verified = verifyResult.value
            val signedPayload = verified.sdJwt.payload.undisclosedPayload
            val signedVct = SdJwtVcClaims.vct(signedPayload)
            if (signedVct != null && signedVct == verified.vct) {
                // A missing or malformed pin is deliberately represented as unavailable.
                val pin = SdJwtVcClaims.vctIntegrity(signedPayload).getOrNull()
                verifiedMetadata += VerifiedSdJwtMetadataIdentity(instance.id, signedVct, pin)
            }
        }
        return Ok(IssuedCredentialAcceptanceResult(verifiedMetadata))
    }

    /**
     * `vc+sd-jwt` (W3C VC-JOSE-COSE section 3.2.1): the issuer-signed JWT is verified against the admitted issuer keys exactly
     * as for `vc+jwt`, every presented disclosure must match a digest of the signed payload, and the reconstructed document
     * must be a VCDM 2.0 credential issued by the admitted issuer. This is not IETF SD-JWT VC, so no `vct`, type metadata or
     * issuer-metadata lookup is involved.
     */
    private suspend fun verifyVcSdJwt(
        credentialConfigurationId: String,
        instances: List<CredentialInstance>,
        issuerAuthentication: WalletIssuerAuthenticationResult?,
        expectedIssuer: String?,
    ): IdkResult<IssuedCredentialAcceptanceResult, IdkError> {
        val suppliedAuthentication = issuerAuthentication ?: return verificationFailure(
            credentialConfigurationId,
            IssuedCredentialVerificationReason.ISSUER_KEYS_MISSING, "issuer authentication keys are unavailable",
        )
        val authentication = suppliedAuthentication.admitForIssuer(suppliedAuthentication.issuer)
            ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_REFUSED, "issuer authentication admission failed")
        if (expectedIssuer != null && authentication.issuer != expectedIssuer) {
            return verificationFailure(
                credentialConfigurationId,
                IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_MISMATCH, "resolved issuer authentication is not bound to the credential issuer",
            )
        }
        val verifier = verifyJwsCommand ?: return verificationFailure(
            credentialConfigurationId,
            IssuedCredentialVerificationReason.JWS_COMMAND_MISSING, "JWS verification command is unavailable",
        )
        for (instance in instances) {
            val parsed =
                when (val parse = parseVcSdJwt(instance.requireRaw())) {
                    is VcSdJwtParse.Refused -> return verificationFailure(credentialConfigurationId, parse.reason, parse.description)
                    is VcSdJwtParse.Parsed -> parse
                }
            val verifyResult = verifier.execute(
                VerifyJwsArgs(
                    jws = JwsCompact(parsed.jwt),
                    trustedJwks = authentication.trustedJwks,
                ),
            )
            if (verifyResult.isErr) {
                return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.JWS_COMMAND_FAILED,
                    "issuer JWS verification failed", verifyResult.error)
            }
            val verified = verifyResult.value
            val refusal = when {
                !verified.isValid -> IssuedCredentialVerificationReason.JWS_INVALID
                !verified.trustEstablished -> IssuedCredentialVerificationReason.JWS_UNTRUSTED
                verified.cryptoVerified != true -> IssuedCredentialVerificationReason.JWS_CRYPTO_UNVERIFIED
                else -> null
            }
            if (refusal != null) {
                return verificationFailure(credentialConfigurationId, refusal, "issuer JWS verification failed")
            }
            val credentialIssuer = parsed.document["issuer"]?.issuerIdentifier()
            val jwtIssuer = verified.parsedPayload["iss"]?.stringValue()
            if (credentialIssuer == null || credentialIssuer != authentication.issuer ||
                (jwtIssuer != null && jwtIssuer != authentication.issuer)
            ) {
                return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.CREDENTIAL_ISSUER_MISMATCH, "credential issuer does not match resolved issuer authentication")
            }
        }
        return Ok(IssuedCredentialAcceptanceResult())
    }

    /**
     * `vc+cose` (W3C VC-JOSE-COSE section 3.3): the COSE_Sign1 is verified against the admitted issuer keys exactly as a
     * `vc+jwt` JWS is. The key is the single admitted key the protected `kid` names (or, for an `x5chain`-only
     * credential, the admitted key that is the leaf certificate's public key); the certificate chain itself is never a
     * trust source. The payload must be a VCDM 2.0 credential issued by the authenticated credential issuer.
     */
    private suspend fun verifyVcCose(
        credentialConfigurationId: String,
        instances: List<CredentialInstance>,
        issuerAuthentication: WalletIssuerAuthenticationResult?,
        expectedIssuer: String?,
    ): IdkResult<IssuedCredentialAcceptanceResult, IdkError> {
        val suppliedAuthentication = issuerAuthentication ?: return verificationFailure(
            credentialConfigurationId,
            IssuedCredentialVerificationReason.ISSUER_KEYS_MISSING, "issuer authentication keys are unavailable",
        )
        val authentication = suppliedAuthentication.admitForIssuer(suppliedAuthentication.issuer)
            ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_REFUSED, "issuer authentication admission failed")
        if (expectedIssuer != null && authentication.issuer != expectedIssuer) {
            return verificationFailure(
                credentialConfigurationId,
                IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_MISMATCH, "resolved issuer authentication is not bound to the credential issuer",
            )
        }
        val verifier = coseCryptoService ?: return verificationFailure(
            credentialConfigurationId,
            IssuedCredentialVerificationReason.COSE_VERIFIER_MISSING, "COSE verification service is unavailable",
        )
        val admittedKeys = admittedVcCoseIssuerKeys(authentication)?.takeIf { it.isNotEmpty() } ?: return verificationFailure(
            credentialConfigurationId,
            IssuedCredentialVerificationReason.ISSUER_KEYS_MISSING, "issuer authentication carries no admitted issuer keys",
        )
        for (instance in instances) {
            val decoded = VcCose.decodeWireValue(instance.requireRaw(), coseSign1CborCodec)
            if (decoded.isErr) {
                return verificationFailure(
                    credentialConfigurationId,
                    IssuedCredentialVerificationReason.COSE_CREDENTIAL_MALFORMED, "vc+cose credential is not accepted", decoded.error,
                )
            }
            val credential = decoded.value
            val issuerKey = selectVcCoseIssuerKey(credential, admittedKeys) ?: return verificationFailure(
                credentialConfigurationId,
                IssuedCredentialVerificationReason.COSE_ISSUER_KEY_UNTRUSTED, "no admitted issuer key matches the vc+cose key identifier and algorithm",
            )
            val verified = VcCose.verifySignature(credential, issuerKey, verifier)
            if (verified.isErr) {
                return verificationFailure(
                    credentialConfigurationId,
                    IssuedCredentialVerificationReason.COSE_SIGNATURE_INVALID, "issuer COSE signature verification failed", verified.error,
                )
            }
            val credentialIssuer = VcCose.issuerOf(credential)
            if (credentialIssuer == null || credentialIssuer != authentication.credentialIssuer) {
                return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.CREDENTIAL_ISSUER_MISMATCH, "credential issuer does not match resolved issuer authentication")
            }
        }
        return Ok(IssuedCredentialAcceptanceResult())
    }

    private suspend fun verifyLdpVc(
        credentialConfigurationId: String,
        credentialFormat: CredentialFormat,
        instances: List<CredentialInstance>,
        issuerAuthentication: WalletIssuerAuthenticationResult?,
        expectedIssuer: String?,
    ): IdkResult<List<VerifiedLdpVcDataIntegrityIdentity>, IdkError> {
        val verifier = vcdmDataIntegrityVerifier
            ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.DATA_INTEGRITY_VERIFIER_MISSING, "Data Integrity verifier is unavailable")
        val verifiedInstances = mutableListOf<VerifiedLdpVcDataIntegrityIdentity>()
        for (instance in instances) {
            val document = parseBareVcdm(instance.requireRaw())
                ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.LDP_DOCUMENT_MALFORMED, "${credentialFormat.value} credential is not a JSON object")
            val classification = VcdmClassifier.classifyDocument(document).getOrNull()
                ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.LDP_PROFILE_UNSUPPORTED, "${credentialFormat.value} credential is not a supported VCDM JSON document")
            VcdmClassifier.requireFormatMatchesVersion(credentialFormat, classification.version).let { match ->
                if (match.isErr) {
                    return verificationFailure(
                        credentialConfigurationId,
                        IssuedCredentialVerificationReason.FORMAT_VERSION_MISMATCH,
                        "${credentialFormat.value} credential is VCDM ${classification.version.value}, which the format does not carry",
                        match.error,
                    )
                }
            }
            if (classification.kind != VcdmDocumentKind.CREDENTIAL) {
                return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.LDP_NOT_CREDENTIAL, "${credentialFormat.value} credential is not a VerifiableCredential")
            }
            val issuer = document["issuer"]?.issuerIdentifier()
                ?: return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.LDP_ISSUER_MISSING, "${credentialFormat.value} credential issuer is missing")
            if (expectedIssuer != null && issuer != expectedIssuer) {
                return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.LDP_ISSUER_MISMATCH, "${credentialFormat.value} credential issuer does not match the resolved issuer")
            }
            val resolutionPolicy = issuerAuthentication?.let { admittedIssuerVerificationMethodPolicy(it, issuer) }
                ?: return verificationFailure(
                    credentialConfigurationId,
                    IssuedCredentialVerificationReason.ISSUER_AUTHENTICATION_REFUSED,
                    "issuer authentication admission failed for the ${credentialFormat.value} credential issuer",
                )
            val verified = verifier.verify(
                VcdmDataIntegrityVerificationArgs(
                    document = document,
                    expectedProofPurpose = ProofPurpose.ASSERTION_METHOD,
                    expectedController = issuer,
                    verificationMethodResolutionPolicy = resolutionPolicy,
                ),
            )
            val actualProofs = dataIntegrityProofReferences(document)
            val unsecuredDocument = JsonObject(document - "proof")
            if (
                verified.isErr ||
                verified.value.proofCount < 1 ||
                verified.value.verifiedDocument != unsecuredDocument ||
                issuer !in verified.value.authenticatedControllers ||
                actualProofs == null ||
                actualProofs.size != verified.value.proofCount ||
                verified.value.authenticatedProofs.size != verified.value.proofCount ||
                verified.value.authenticatedProofs.size != actualProofs.size ||
                verified.value.authenticatedProofs.zip(actualProofs).any { (verifiedProof, actualProof) ->
                    verifiedProof.verificationMethod != actualProof.first ||
                        verifiedProof.proofPurpose != actualProof.second ||
                        verifiedProof.authenticatedController != issuer ||
                        verifiedProof.proofPurpose != ProofPurpose.ASSERTION_METHOD
                }
            ) {
                return verificationFailure(credentialConfigurationId, IssuedCredentialVerificationReason.DATA_INTEGRITY_VERIFICATION_FAILED, "${credentialFormat.value} Data Integrity verification failed", if (verified.isErr) verified.error else null)
            }
            verifiedInstances += VerifiedLdpVcDataIntegrityIdentity(
                instanceId = instance.id,
                credentialIssuer = issuer,
                authenticatedProofs = verified.value.authenticatedProofs.toList(),
            )
        }
        return Ok(verifiedInstances)
    }

    /** Exact proof method/purpose order in this one credential, used to bind verifier metadata to its bytes. */
    private fun dataIntegrityProofReferences(document: JsonObject): List<Pair<String, ProofPurpose>>? {
        val elements = when (val proof = document["proof"]) {
            is JsonObject -> listOf(proof)
            is JsonArray -> proof.map { it as? JsonObject ?: return null }
            else -> return null
        }
        if (elements.isEmpty()) return null
        val references = mutableListOf<Pair<String, ProofPurpose>>()
        for (proof in elements) {
            val method = proof["verificationMethod"]?.stringValue() ?: return null
            val purpose = proof["proofPurpose"]?.stringValue()?.let { ProofPurpose.fromValue(it) } ?: return null
            references += method to purpose
        }
        return references
    }

    private fun <T> verificationFailure(
        credentialConfigurationId: String,
        reason: IssuedCredentialVerificationReason,
        description: String,
        providerError: IdkError? = null,
    ): IdkResult<T, IdkError> =
        Err(IssuedCredentialVerificationError(reason, credentialConfigurationId, description, providerError))

    /**
     * RECONCILE (actual side): derives ACTUAL type refs from each issued payload (vct / docType /
     * W3C types per format). Issued credentials with NO derivable payload type refs are rejected.
     */
    fun actualTypeRefs(
        credentialConfigurationId: String,
        credentialFormat: CredentialFormat,
        instances: List<CredentialInstance>,
    ): IdkResult<Set<CredentialTypeRef>, IdkError> {
        val actual = mutableSetOf<CredentialTypeRef>()
        for (instance in instances) {
            val instanceRefs = credentialPayloadTypeRefs(credentialFormat, instance.requireRaw())
            if (instanceRefs.isEmpty()) {
                return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(
                        message =
                            "No credentialTypeRefs could be derived from issued credential payload '${instance.id}' " +
                                "for '$credentialConfigurationId'",
                    ),
                )
            }
            actual += instanceRefs
        }
        return Ok(actual)
    }

    /**
     * RECONCILE (diagnostic side): expected (issuer-metadata) refs stay canonical on the record;
     * a mismatch against the actual refs appends a diagnostic, including the empty-expected
     * short-circuit (an issuer that declares no type constraints cannot mismatch).
     */
    fun diagnostics(
        expected: Set<CredentialTypeRef>,
        actual: Set<CredentialTypeRef>,
        observedAt: Instant,
    ): List<IssuanceDiagnostic> {
        if (expected.isEmpty()) return emptyList()
        if (expected.referenceKeys() == actual.referenceKeys()) return emptyList()
        return listOf(
            IssuanceDiagnostic(
                code = IssuanceDiagnosticCode.CREDENTIAL_TYPE_REF_MISMATCH,
                message = "Issued credential type references differ from issuer metadata expectations",
                expectedCredentialTypeRefs = expected,
                actualCredentialTypeRefs = actual,
                observedAt = observedAt,
            ),
        )
    }

    /**
     * SUBJECTS: extracts subject identifiers from an issued instance's raw payload and resolves
     * each through the identity book (extractSubjects + identityResolver.resolve(...,
     * IdentityRole.HOLDER) per subject). Callers populate this only once, when a NEW record is
     * created - existing records are not re-populated on append.
     */
    suspend fun resolveSubjects(
        credentialFormat: CredentialFormat,
        raw: String,
    ): IdkResult<List<IdentifierRef>, IdkError> {
        if (credentialFormat.isCompactVcdmJwt() && acceptedVcdmCredential(credentialFormat, raw) == null) {
            return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    message = "Issued compact-JWS credential does not match its VCDM profile",
                ),
            )
        }
        val extracted =
            if (credentialFormat == CredentialFormat.VC_COSE) {
                val document = VcCose.decodeWireValue(raw, coseSign1CborCodec).getOrElse {
                    return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Issued vc+cose credential is not accepted: ${it.message.defaultMessage}"))
                }.document
                bareCredentialSubjects(document)
            } else if (credentialFormat == CredentialFormat.W3C_VC_SD_JWT) {
                when (val parse = parseVcSdJwt(raw)) {
                    is VcSdJwtParse.Refused -> return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Issued vc+sd-jwt credential is not accepted: ${parse.description}"))
                    is VcSdJwtParse.Parsed -> bareCredentialSubjects(parse.document)
                }
            } else if (credentialFormat.isDataIntegrity) {
                val document = parseBareVcdm(raw) ?: return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Issued ${credentialFormat.value} credential is not a JSON object"),
                )
                val classification = VcdmClassifier.classifyDocument(document).getOrNull() ?: return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Issued ${credentialFormat.value} credential does not match a supported VCDM profile"),
                )
                VcdmClassifier.requireFormatMatchesVersion(credentialFormat, classification.version).let { match ->
                    if (match.isErr) return Err(match.error)
                }
                if (classification.kind != VcdmDocumentKind.CREDENTIAL) return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Issued ${credentialFormat.value} credential is not a VerifiableCredential"),
                )
                bareCredentialSubjects(document)
            } else {
                subjectExtractor.extractSubjects(credentialFormat, raw)
            }
        if (extracted.isEmpty()) return Ok(emptyList())
        val identityResolver =
            identityResolvers.singleOrNull()
                ?: return Err(
                    IdkError.INVALID_STATE(
                        message = "wallet_identity_resolver_unavailable",
                    ),
                )
        val resolved = mutableListOf<IdentifierRef>()
        for (subjectRef in extracted) {
            val resolvedResult = identityResolver.resolve(subjectRef, IdentityRole.HOLDER)
            if (resolvedResult.isErr) return Err(resolvedResult.error)
            resolved += resolvedResult.value
        }
        return Ok(resolved)
    }

    private fun credentialPayloadTypeRefs(
        format: CredentialFormat,
        raw: String,
    ): Set<CredentialTypeRef> =
        when {
            format == CredentialFormat.VC_COSE ->
                vcCoseDocument(raw)?.let { w3cTypeRefsFromPayload(format, jsonStringList(it["type"])) }.orEmpty()
            format == CredentialFormat.W3C_VC_SD_JWT ->
                (parseVcSdJwt(raw) as? VcSdJwtParse.Parsed)
                    ?.let { w3cTypeRefsFromPayload(format, jsonStringList(it.document["type"])) }
                    .orEmpty()
            format.isSdJwt -> sdJwtVct(raw, format)
            format.isMdoc -> mdocDoctype(raw, format)
            format.isDataIntegrity -> w3cTypeRefsFromBareJson(raw, format)
            format.isCompactVcdmJwt() -> w3cTypeRefsFromPayload(format, w3cTypesFromJwt(format, raw))
            else -> emptySet()
        }

    private fun sdJwtVct(
        raw: String,
        format: CredentialFormat,
    ): Set<CredentialTypeRef> {
        val parseResult = SdJwtCodec.parse(raw)
        if (parseResult.isErr) return emptySet()
        val vct = SdJwtVcClaims.vct(parseResult.value.payload.fullPayload) ?: return emptySet()
        return setOf(
            CredentialTypeRef(
                format = format,
                kind = CredentialTypeRefKind.SD_JWT_VCT,
                value = vct,
                source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                primary = true,
            ),
        )
    }

    private fun mdocDoctype(
        raw: String,
        format: CredentialFormat,
    ): Set<CredentialTypeRef> {
        val mso = decodeMdocMso(raw) ?: return emptySet()
        val doctype =
            mso.docType
                .toString()
                .takeIf { it.isNotBlank() } ?: return emptySet()
        return setOf(
            CredentialTypeRef(
                format = format,
                kind = CredentialTypeRefKind.MDOC_DOCTYPE,
                value = doctype,
                source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                primary = true,
            ),
        )
    }

    /**
     * Returns the validity window carried by an mdoc's MSO using the existing IssuerSigned/MSO
     * codecs. A missing or malformed MSO is not stored with an UNKNOWN validity window.
     */
    internal fun mdocValidityWindow(raw: String): CredentialValidityWindow? {
        val validityInfo = decodeMdocMso(raw)?.validityInfo ?: return null
        return CredentialValidityWindow(
            validFrom = Instant.fromEpochSeconds(validityInfo.validFrom.tDateToEpochSeconds()),
            validUntil = Instant.fromEpochSeconds(validityInfo.validUntil.tDateToEpochSeconds()),
        )
    }

    private fun decodeMdocMso(raw: String): MobileSecurityObject? {
        return try {
            val issuerSignedBytes = raw.decodeFromBase64Url()
            val issuerSigned = acceptanceIssuerSignedCborCodec.decode(issuerSignedBytes).getOrNull()?.value
                ?: return null
            val msoPayload = issuerSigned.issuerAuth.payload?.value ?: return null
            acceptanceMobileSecurityObjectCborCodec.decode(msoPayload).getOrNull()?.value
        } catch (_: Exception) {
            null
        }
    }

    private fun w3cTypesFromJwt(
        format: CredentialFormat,
        raw: String,
    ): List<String> {
        // Compact-JWS VCDM credentials have two deliberately distinct wire profiles:
        // VCDM 1.1 uses a `vc` wrapper, while VCDM 2.0 carries the credential at the
        // payload root. Use the shared classifier as the acceptance boundary so a
        // structurally plausible but wrong-version shape (including alg:none) cannot
        // be stored merely because it contains a `type` claim.
        if (format.isCompactVcdmJwt()) {
            val classification = acceptedVcdmCredential(format, raw) ?: return emptyList()
            return jsonStringList(classification.document.json["type"])
        }

        val parts = raw.split(".")
        if (parts.size < 2) return emptyList()
        return try {
            val payload = JwsUtils.decodeBase64UrlToJson(parts[1])
            val vcClaim = payload["vc"]
            if (vcClaim is JsonObject) {
                val vcTypes = jsonStringList(vcClaim["type"])
                if (vcTypes.isNotEmpty()) return vcTypes
            }
            jsonStringList(payload["type"])
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun w3cTypeRefsFromPayload(
        format: CredentialFormat,
        types: List<String>,
    ): Set<CredentialTypeRef> {
        val cleanTypes = types.map { it.trim() }.filter { it.isNotBlank() }.distinct()
        val primaryType = cleanTypes.firstOrNull { it != "VerifiableCredential" } ?: cleanTypes.firstOrNull()
        return cleanTypes
            .map {
                CredentialTypeRef(
                    format = format,
                    kind = CredentialTypeRefKind.W3C_VC_TYPE,
                    value = it,
                    source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                    primary = it == primaryType,
                )
            }.toSet()
    }

    private fun w3cTypeRefsFromBareJson(
        raw: String,
        format: CredentialFormat,
    ): Set<CredentialTypeRef> {
        val document = parseBareVcdm(raw) ?: return emptySet()
        val classification = VcdmClassifier.classifyDocument(document).getOrNull() ?: return emptySet()
        if (classification.kind != VcdmDocumentKind.CREDENTIAL) return emptySet()
        if (!format.isCompatibleWithVcdmVersion(classification.version.value)) return emptySet()
        return w3cTypeRefsFromPayload(format, jsonStringList(classification.json["type"]))
    }

    /** The VCDM 2.0 document of a `vc+cose` credential whose structure and profile [VcCose] accepts, without its signature. */
    private fun vcCoseDocument(raw: String): JsonObject? = VcCose.documentOf(raw, coseSign1CborCodec)

    private fun parseBareVcdm(raw: String): JsonObject? =
        runCatching { kotlinx.serialization.json.Json.parseToJsonElement(raw) as? JsonObject }.getOrNull()

    private fun bareCredentialSubjects(document: JsonObject): List<IdentifierRef> {
        val subject = document["credentialSubject"] ?: return emptyList()
        val values = when (subject) {
            is JsonObject -> listOf(subject)
            is JsonArray -> subject.mapNotNull { it as? JsonObject }
            else -> emptyList()
        }
        return values.mapNotNull { value ->
            val id = value["id"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            IdentifierRef(
                type = if (id.startsWith("did:")) IdentifierType.DID else IdentifierType("uri"),
                value = id,
            )
        }
    }

    private fun jsonStringList(element: JsonElement?): List<String> =
        when (element) {
            is JsonArray -> element.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            is JsonPrimitive -> element.contentOrNull?.let { listOf(it) }.orEmpty()
            else -> emptyList()
        }

    /**
     * The compact-JWS VCDM credential formats this wallet accepts: `jwt_vc_json` and `jwt_vc_json-ld`
     * (VCDM 1.1, `vc` claim) and `vc+jwt` (VCDM 2.0, document at the payload root).
     */
    private fun CredentialFormat.isCompactVcdmJwt(): Boolean =
        this == CredentialFormat.JWT_VC_JSON || this == CredentialFormat.JWT_VC_JSON_LD || this == CredentialFormat.VC_JWT

    /**
     * A reason when a compact-JWS credential classifies to a VCDM version its declared [format]
     * does not carry (for example VCDM 2.0 under `jwt_vc_json`); null when the version fits or the
     * body is not classifiable at all.
     */
    private fun jwtFormatVersionMismatch(
        format: CredentialFormat,
        raw: String,
    ): String? {
        val classification = VcdmClassifier.classifyCompactJws(raw).getOrNull() ?: return null
        val version = classification.document.version.value
        if (format.isCompatibleWithVcdmVersion(version)) return null
        return "${format.value} credential is VCDM $version, which the format does not carry"
    }

    /**
     * The single issuer identifier claimed by newly issued VCDM JWT instances, before verification.
     * It selects the direct issuer-authentication lookup for the identifier in the credential;
     * [verify] still binds the verified claim to that resolved authentication. This follows the
     * configured issuer policy for the selected format and is not a VCDM-wide DID/HTTPS rule.
     * Null for other formats, malformed payloads, or differing issuers.
     */
    fun claimedJwtVcIssuer(
        credentialFormat: CredentialFormat,
        instances: List<CredentialInstance>,
    ): String? {
        if (!credentialFormat.isCompactVcdmJwt() || instances.isEmpty()) return null
        return instances.map { instance ->
            acceptedVcdmCredential(credentialFormat, instance.requireRaw())
                ?.document?.json?.get("issuer")?.issuerIdentifier()
                ?: return null
        }.distinct().singleOrNull()
    }

    /**
     * The single issuer identifier claimed by newly issued VCDM or SD-JWT VC credentials before verification.
     * This is used only to select the issuer-authentication source; [verify] still requires exact
     * issuer admission and a valid credential proof before storage. A credential delivered through
     * an HTTPS OID4VCI offer may name its own DID issuer, which is resolved and admitted separately.
     */
    fun claimedVcdmIssuer(
        credentialFormat: CredentialFormat,
        instances: List<CredentialInstance>,
    ): String? =
        when {
            credentialFormat.isDataIntegrity && instances.isNotEmpty() ->
                instances.map { instance ->
                    parseBareVcdm(instance.requireRaw())?.get("issuer")?.issuerIdentifier() ?: return null
                }.distinct().singleOrNull()

            credentialFormat.isCompactVcdmJwt() -> claimedJwtVcIssuer(credentialFormat, instances)

            credentialFormat == CredentialFormat.W3C_VC_SD_JWT && instances.isNotEmpty() ->
                instances.map { instance ->
                    (parseVcSdJwt(instance.requireRaw()) as? VcSdJwtParse.Parsed)?.document?.get("issuer")?.issuerIdentifier() ?: return null
                }.distinct().singleOrNull()

            credentialFormat == CredentialFormat.VC_COSE && instances.isNotEmpty() ->
                instances.map { instance ->
                    vcCoseDocument(instance.requireRaw())?.get("issuer")?.issuerIdentifier() ?: return null
                }.distinct().singleOrNull()

            // IETF SD-JWT VC: the `iss` of the issuer-signed JWT, which may be a DID while the offer names an HTTPS
            // credential issuer. [verify] checks the signature against that DID's admitted keys and binds `iss` to it.
            credentialFormat == CredentialFormat.SD_JWT_VC && instances.isNotEmpty() ->
                instances.map { instance -> sdJwtVcIssuer(instance.requireRaw()) ?: return null }.distinct().singleOrNull()

            else -> null
        }

    /**
     * The single OpenID Federation Entity Identifier newly issued SD-JWT VC instances name as their Issuer's entity in
     * the `fed` claim (DIIP v5 Appendix B), read before verification. It only tells the issuer-authentication resolver
     * where admitted keys for a DID issuer may come from. Null for other formats, absent or malformed claims, or
     * instances naming different entities.
     */
    fun claimedFederationEntity(
        credentialFormat: CredentialFormat,
        instances: List<CredentialInstance>,
    ): String? {
        if (credentialFormat != CredentialFormat.SD_JWT_VC || instances.isEmpty()) return null
        return instances.map { instance ->
            sdJwtVcStringClaim(instance.requireRaw(), "fed")
                ?.takeIf { it.startsWith("https://") && it.length > "https://".length && '#' !in it && it.none(Char::isWhitespace) }
                ?: return null
        }.distinct().singleOrNull()
    }

    /** The `iss` claim of an SD-JWT's issuer-signed JWT, read before verification; null when it is absent or malformed. */
    private fun sdJwtVcIssuer(raw: String): String? = sdJwtVcStringClaim(raw, "iss")

    private fun sdJwtVcStringClaim(raw: String, name: String): String? {
        val parts = raw.substringBefore('~').split(".")
        if (parts.size != 3) return null
        return try {
            (JwsUtils.decodeBase64UrlToJson(parts[1])[name] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf(String::isNotBlank)
        } catch (_: Exception) {
            null
        }
    }

    /**
     * The W3C credential document a credential profile recogniser inspects: the stored `ldp_vc`
     * text parsed as JSON, the `vc` claim of a VCDM 1.1 JWT, or the payload of a VCDM 2.0 JWT.
     * Null for formats that do not carry a W3C credential document (SD-JWT VC, mdoc) and for
     * bodies that are not an accepted VCDM credential.
     */
    fun profileDocument(
        credentialFormat: CredentialFormat,
        raw: String,
    ): JsonObject? =
        when {
            credentialFormat.isDataIntegrity -> parseBareVcdm(raw)
            credentialFormat == CredentialFormat.VC_COSE -> vcCoseDocument(raw)
            credentialFormat.isCompactVcdmJwt() ->
                acceptedVcdmCredential(credentialFormat, raw)?.let { classification ->
                    if (classification.document.version == VcdmVersion.V1_1) {
                        classification.rawPayload["vc"] as? JsonObject
                    } else {
                        classification.rawPayload
                    }
                }
            else -> null
        }

    private fun acceptedVcdmCredential(
        format: CredentialFormat,
        raw: String,
    ): VcdmClassification? {
        if (!format.isCompactVcdmJwt()) return null
        val classification = VcdmClassifier.classifyCompactJws(raw).getOrNull() ?: return null
        if (classification.document.kind != VcdmDocumentKind.CREDENTIAL) return null
        // The declared format must carry the classified VCDM version: jwt_vc_json and
        // jwt_vc_json-ld are VCDM 1.1, vc+jwt is VCDM 2.0. A mismatch is refused, not remapped.
        if (!format.isCompatibleWithVcdmVersion(classification.document.version.value)) return null
        val profileValidation =
            when (classification.document.version) {
                VcdmVersion.V1_1 -> VcdmProfiles.v1_1.validateCredential(classification.document.json)
                VcdmVersion.V2_0 -> VcdmProfiles.v2_0.validateCredential(classification.document.json)
                else -> return null
            }
        if (!profileValidation.valid) return null
        return classification
    }

    private fun Set<CredentialTypeRef>.referenceKeys(): Set<Triple<CredentialFormat, CredentialTypeRefKind, String>> = map { Triple(it.format, it.kind, it.value) }.toSet()
}

/** The outcome of reading a `vc+sd-jwt` before its issuer signature is verified. */
private sealed interface VcSdJwtParse {
    /**
     * [jwt] is the issuer-signed JWT (the part before the first `~`). [document] is the VCDM 2.0 credential the JWT and the
     * presented disclosures reconstruct to: every claim of the claims set, with the `_sd`/`_sd_alg` machinery resolved.
     */
    class Parsed(val jwt: String, val document: JsonObject) : VcSdJwtParse

    class Refused(val reason: IssuedCredentialVerificationReason, val description: String) : VcSdJwtParse
}

private val VC_SD_JWT_TYP_VALUES = setOf("vc+sd-jwt", "application/vc+sd-jwt")
private val VC_SD_JWT_CTY_VALUES = setOf("vc", "application/vc")

/** Claims that identify the credential, its issuer, validity, status and holder binding; they are never selectively disclosable. */
private val VC_SD_JWT_UNDISCLOSABLE_CLAIMS = setOf(
    "@context", "type", "issuer", "id", "validFrom", "validUntil", "credentialStatus", "credentialSubject", "credentialSchema",
    "proof", "iss", "sub", "jti", "iat", "nbf", "exp", "cnf", "_sd_alg",
)

/**
 * Reads a `vc+sd-jwt` (W3C VC-JOSE-COSE section 3.2.1 with RFC 9901) and checks everything that does not need the issuer key:
 * the `typ`/`cty` headers, the digest algorithm, that every presented disclosure is referenced by a digest of the signed payload
 * and appears once, that no document-level claim is hidden behind a digest, and that the reconstructed document is a VCDM 2.0
 * credential. An issued credential carries no key binding JWT.
 */
private fun parseVcSdJwt(raw: String): VcSdJwtParse {
    fun refuse(description: String) = VcSdJwtParse.Refused(IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED, description)
    val parsed = SdJwtCodec.parse(raw).getOrNull() ?: return refuse("credential is not a valid SD-JWT")
    if (parsed.keyBindingJwt != null) return refuse("an issued vc+sd-jwt must not carry a key binding JWT")

    val typ = parsed.header["typ"]
    if (typ != null && (typ !is JsonPrimitive || !typ.isString || typ.content !in VC_SD_JWT_TYP_VALUES)) {
        return refuse("JWT header typ is not vc+sd-jwt")
    }
    val cty = parsed.header["cty"]
    if (cty != null && (cty !is JsonPrimitive || !cty.isString || cty.content !in VC_SD_JWT_CTY_VALUES)) {
        return refuse("JWT header cty is not vc")
    }
    val signed = parsed.payload.undisclosedPayload
    val digestAlgorithm = signed["_sd_alg"]
    if (digestAlgorithm != null && (digestAlgorithm !is JsonPrimitive || !digestAlgorithm.isString || !digestAlgorithm.content.equals("sha-256", ignoreCase = true))) {
        return refuse("only the sha-256 disclosure digest algorithm is supported")
    }

    val disclosures = parsed.disclosures
    val digests = disclosures.map { it.digest ?: return refuse("a disclosure has no digest") }
    if (digests.toSet().size != digests.size) return refuse("a disclosure is presented more than once")
    if (disclosures.any { it.key == SdJwt.SD_CLAIM || it.key == SdJwt.SD_ARRAY_ELEMENT_CLAIM || it.key == SdJwt.SD_ALG_CLAIM }) {
        return refuse("a disclosure uses a reserved claim name")
    }
    // Every presented disclosure must be reachable from a digest of the signed payload; a disclosure whose bytes were
    // changed hashes to a digest the issuer never signed and is therefore unreferenced.
    val byDigest = disclosures.associateBy { it.digest }
    val reached = mutableSetOf<String>()
    val pending = ArrayDeque<JsonElement>()
    pending.add(signed)
    while (pending.isNotEmpty()) {
        for (digest in referencedDigests(pending.removeFirst())) {
            val disclosure = byDigest[digest]
            if (disclosure != null && reached.add(digest)) pending.add(disclosure.value)
        }
    }
    if (reached.size != digests.size) return refuse("a disclosure does not match any digest of the signed credential")
    for (digest in (signed[SdJwt.SD_CLAIM] as? JsonArray).orEmpty()) {
        val key = byDigest[(digest as? JsonPrimitive)?.contentOrNull]?.key
        if (key != null && key in VC_SD_JWT_UNDISCLOSABLE_CLAIMS) return refuse("the document claim '$key' must not be selectively disclosable")
    }

    val reconstructed = JsonObject(parsed.payload.fullPayload - SdJwt.SD_ALG_CLAIM)
    val document = VcdmClassifier.classifyDocument(reconstructed).getOrNull()
        ?: return VcSdJwtParse.Refused(IssuedCredentialVerificationReason.CREDENTIAL_PROFILE_MISMATCH, "credential is not a supported VCDM document")
    if (document.kind != VcdmDocumentKind.CREDENTIAL) {
        return VcSdJwtParse.Refused(IssuedCredentialVerificationReason.CREDENTIAL_PROFILE_MISMATCH, "credential is not a VerifiableCredential")
    }
    if (VcdmClassifier.requireFormatMatchesVersion(CredentialFormat.W3C_VC_SD_JWT, document.version).isErr || document.version != VcdmVersion.V2_0) {
        return VcSdJwtParse.Refused(
            IssuedCredentialVerificationReason.FORMAT_VERSION_MISMATCH,
            "vc+sd-jwt credential is VCDM ${document.version.value}, which the format does not carry",
        )
    }
    if (!VcdmProfiles.v2_0.validateCredential(document.json).valid) {
        return VcSdJwtParse.Refused(IssuedCredentialVerificationReason.CREDENTIAL_PROFILE_MISMATCH, "credential does not match its VCDM profile")
    }
    return VcSdJwtParse.Parsed(jwt = parsed.jwt.value, document = document.json)
}

/** The digests an element refers to: `_sd` entries of any object and `{"...": digest}` array-element markers. */
private fun referencedDigests(element: JsonElement): Set<String> {
    val found = mutableSetOf<String>()
    fun scan(value: JsonElement) {
        when (value) {
            is JsonObject -> {
                (value[SdJwt.SD_CLAIM] as? JsonArray)?.forEach { entry ->
                    (entry as? JsonPrimitive)?.takeIf { it.isString }?.let { found += it.content }
                }
                if (value.size == 1) {
                    (value[SdJwt.SD_ARRAY_ELEMENT_CLAIM] as? JsonPrimitive)?.takeIf { it.isString }?.let { found += it.content }
                }
                value.forEach { (name, child) -> if (name != SdJwt.SD_CLAIM) scan(child) }
            }
            is JsonArray -> value.forEach { scan(it) }
            else -> Unit
        }
    }
    scan(element)
    return found
}

private fun JsonElement.stringValue(): String? =
    (this as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }

private fun JsonElement.issuerIdentifier(): String? =
    when (this) {
        is JsonPrimitive -> stringValue()
        is JsonObject -> this["id"]?.stringValue()
        else -> null
    }

private fun extractJwsHeaderX5c(rawSdJwt: String): List<String>? {
    val jwt = rawSdJwt.substringBefore('~')
    val headerSegment = jwt.substringBefore('.', "").takeIf { it.isNotBlank() } ?: return null
    val headerJson = runCatching {
        kotlinx.serialization.json.Json.parseToJsonElement(headerSegment.decodeFromBase64Url().decodeToString()) as? JsonObject
    }.getOrNull() ?: return null
    val x5c = headerJson["x5c"] as? JsonArray ?: return null
    val certs = x5c.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content?.trim()?.takeIf { s -> s.isNotEmpty() } }
    return certs.takeIf { it.isNotEmpty() && it.size == x5c.size }
}

/**
 * SD-JWT-VC §3.5 / RFC 9901 X.509 issuer binding: the leaf certificate must either be directly
 * pinned in [trustedAnchors] or carry a SAN URI matching [expectedIssuer] or a SAN dNSName
 * matching the host of [expectedIssuer].
 */
private fun verifyLeafX509IssuerBinding(
    leafCertBase64: String,
    expectedIssuer: String,
    trustedAnchors: List<String>,
): Boolean {
    val trimmedLeaf = leafCertBase64.trim()
    if (trustedAnchors.any { it.trim() == trimmedLeaf }) return true
    val cert = runCatching { Certificate.fromDer(trimmedLeaf.decodeFromBase64()) }.getOrNull() ?: return false
    val san = cert.subjectAlternativeNames ?: return false
    if (san.containsUri(expectedIssuer)) return true
    val host = extractHttpsHost(expectedIssuer) ?: return false
    return san.containsDnsName(host)
}

/**
 * Returns true when at least one X.509 certificate from the active Trusted List / LOTL carries
 * a SAN URI matching [expectedIssuer] or a SAN dNSName matching the HTTPS host of [expectedIssuer].
 */
internal fun trustedListMatchesIssuer(
    trustedAnchors: List<String>?,
    expectedIssuer: String,
): Boolean {
    if (trustedAnchors.isNullOrEmpty() || expectedIssuer.isBlank()) return false
    val host = extractHttpsHost(expectedIssuer)
    return trustedAnchors.any { raw ->
        val cert = runCatching { Certificate.fromDer(raw.trim().decodeFromBase64()) }.getOrNull() ?: return@any false
        val san = cert.subjectAlternativeNames ?: return@any false
        san.containsUri(expectedIssuer) || (host != null && san.containsDnsName(host))
    }
}

private fun JsonObject?.hasJwksKeys(): Boolean =
    (this?.get("keys") as? JsonArray)?.isNotEmpty() == true

private suspend fun resolveTrustedListIssuerSigningJwks(
    resolver: IssuerMetadataResolver,
    issuer: String,
): JsonObject? {
    val result = runCatching { resolver.resolve(issuer) }.getOrNull() ?: return null
    val metadata = (result as? IssuerMetadataResolutionResult.Success)?.metadata ?: return null
    val rawJwks = metadata.jwks ?: return null
    val keys = (rawJwks["keys"] as? JsonArray) ?: return null
    val signingKeys =
        keys.filter { entry ->
            val obj = entry as? JsonObject ?: return@filter false
            val use = (obj["use"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            use == null || use == "sig"
        }
    if (signingKeys.isEmpty()) return null
    return JsonObject(mapOf("keys" to JsonArray(signingKeys)))
}

private fun extractHttpsHost(issuer: String): String? {
    if (!issuer.startsWith("https://", ignoreCase = true)) return null
    val authority = issuer.substring("https://".length).substringBefore('/').substringBefore('?').substringBefore('#')
    if (authority.isBlank() || '@' in authority) return null
    val host = if (authority.startsWith("[")) {
        authority.substringAfter('[').substringBefore(']')
    } else {
        authority.substringBefore(':')
    }
    return host.takeIf { it.isNotBlank() }
}
