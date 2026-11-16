/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.openid.oid4vci.issuer.impl.signing

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.core.jose.generateJwkThumbprintUri
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.crypto.core.sign.model.JwsSignatureParameters
import com.sphereon.crypto.core.sign.model.SignInput
import com.sphereon.crypto.dataintegrity.command.AddProofInput
import com.sphereon.crypto.dataintegrity.command.AddProofOutput
import com.sphereon.crypto.dataintegrity.command.AddProofServiceCommand
import com.sphereon.crypto.dataintegrity.model.ProofOptions
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.crypto.jose.jws.command.CreateJwsOpts
import com.sphereon.crypto.resolution.managed.ManagedOptsAlias
import com.sphereon.di.session.SessionScope
import com.sphereon.mdoc.MdocSignService
import com.sphereon.mdoc.data.device.IssuerSignedCborCodec
import com.sphereon.mdoc.data.device.IssuerSignedItemCborCodec
import com.sphereon.mdoc.data.mso.Status
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.format.CREDENTIAL_SIGNING_KEY_UNAVAILABLE
import com.sphereon.openid.oid4vci.issuer.impl.format.buildAndSignIssuerSigned
import com.sphereon.openid.oid4vci.issuer.impl.format.resolveIssuerSigningHeader
import com.sphereon.openid.oid4vci.issuer.impl.format.signVcCose
import com.sphereon.sdjwt.IssueSdJwtArgs
import com.sphereon.sdjwt.IssueSdJwtResult
import com.sphereon.sdjwt.SdJwtService
import com.sphereon.sdjwt.dsl.SdJwtPayload
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.buildJsonObject

/**
 * The issuer signing key a credential is signed under and how its identifier reaches the JWT header.
 *
 * [credentialConfigurationId] names the credential configuration being issued. A deployment that
 * binds signing to stored configuration resolves the allowed key from it (and the request's issuer
 * instance) inside its signing session and refuses any [keyAlias] that differs; the standalone
 * default signs with the server-resolved [keyAlias] the issuance context carries.
 */
data class IssuerSigningKey(
    val credentialConfigurationId: String,
    val keyAlias: String,
    val mode: SigningKeyMode,
    /** The operator-selected DID assertion method; validated against the key before anything is signed. */
    val signingVerificationMethodId: String? = null,
    val configuredX5c: Array<String>? = null,
) {
    override fun equals(other: Any?): Boolean =
        other is IssuerSigningKey && credentialConfigurationId == other.credentialConfigurationId &&
            keyAlias == other.keyAlias && mode == other.mode &&
            signingVerificationMethodId == other.signingVerificationMethodId &&
            configuredX5c.contentEquals(other.configuredX5c)

    override fun hashCode(): Int =
        listOf(credentialConfigurationId, keyAlias, mode, signingVerificationMethodId, configuredX5c?.contentHashCode()).hashCode()

    override fun toString(): String = "IssuerSigningKey([REDACTED], mode=$mode)"
}

/**
 * One JWT-secured credential: the key-identifier members are resolved for [key] and merged into
 * [baseProtectedHeader], then [payload] is signed as a compact JWS.
 */
data class IssuerJwtSigningRequest(
    val key: IssuerSigningKey,
    val baseProtectedHeader: JsonObject,
    val payload: JsonObject,
    /** When false the managed identifier is omitted from the header only if a key identifier was resolved. */
    val alwaysOmitManagedIdentifier: Boolean,
)

/** One SD-JWT credential: header key identifier for [key] merged into [baseProtectedHeader], then issued. */
data class IssuerSdJwtSigningRequest(
    val key: IssuerSigningKey,
    val baseProtectedHeader: JsonObject,
    val payload: SdJwtPayload,
)

/**
 * One LDP VC proof request. The proof method is deliberately absent: the signer derives it from
 * the key selected for [key] inside the issuer signing workload, or validates the configured DID
 * assertion method against that key.
 */
data class IssuerDataIntegrityProofSigningRequest(
    val key: IssuerSigningKey,
    /** Server-derived HTTPS controlled-identifier URL for JWK-thumbprint Data Integrity signing. */
    val controllerDocumentUrl: String? = null,
    val unsecuredDocument: JsonObject,
    val cryptosuite: String,
    val proofPurpose: ProofPurpose,
    val created: String,
)

/**
 * One `mso_mdoc` credential: the unsigned MSO inputs. The signer reads the key, builds the MSO
 * around it and signs it with its own mdoc signing service; nothing that signs leaves the signer.
 */
data class IssuerMdocSigningRequest(
    val key: IssuerSigningKey,
    val doctype: String,
    val status: Status?,
    val attributes: Map<String, JsonElement>,
    val holderBindingKey: JsonElement?,
    val issuanceClockSkewInSeconds: Long,
    val expirationInDays: Int?,
    /** The configuration's first signing algorithm, used when the key names none. */
    val configuredSignatureAlgorithm: SignatureAlgorithm?,
    val issuerSignedCborCodec: IssuerSignedCborCodec,
    val issuerSignedItemCborCodec: IssuerSignedItemCborCodec,
)

/**
 * One `vc+cose` credential (W3C VC-JOSE-COSE section 3.3): [payload], the VCDM 2.0 credential JSON,
 * becomes the attached payload of a COSE_Sign1 signed under [key]. The signer resolves the key
 * identifier for [key] into the protected header (`kid` or `x5chain`) next to `alg`, `typ` and the
 * content type; the unprotected header stays empty.
 */
data class IssuerCoseSigningRequest(
    val key: IssuerSigningKey,
    val payload: JsonObject,
    /** COSE `typ` (RFC 9596, label 16): the media type of the complete COSE object. */
    val typ: String,
    /** COSE content type (label 3): the media type of [payload]. */
    val contentType: String,
    /** The configuration's first signing algorithm, used when the key names none. */
    val configuredSignatureAlgorithm: SignatureAlgorithm?,
)

/**
 * The credential-signing operations of one OID4VCI issuance, and nothing else.
 *
 * A format handler builds, validates and status-binds the credential in the session of the
 * request that reached the credential endpoint, which is normally the wallet's anonymous
 * transaction session. Signing is the issuer's own act under the issuer's own key, so it is not
 * authorized as the wallet. Each operation below is one credential's complete signing step (key
 * reads, key-identifier resolution, DID assertion-method validation and the signature itself), so
 * a deployment can run it in one session of its choosing:
 *
 * - the default ([DefaultIssuerCredentialSigner]) runs it in the caller's session, which is what a
 *   standalone IDK issuer with a local KMS does;
 * - a deployment whose KMS only answers an authenticated KMS workload replaces the default with one
 *   that runs each operation in that workload's session for the request tenant, after binding the
 *   key to the issuer's own signing key.
 *
 * Holder-proof verification, status reservation and binding, and credential construction are not
 * part of this seam and stay in the caller's session.
 */
interface IssuerCredentialSigner {
    /** Resolves the selected issuer key and adds one LDP proof in the same credential-signing operation. */
    suspend fun addDataIntegrityProof(request: IssuerDataIntegrityProofSigningRequest): IdkResult<AddProofOutput, IdkError>

    /**
     * Adds the Data Integrity proof of an `ldp_vc` credential (`crypto.dataintegrity.add-proof`).
     * Every proof must name [key]'s alias and, when [IssuerSigningKey.signingVerificationMethodId] is
     * set, that verification method.
     */
    suspend fun addDataIntegrityProof(key: IssuerSigningKey, input: AddProofInput): IdkResult<AddProofOutput, IdkError>

    /** Resolves the header key identifier and signs a JWT-secured credential; returns the compact JWS. */
    suspend fun signJwtCredential(request: IssuerJwtSigningRequest): IdkResult<String, IdkError>

    /** Resolves the header key identifier and issues an SD-JWT (`sdjwt.jwt.issue`). */
    suspend fun issueSdJwtCredential(request: IssuerSdJwtSigningRequest): IdkResult<IssueSdJwtResult, IdkError>

    /** Reads the key, builds the MSO and signs it (COSE_Sign1); returns the CBOR-encoded IssuerSigned. */
    suspend fun signMdoc(request: IssuerMdocSigningRequest): IdkResult<ByteArray, IdkError>

    /** Resolves the protected key identifier and signs a `vc+cose` credential; returns the COSE_Sign1 bytes. */
    suspend fun signCoseCredential(request: IssuerCoseSigningRequest): IdkResult<ByteArray, IdkError>
}

/**
 * Runs every signing operation with the services of the session it is constructed in.
 *
 * This is deliberately not a contributed binding: it is the body both the default binding and a
 * workload-backed binding delegate to, the latter after resolving it from the workload session.
 * Each service is resolved only when its operation runs, so a session that signs one format does
 * not construct the others.
 */
@Inject
@SingleIn(SessionScope::class)
class InSessionIssuerCredentialSigner(
    private val addProofCommand: Provider<AddProofServiceCommand>,
    private val signatureService: Provider<SignatureService>,
    private val kms: Provider<KeyManagerService>,
    private val issuerKeyIdResolver: Provider<IssuerKeyIdResolver>,
    private val sdJwtService: Provider<SdJwtService>,
    private val mdocSignService: Provider<MdocSignService>,
    private val coseCryptoService: Provider<CoseCryptoService>,
    private val coseSign1CborCodec: Provider<CoseSign1CborCodec>,
) : IssuerCredentialSigner {
    override suspend fun addDataIntegrityProof(request: IssuerDataIntegrityProofSigningRequest): IdkResult<AddProofOutput, IdkError> {
        val key = request.key
        val verificationMethod = when (key.mode) {
            SigningKeyMode.JwkThumbprint -> {
                if (key.signingVerificationMethodId != null) {
                    return Err(IdkError.fromString(code = "invalid_signing_verification_method", message = "JWK thumbprint signing does not accept a caller-selected verification method"))
                }
                val controllerUrl = request.controllerDocumentUrl
                    ?.takeIf(::isHttpsControllerDocumentUrl)
                    ?: return Err(IdkError.fromString(code = "invalid_signing_verification_method", message = "JWK thumbprint signing requires the configured HTTPS controller document URL"))
                val publicJwk = issuerKeyIdResolver().resolvePublicJwk(key.keyAlias).getOrElse { return Err(it) }
                val jwk = runCatching { Json.decodeFromJsonElement(Jwk.serializer(), publicJwk) }.getOrNull()
                    ?: return Err(IdkError.fromString(code = "signing_key_unavailable", message = CREDENTIAL_SIGNING_KEY_UNAVAILABLE))
                val thumbprint = runCatching { generateJwkThumbprint(jwk.toPublicKey()) }.getOrElse {
                    return Err(IdkError.fromString(code = "signing_key_unavailable", message = CREDENTIAL_SIGNING_KEY_UNAVAILABLE))
                }
                "$controllerUrl#key-$thumbprint"
            }
            is SigningKeyMode.Did -> {
                val selected = key.signingVerificationMethodId
                    ?: return Err(IdkError.fromString(code = "invalid_signing_verification_method", message = "DID signing requires an exact assertionMethod verification method"))
                issuerKeyIdResolver().validateDidVerificationMethodId(key.keyAlias, selected).getOrElse { return Err(it) }
            }
            else -> key.signingVerificationMethodId?.takeIf(String::isNotBlank)
                ?: return Err(IdkError.fromString(code = "invalid_signing_verification_method", message = "An explicit verification method is required for Data Integrity signing"))
        }
        val proof = ProofOptions(
            cryptosuite = request.cryptosuite,
            verificationMethod = verificationMethod,
            proofPurpose = request.proofPurpose,
            signingKeyRef = key.keyAlias,
            created = request.created,
        )
        return addDataIntegrityProof(
            key,
            AddProofInput(unsecuredDocument = request.unsecuredDocument, proofs = listOf(proof)),
        )
    }

    override suspend fun addDataIntegrityProof(key: IssuerSigningKey, input: AddProofInput): IdkResult<AddProofOutput, IdkError> {
        val boundMethod = key.signingVerificationMethodId
        if (input.proofs.isEmpty() ||
            input.proofs.any { it.signingKeyRef != key.keyAlias || (boundMethod != null && it.verificationMethod != boundMethod) }
        ) {
            return Err(IdkError.fromString(code = "signing_key_unavailable", message = CREDENTIAL_SIGNING_KEY_UNAVAILABLE))
        }
        return addProofCommand().execute(input)
    }

    override suspend fun signJwtCredential(request: IssuerJwtSigningRequest): IdkResult<String, IdkError> {
        val key = request.key
        val keyIdentifier = keyIdentifierHeader(key).getOrElse { return Err(it) }
        val protectedHeader = merged(request.baseProtectedHeader, keyIdentifier)
        val signed =
            signatureService()
                .sign(
                    signInput = SignInput(request.payload.toString().encodeToByteArray(), mimeType = "application/json"),
                    keyInfo = KeyInfo<Nothing>(alias = key.keyAlias),
                    parameters =
                        JwsSignatureParameters(
                            issuer = ManagedOptsAlias(identifier = key.keyAlias),
                            payload = request.payload,
                            opts =
                                CreateJwsOpts(
                                    protectedHeader = protectedHeader,
                                    noIdentifierInHeader = request.alwaysOmitManagedIdentifier || keyIdentifier != null,
                                ),
                        ),
                ).getOrElse { return Err(it) }
        return Ok(signed.signedData.decodeToString())
    }

    override suspend fun issueSdJwtCredential(request: IssuerSdJwtSigningRequest): IdkResult<IssueSdJwtResult, IdkError> {
        val key = request.key
        val keyIdentifier = keyIdentifierHeader(key).getOrElse { return Err(it) }
        return sdJwtService().issueSdJwt(
            IssueSdJwtArgs(
                payload = request.payload,
                issuer = ManagedOptsAlias(identifier = key.keyAlias),
                opts =
                    CreateJwsOpts(
                        protectedHeader = merged(request.baseProtectedHeader, keyIdentifier),
                        noIdentifierInHeader = keyIdentifier != null,
                    ),
            ),
        )
    }

    override suspend fun signMdoc(request: IssuerMdocSigningRequest): IdkResult<ByteArray, IdkError> {
        val keyResult = kms().getKeyResult(KeyInfo<Nothing>(alias = request.key.keyAlias))
        val issuerKey =
            (if (keyResult.isOk) keyResult.value.key else null)
                ?: return Err(IdkError.fromString(code = "signing_key_unavailable", message = CREDENTIAL_SIGNING_KEY_UNAVAILABLE))
        return buildAndSignIssuerSigned(request, issuerKey, mdocSignService())
    }

    override suspend fun signCoseCredential(request: IssuerCoseSigningRequest): IdkResult<ByteArray, IdkError> {
        val key = request.key
        val keyResult = kms().getKeyResult(KeyInfo<Nothing>(alias = key.keyAlias))
        val issuerKey =
            (if (keyResult.isOk) keyResult.value.key else null)
                ?: return Err(IdkError.fromString(code = "signing_key_unavailable", message = CREDENTIAL_SIGNING_KEY_UNAVAILABLE))
        val keyIdentifier = keyIdentifierHeader(key).getOrElse { return Err(it) }
        return signVcCose(request, issuerKey, keyIdentifier, coseCryptoService(), coseSign1CborCodec())
    }

    /** The DID-mode branch validates the selected assertion method against the key before returning it. */
    private suspend fun keyIdentifierHeader(key: IssuerSigningKey): IdkResult<JsonObject?, IdkError> =
        resolveIssuerSigningHeader(
            kms = kms(),
            issuerKeyIdResolver = issuerKeyIdResolver(),
            keyAlias = key.keyAlias,
            mode = key.mode,
            signingVerificationMethodId = key.signingVerificationMethodId,
            configuredX5c = key.configuredX5c,
        )

    private fun merged(base: JsonObject, keyIdentifier: JsonObject?): JsonObject =
        buildJsonObject {
            base.forEach { (name, value) -> put(name, value) }
            keyIdentifier?.forEach { (name, value) -> put(name, value) }
        }

    companion object {
        /**
         * A signer over explicitly supplied services, for composition outside a graph. An operation
         * whose service is not supplied fails when it runs.
         */
        fun of(
            addProofCommand: AddProofServiceCommand? = null,
            signatureService: SignatureService? = null,
            kms: KeyManagerService? = null,
            issuerKeyIdResolver: IssuerKeyIdResolver? = null,
            sdJwtService: SdJwtService? = null,
            mdocSignService: MdocSignService? = null,
            coseCryptoService: CoseCryptoService? = null,
            coseSign1CborCodec: CoseSign1CborCodec? = null,
        ): InSessionIssuerCredentialSigner =
            InSessionIssuerCredentialSigner(
                addProofCommand = Provider { checkNotNull(addProofCommand) { "No Data Integrity proof service" } },
                signatureService = Provider { checkNotNull(signatureService) { "No signature service" } },
                kms = Provider { checkNotNull(kms) { "No key manager service" } },
                issuerKeyIdResolver = Provider { checkNotNull(issuerKeyIdResolver) { "No issuer key id resolver" } },
                sdJwtService = Provider { checkNotNull(sdJwtService) { "No SD-JWT service" } },
                mdocSignService = Provider { checkNotNull(mdocSignService) { "No mdoc signing service" } },
                coseCryptoService = Provider { checkNotNull(coseCryptoService) { "No COSE signing service" } },
                coseSign1CborCodec = Provider { checkNotNull(coseSign1CborCodec) { "No COSE_Sign1 codec" } },
            )
    }
}

/** Accept only an absolute HTTPS controller document URL, never a fragment or caller-like URI. */
private fun isHttpsControllerDocumentUrl(value: String): Boolean {
    if (!value.startsWith("https://") || value.any(Char::isWhitespace) || '?' in value || '#' in value || '\\' in value) return false
    val authorityAndPath = value.removePrefix("https://")
    val authority = authorityAndPath.substringBefore('/')
    if (authority.isBlank() || '@' in authority || authority.endsWith(':')) return false
    val path = authorityAndPath.substringAfter('/', "")
    if (path.split('/').any { it == "." || it == ".." }) return false
    return true
}

/**
 * The standalone default: credential signing runs in the caller's own session, exactly as the
 * format handlers signed before this seam existed. A deployment that must sign under another
 * principal replaces this binding.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<IssuerCredentialSigner>())
class DefaultIssuerCredentialSigner(
    signer: InSessionIssuerCredentialSigner,
) : IssuerCredentialSigner by signer
