/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.dataintegrity.model.DataIntegrityProof
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.jsonld.processor.JsonLdProcessor
import com.sphereon.openid.oid4vc.common.vcdm.VcdmClassifier
import com.sphereon.openid.oid4vc.common.PresentationFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcdmDocumentKind
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vc.common.vcdm.VcdmVersion
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.presentationAudience
import com.sphereon.openid.oid4vp.holder.PreparedPresentation
import com.sphereon.openid.oid4vp.holder.SelectedCredential
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.unit.SecureComponentUsage
import com.sphereon.wallet.unit.WalletAttestedKeyRef
import com.sphereon.wallet.wsca.Wsca
import com.sphereon.wallet.wsca.WscaSigningRequest
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlin.time.Clock

data class Oid4vpDataIntegrityHolderBindingRequest(
    val walletUnitId: String,
    val operationBinding: String?,
    val request: ResolvedOid4vpRequest,
    val selectedCredentials: List<SelectedCredential>,
)

/** Explicit holder-binding output: selected credentials and independently prepared VP artifacts. */
data class Oid4vpDataIntegrityHolderBindingResult(
    val selectedCredentials: List<SelectedCredential>,
    val preparedPresentations: List<PreparedPresentation> = emptyList(),
)

/** One Data Integrity proof whose signing operation was fixed before approval. */
@Serializable
data class Oid4vpPreparedDataIntegritySigning(
    val cryptosuite: String,
    val verificationMethod: String,
    val created: String,
    val domain: String,
    val challenge: String,
    val signatureAlgorithm: SignatureAlgorithm,
    val key: WalletAttestedKeyRef,
    val walletUnitId: String,
    val walletAccountId: String?,
    val operationBinding: String,
    val operationType: String,
    val operationHash: String,
    val nonce: String,
    val audience: String,
)

/** One unsecured presentation and the proofs that will secure it. */
@Serializable
data class Oid4vpPreparedDataIntegrityPresentation(
    val unsecuredPresentation: JsonObject,
    val credentialIds: List<String>,
    val credentialQueryIds: List<String>,
    val proofs: List<Oid4vpPreparedDataIntegritySigning>,
    val singleProof: Boolean,
)

/**
 * Applies holder Data Integrity proofs before authorization-response assembly. Implementations
 * return explicit already-secured VP artifacts for ldp_vc selections; the generic holder must
 * only serialize those values and never select a KMS or sign them again.
 */
fun interface Oid4vpDataIntegrityHolderBindingProvider {
    suspend fun applyHolderBinding(request: Oid4vpDataIntegrityHolderBindingRequest): IdkResult<Oid4vpDataIntegrityHolderBindingResult, IdkError>

    /**
     * Whether this provider can fix the exact proof inputs before the holder approves, so that each
     * signature is approved as the operation it will later consume.
     */
    fun supportsPreparedSigning(): Boolean = false

    /**
     * Fixes the unsecured presentations and the signing operation of every proof without signing.
     * [created] becomes the `created` value of every proof.
     */
    suspend fun prepareHolderBinding(
        request: Oid4vpDataIntegrityHolderBindingRequest,
        created: String,
    ): IdkResult<List<Oid4vpPreparedDataIntegrityPresentation>, IdkError> = Ok(emptyList())

    /** Signs exactly what [prepareHolderBinding] fixed. A provider without prepared signing signs directly. */
    suspend fun finalizeHolderBinding(
        request: Oid4vpDataIntegrityHolderBindingRequest,
        prepared: List<Oid4vpPreparedDataIntegrityPresentation>,
    ): IdkResult<Oid4vpDataIntegrityHolderBindingResult, IdkError> = applyHolderBinding(request)

    companion object {
        val none: Oid4vpDataIntegrityHolderBindingProvider =
            Oid4vpDataIntegrityHolderBindingProvider { request -> Ok(Oid4vpDataIntegrityHolderBindingResult(request.selectedCredentials)) }
    }
}

/** Defines the Data Integrity proof vocabulary for a VCDM 1.1 presentation; the VCDM 2.0 base context already does. */
private const val DATA_INTEGRITY_V2_CONTEXT = "https://w3id.org/security/data-integrity/v2"

/**
 * WSCA/WSCD-backed holder binding for JSON-LD VCDM credentials.
 *
 * [linkedDataDocumentLoaderProvider] is intentionally mandatory. RDF cryptosuites must use the
 * application's session-scoped loader chain so custom contexts receive the configured caching,
 * integrity-pin, network, and SSRF policy; this layer must never install its own fallback loader.
 */
class SecureComponentOid4vpDataIntegrityHolderBindingProvider(
    private val secureComponentCryptoSurfaceProvider: () -> Wsca,
    private val linkedDataDocumentLoaderProvider: () -> LinkedDataDocumentLoader,
    private val signingAlgorithmResolver: Oid4vpDataIntegritySigningAlgorithmResolver =
        Oid4vpDataIntegritySigningAlgorithmResolver.strict,
) : Oid4vpDataIntegrityHolderBindingProvider {
    constructor(
        secureComponentCryptoSurface: Wsca,
        linkedDataDocumentLoader: LinkedDataDocumentLoader,
        signingAlgorithmResolver: Oid4vpDataIntegritySigningAlgorithmResolver =
            Oid4vpDataIntegritySigningAlgorithmResolver.strict,
    ) : this({ secureComponentCryptoSurface }, { linkedDataDocumentLoader }, signingAlgorithmResolver)

    private val secureComponentCryptoSurface: Wsca by lazy { secureComponentCryptoSurfaceProvider() }
    private val cryptosuiteRegistry: Oid4vpDataIntegrityCryptosuiteSignerRegistry by lazy {
        Oid4vpDataIntegrityCryptosuiteSignerRegistry(JsonLdProcessor(linkedDataDocumentLoaderProvider()))
    }

    override fun supportsPreparedSigning(): Boolean = true

    override suspend fun applyHolderBinding(
        request: Oid4vpDataIntegrityHolderBindingRequest,
    ): IdkResult<Oid4vpDataIntegrityHolderBindingResult, IdkError> {
        val planned = plan(request, created = null).getOrElse { return Err(it) }
        val presentations = planned.map { presentation ->
            val proofs = presentation.proofs.map { proof ->
                val prepared = secureComponentCryptoSurface.prepareSign(proof.signingRequest).getOrElse { return Err(it) }
                val signature = secureComponentCryptoSurface.sign(prepared, proof.signingRequest).getOrElse { return Err(it) }
                securedProof(proof.item.cryptosuiteSigner, proof.item.signatureAlgorithm, proof.proofConfig, signature).getOrElse { return Err(it) }
            }
            securedPresentation(
                unsecured = presentation.unsecured,
                proofs = proofs,
                singleProof = presentation.credentials.size == 1,
                credentialQueryIds = presentation.credentials.map { it.credentialQueryId }.distinct(),
                credentialIds = presentation.credentials.map { it.credentialId },
            )
        }
        // Rebuild in original selection order so query and audit semantics remain stable.
        return Ok(Oid4vpDataIntegrityHolderBindingResult(request.selectedCredentials, presentations))
    }

    override suspend fun prepareHolderBinding(
        request: Oid4vpDataIntegrityHolderBindingRequest,
        created: String,
    ): IdkResult<List<Oid4vpPreparedDataIntegrityPresentation>, IdkError> {
        val planned = plan(request, created).getOrElse { return Err(it) }
        return Ok(
            planned.map { presentation ->
                Oid4vpPreparedDataIntegrityPresentation(
                    unsecuredPresentation = presentation.unsecured,
                    credentialIds = presentation.credentials.map { it.credentialId },
                    credentialQueryIds = presentation.credentials.map { it.credentialQueryId }.distinct(),
                    proofs = presentation.proofs.map { proof ->
                        val prepared = secureComponentCryptoSurface.prepareSign(proof.signingRequest).getOrElse { return Err(it) }
                        Oid4vpPreparedDataIntegritySigning(
                            cryptosuite = proof.item.cryptosuite,
                            verificationMethod = proof.item.verificationMethod,
                            created = checkNotNull(proof.proofConfig.created),
                            domain = checkNotNull(proof.proofConfig.domain),
                            challenge = checkNotNull(proof.proofConfig.challenge),
                            signatureAlgorithm = proof.item.signatureAlgorithm,
                            key = prepared.keyRef,
                            walletUnitId = prepared.walletUnitId,
                            walletAccountId = prepared.walletAccountId,
                            operationBinding = prepared.operationBinding,
                            operationType = prepared.operationType,
                            operationHash = prepared.digestBinding,
                            nonce = prepared.nonce,
                            audience = prepared.audience,
                        )
                    },
                    singleProof = presentation.credentials.size == 1,
                )
            },
        )
    }

    override suspend fun finalizeHolderBinding(
        request: Oid4vpDataIntegrityHolderBindingRequest,
        prepared: List<Oid4vpPreparedDataIntegrityPresentation>,
    ): IdkResult<Oid4vpDataIntegrityHolderBindingResult, IdkError> {
        val selectedIds = request.selectedCredentials.filter { it.credentialFormat?.isDataIntegrity == true }.map { it.credentialId }
        if (prepared.flatMap { it.credentialIds }.sorted() != selectedIds.sorted()) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Prepared OID4VP Data Integrity presentations do not match the selected credentials"))
        }
        val nonce = request.request.request.nonce
        val audience = request.request.dataIntegrityAudience().getOrElse { return Err(it) }
        val presentations = prepared.map { presentation ->
            if (presentation.proofs.isEmpty()) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Prepared OID4VP Data Integrity presentation has no proof"))
            }
            val proofs = presentation.proofs.map { snapshot ->
                if (snapshot.walletUnitId != request.walletUnitId || snapshot.operationBinding != request.operationBinding ||
                    snapshot.challenge != nonce || snapshot.domain != audience
                ) {
                    return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Prepared OID4VP Data Integrity signing context changed"))
                }
                val cryptosuiteSigner = cryptosuiteRegistry.require(snapshot.cryptosuite).getOrElse { return Err(it) }
                val proofConfig = DataIntegrityProof(
                    cryptosuite = snapshot.cryptosuite,
                    proofPurpose = ProofPurpose.AUTHENTICATION,
                    verificationMethod = snapshot.verificationMethod,
                    proofValue = "",
                    created = snapshot.created,
                    domain = snapshot.domain,
                    challenge = snapshot.challenge,
                )
                val signingInput = signingInput(cryptosuiteSigner, presentation.unsecuredPresentation, proofConfig, snapshot.signatureAlgorithm)
                    .getOrElse { return Err(it) }
                val signingRequest =
                    WscaSigningRequest(
                        walletUnitId = snapshot.walletUnitId,
                        keyRef = snapshot.key,
                        signingInput = signingInput,
                        operationBinding = snapshot.operationBinding,
                        walletAccountId = snapshot.walletAccountId,
                        audience = snapshot.domain,
                        nonce = snapshot.challenge,
                    )
                val signing = secureComponentCryptoSurface.prepareSign(signingRequest).getOrElse { return Err(it) }
                if (signing.keyRef != snapshot.key || signing.walletUnitId != snapshot.walletUnitId ||
                    signing.walletAccountId != snapshot.walletAccountId || signing.operationBinding != snapshot.operationBinding ||
                    signing.operationType != snapshot.operationType || signing.digestBinding != snapshot.operationHash ||
                    signing.nonce != snapshot.nonce || signing.audience != snapshot.audience ||
                    !signing.signingInput.contentEquals(signingRequest.signingInput)
                ) {
                    return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Prepared OID4VP Data Integrity signing changed"))
                }
                val signature = secureComponentCryptoSurface.sign(signing, signingRequest).getOrElse { return Err(it) }
                securedProof(cryptosuiteSigner, snapshot.signatureAlgorithm, proofConfig, signature).getOrElse { return Err(it) }
            }
            securedPresentation(presentation.unsecuredPresentation, proofs, presentation.singleProof, presentation.credentialQueryIds, presentation.credentialIds)
        }
        return Ok(Oid4vpDataIntegrityHolderBindingResult(request.selectedCredentials, presentations))
    }

    private suspend fun signingInput(
        cryptosuiteSigner: Oid4vpDataIntegrityCryptosuiteSigner,
        unsecured: JsonObject,
        proofConfig: DataIntegrityProof,
        signatureAlgorithm: SignatureAlgorithm,
    ): IdkResult<ByteArray, IdkError> =
        try {
            Ok(cryptosuiteSigner.hashData(unsecured, proofConfig, signatureAlgorithm))
        } catch (cancelled: kotlin.coroutines.cancellation.CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            Err(IdkError.fromString(message = "OID4VP Data Integrity '${proofConfig.cryptosuite}' transformation failed: ${expected.message}", code = "PROOF_GENERATION_ERROR", exception = expected))
        }

    private fun securedProof(
        cryptosuiteSigner: Oid4vpDataIntegrityCryptosuiteSigner,
        signatureAlgorithm: SignatureAlgorithm,
        proofConfig: DataIntegrityProof,
        signature: ByteArray,
    ): IdkResult<JsonElement, IdkError> {
        val proofValue = try { cryptosuiteSigner.encodeProofValue(signature, signatureAlgorithm) } catch (expected: IllegalArgumentException) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "WSCA returned an invalid '${proofConfig.cryptosuite}' raw signature: ${expected.message}", throwable = expected))
        }
        return Ok(encodeProof(proofConfig.copy(proofValue = proofValue)))
    }

    private fun securedPresentation(
        unsecured: JsonObject,
        proofs: List<JsonElement>,
        singleProof: Boolean,
        credentialQueryIds: List<String>,
        credentialIds: List<String>,
    ): PreparedPresentation =
        PreparedPresentation(
            presentation = JsonObject(unsecured + ("proof" to if (singleProof) proofs.single() else JsonArray(proofs))),
            presentationFormat = PresentationFormat.LDP_VP,
            credentialQueryIds = credentialQueryIds,
            credentialIds = credentialIds,
        )

    /** Validates the selection against the verifier and fixes each unsecured presentation and proof input. */
    private suspend fun plan(
        request: Oid4vpDataIntegrityHolderBindingRequest,
        created: String?,
    ): IdkResult<List<PlannedPresentation>, IdkError> {
        if (request.selectedCredentials.none { it.credentialFormat?.isDataIntegrity == true }) {
            return Ok(emptyList())
        }
        val operationBinding = request.operationBinding?.takeIf { it.isNotBlank() }
            ?: return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    message = "OID4VP Data Integrity holder binding requires attended operation binding",
                ),
            )
        val nonce = request.request.request.nonce?.takeIf { it.isNotBlank() }
            ?: return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    message = "OID4VP Data Integrity holder binding requires authorization request nonce",
                ),
            )
        val audience = request.request.dataIntegrityAudience().getOrElse { return Err(it) }
        if (request.request.interactiveAuthorizationEndpoint != null &&
            request.selectedCredentials.any { it.credentialFormat?.isDataIntegrity == true && it.credentialFormat != com.sphereon.openid.oid4vp.common.CredentialFormat.LDP_VC }
        ) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Interactive Authorization binds Data Integrity presentations only as ldp_vc"))
        }

        // Data Integrity credentials are ldp_vc (VCDM 1.1) or vc (VCDM 2.0). The verifier's
        // vp_formats_supported must advertise the key of each format actually presented.
        val verifierFormats = request.request.clientMetadata?.vpFormatsSupported
        val dataIntegrityCredentials = request.selectedCredentials.filter { it.credentialFormat?.isDataIntegrity == true }
        val plannedPresentations = mutableListOf<PlannedPresentation>()
        for ((diFormat, formatCredentials) in dataIntegrityCredentials.groupBy { checkNotNull(it.credentialFormat) }) {
        if (verifierFormats != null && diFormat.value !in verifierFormats) {
            return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    message = "Verifier metadata does not advertise the ${diFormat.value} presentation format",
                ),
            )
        }
        val ldpVcFormat = verifierFormats?.get(diFormat.value)
        ldpVcFormat?.proofTypeValues?.let { requestedProofTypes ->
            if (DataIntegrityProof.TYPE_DATA_INTEGRITY !in requestedProofTypes) {
                return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(
                        message = "Verifier does not accept DataIntegrityProof for ${diFormat.value}",
                    ),
                )
            }
        }
        val requestedCryptosuites = ldpVcFormat?.cryptosuiteValues
        for ((_, compatibleCredentials) in formatCredentials.groupBy { credential ->
            val vc = credential.presentation as? JsonObject
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Selected ${diFormat.value} credential '${credential.credentialId}' must be a JSON object"))
            val version = VcdmClassifier.classifyDocument(vc).getOrElse { return Err(it) }.version
            VcdmClassifier.requireFormatMatchesVersion(diFormat, version).getOrElse { return Err(it) }
            version
        }) {
            plannedPresentations += planPresentation(
                walletUnitId = request.walletUnitId,
                operationBinding = operationBinding,
                nonce = nonce,
                audience = audience,
                credentials = compatibleCredentials,
                verifierCryptosuiteAllowlist = requestedCryptosuites,
                created = created,
            ).getOrElse { return Err(it) }
        }
        }
        return Ok(plannedPresentations)
    }

    private suspend fun planPresentation(
        walletUnitId: String,
        operationBinding: String,
        nonce: String,
        audience: String,
        credentials: List<SelectedCredential>,
        verifierCryptosuiteAllowlist: List<String>?,
        created: String?,
    ): IdkResult<PlannedPresentation, IdkError> {
        if (credentials.isEmpty()) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "At least one Data Integrity credential (ldp_vc or vc) is required"))
        val prepared = credentials.map { credential ->
            val vc = credential.presentation as? JsonObject
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Selected ldp_vc credential '${credential.credentialId}' must be a JSON object"))
            val classification = VcdmClassifier.classifyDocument(vc).getOrElse { return Err(it) }
            if (classification.kind != VcdmDocumentKind.CREDENTIAL) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Selected ldp_vc credential '${credential.credentialId}' must be a VerifiableCredential"))
            }
            val holderId = credential.holderId?.takeIf { it.isNotBlank() }
            val verificationMethod = credential.holderVerificationMethod?.takeIf { it.isNotBlank() }
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "OID4VP Data Integrity verificationMethod is missing"))
            val cryptosuite = credential.dataIntegrityCryptosuite?.takeIf { it.isNotBlank() }
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Selected ldp_vc credential '${credential.credentialId}' has no explicit Data Integrity cryptosuite"))
            if (verifierCryptosuiteAllowlist != null && cryptosuite !in verifierCryptosuiteAllowlist) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Selected ldp_vc cryptosuite '$cryptosuite' is not accepted by the verifier"))
            }
            val cryptosuiteSigner = cryptosuiteRegistry.require(cryptosuite).getOrElse { return Err(it) }
            val signatureAlgorithm = signingAlgorithmResolver.resolve(credential, cryptosuite).getOrElse { return Err(it) }
            if (!cryptosuiteSigner.supports(signatureAlgorithm)) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Cryptosuite '$cryptosuite' does not support selected holder-key algorithm $signatureAlgorithm"))
            }
            val keyAlias = credential.holderKeyRef?.takeIf { it.isNotBlank() }
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "OID4VP Data Integrity holder key reference is missing"))
            val keyRef = secureComponentCryptoSurface.ensureKey(walletUnitId, SecureComponentUsage.WALLET_CREDENTIAL_PROOF, signatureAlgorithm, keyAlias).getOrElse { return Err(it) }
            val expectedJoseAlgorithm = signatureAlgorithm.expectedJoseAlgorithm()
            if (!keyRef.algorithm.equals(expectedJoseAlgorithm, ignoreCase = true)) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "WSCA holder key '${keyRef.keyId}' reports algorithm '${keyRef.algorithm}', expected '$expectedJoseAlgorithm'"))
            }
            if (keyRef.walletUnitId != null && keyRef.walletUnitId != walletUnitId) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "WSCA holder key '${keyRef.keyId}' is bound to a different wallet unit"))
            }
            PreparedData(credential, vc, classification.version, holderId, verificationMethod, cryptosuite, cryptosuiteSigner, signatureAlgorithm, keyRef)
        }
        val first = prepared.first()
        val holderIds = prepared.mapNotNull { it.holderId }.distinct()
        val unsecured = buildJsonObject {
            putJsonArray("@context") {
                if (first.version == VcdmVersion.V1_1) {
                    // The VCDM 1.1 base context does not define the Data Integrity proof terms, and the proof
                    // configuration is canonicalised under the presentation's own contexts.
                    add(JsonPrimitive(VcdmProfiles.V1_1_CONTEXT))
                    add(JsonPrimitive(DATA_INTEGRITY_V2_CONTEXT))
                } else {
                    add(JsonPrimitive(VcdmProfiles.V2_0_CONTEXT))
                }
            }
            putJsonArray("type") { add(JsonPrimitive("VerifiablePresentation")) }
            if (holderIds.size == 1 && prepared.all { it.holderId != null }) put("holder", holderIds.single())
            putJsonArray("verifiableCredential") { prepared.forEach { add(it.vc) } }
        }
        val proofs = mutableListOf<PlannedProof>()
        val seenBindings = mutableSetOf<Pair<String, String>>()
        for (item in prepared) {
            val binding = item.keyRef.keyId to item.verificationMethod
            if (!seenBindings.add(binding)) continue
            val proofConfig = DataIntegrityProof(
                cryptosuite = item.cryptosuite,
                proofPurpose = ProofPurpose.AUTHENTICATION,
                verificationMethod = item.verificationMethod,
                proofValue = "",
                created = created ?: Clock.System.now().toString(),
                domain = audience,
                challenge = nonce,
            )
            val signingInput = signingInput(item.cryptosuiteSigner, unsecured, proofConfig, item.signatureAlgorithm).getOrElse { return Err(it) }
            proofs += PlannedProof(
                item = item,
                proofConfig = proofConfig,
                signingRequest =
                    WscaSigningRequest(
                        walletUnitId = walletUnitId,
                        keyRef = item.keyRef,
                        signingInput = signingInput,
                        operationBinding = operationBinding,
                        audience = audience,
                        nonce = nonce,
                    ),
            )
        }
        return Ok(PlannedPresentation(unsecured, credentials, proofs))
    }

    private class PlannedProof(
        val item: PreparedData,
        val proofConfig: DataIntegrityProof,
        val signingRequest: WscaSigningRequest,
    )

    private class PlannedPresentation(
        val unsecured: JsonObject,
        val credentials: List<SelectedCredential>,
        val proofs: List<PlannedProof>,
    )

    private data class PreparedData(
        val credential: SelectedCredential,
        val vc: JsonObject,
        val version: VcdmVersion,
        val holderId: String?,
        val verificationMethod: String,
        val cryptosuite: String,
        val cryptosuiteSigner: Oid4vpDataIntegrityCryptosuiteSigner,
        val signatureAlgorithm: SignatureAlgorithm,
        val keyRef: com.sphereon.wallet.unit.WalletAttestedKeyRef,
    )

    private fun encodeProof(proof: DataIntegrityProof): JsonElement =
        buildJsonObject {
            put("type", proof.type)
            put("cryptosuite", proof.cryptosuite)
            put("proofPurpose", proof.proofPurpose.value)
            put("verificationMethod", proof.verificationMethod)
            put("proofValue", proof.proofValue)
            proof.created?.let { put("created", it) }
            proof.domain?.let { put("domain", it) }
            proof.challenge?.let { put("challenge", it) }
        }

    private fun SignatureAlgorithm.expectedJoseAlgorithm(): String =
        when (this) {
            SignatureAlgorithm.ED25519 -> "EdDSA"
            SignatureAlgorithm.ECDSA_SHA256 -> "ES256"
            SignatureAlgorithm.ECDSA_SHA384 -> "ES384"
            else -> throw IllegalArgumentException("Unsupported OID4VP Data Integrity holder-key algorithm $this")
        }
}

/** The `domain` of a Data Integrity presentation: the verifier `client_id`, or the `ia:` audience inside Interactive Authorization. */
private fun ResolvedOid4vpRequest.dataIntegrityAudience(): IdkResult<String, IdkError> =
    presentationAudience(com.sphereon.openid.oid4vp.common.CredentialFormat.LDP_VC.value)?.let { Ok(it) }
        ?: Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "OID4VP Data Integrity holder binding requires a presentation audience"))
