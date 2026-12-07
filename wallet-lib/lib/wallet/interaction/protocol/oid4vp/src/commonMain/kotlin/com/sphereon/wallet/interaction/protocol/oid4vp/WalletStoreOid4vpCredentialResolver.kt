/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.SelectedCredential
import com.sphereon.openid.oid4vp.holder.HolderJwtVpSigningIdentifier
import com.sphereon.openid.oid4vp.holder.credentialDisclosurePathOptions
import com.sphereon.wallet.credential.CredentialBindingRef
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialMetadata
import com.sphereon.wallet.credential.CredentialMetadataFilter
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.CredentialValidityState
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.WalletHolderIdentityResolver
import com.sphereon.wallet.WalletHolderVerificationMethodResolver
import com.sphereon.wallet.interaction.WalletCandidateDisclosure
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletRequestedClaim
import com.sphereon.wallet.interaction.toDiagnosticDetails
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlin.time.Clock

/** Verifies the exact credential proof against keys admitted by one requested federation path. */
fun interface Oid4vpCredentialAuthorityMatcher {
    suspend fun matches(context: WalletInteractionContext, instance: com.sphereon.wallet.credential.CredentialInstance, query: DcqlCredentialQuery): Boolean

    /** Returns a matcher whose trust-derived memoization, if any, is limited to one resolver invocation. */
    fun forOperation(): Oid4vpCredentialAuthorityMatcher = this
}

class WalletStoreOid4vpCredentialResolver(
    private val credentialStore: WalletCredentialStore,
    private val holderIdentityResolver: WalletHolderIdentityResolver = WalletHolderIdentityResolver.none,
    private val holderVerificationMethodResolver: WalletHolderVerificationMethodResolver? = null,
    private val credentialClaimValuesResolver: WalletCredentialClaimValuesResolver? = null,
    /**
     * Resolves the `@context` documents of held W3C credentials to expand their types for `type_values` matching.
     * Pass the same loader the wallet used to verify the credential's proof when it received it, so every credential
     * the wallet accepted can also be matched. The default serves the IDK's bundled contexts only and never fetches;
     * with it, a credential that cites any other context cannot be matched and is not offered.
     */
    w3cTypeContextLoader: LinkedDataDocumentLoader = W3cTypeValuesMatcher.bundledContextLoader(),
    private val authorityMatcher: Oid4vpCredentialAuthorityMatcher? = null,
) : Oid4vpCredentialCandidateResolver,
    Oid4vpSelectedCredentialResolver,
    Oid4vpPresentationSecurityContextResolver {
    private val w3cTypeValuesMatcher = W3cTypeValuesMatcher(w3cTypeContextLoader)

    override suspend fun candidateCredentialIds(
        context: WalletInteractionContext,
        resolvedRequest: ResolvedOid4vpRequest,
    ): Map<String, List<String>> {
        val operationMatcher = authorityMatcher?.forOperation()
        return resolvedRequest.dcqlQuery
            ?.credentials
            .orEmpty()
            .associate { query ->
                query.id to candidateMetadata(context, resolvedRequest, query, operationMatcher).map { it.credentialRecordId }
            }
    }

    override suspend fun candidateDisclosures(
        context: WalletInteractionContext,
        resolvedRequest: ResolvedOid4vpRequest,
        candidateCredentialIds: Map<String, List<String>>,
    ): Map<String, List<WalletCandidateDisclosure>> {
        val operationMatcher = authorityMatcher?.forOperation()
        val now = Clock.System.now()
        return resolvedRequest.dcqlQuery?.credentials.orEmpty()
            .filter { CredentialFormat.fromValueLenient(it.format)?.hasOid4vpDisclosurePreview() == true }
            .associate { query ->
                // Opened one after another: each open reads the credential store, which is not assumed to
                // take concurrent reads from one interaction.
                query.id to candidateCredentialIds[query.id].orEmpty().map { id ->
                    // A candidate that cannot be opened or previewed gets no preview, which blocks approving
                    // it, rather than failing the request that the other candidates may still answer.
                    val paths =
                        try {
                            openSelectedInstance(context, resolvedRequest, query, id, now, operationMatcher, verified = false)
                                ?.disclosedClaimPaths(resolvedRequest, query.id, credentialClaimValuesResolver)
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (failure: Exception) {
                            context.diagnostics.warn("oid4vp.candidate_disclosure_failed", context.sessionId, failure.toDiagnosticDetails())
                            null
                        }
                    WalletCandidateDisclosure(
                        credentialId = id,
                        disclosedClaims = paths.orEmpty().map { WalletRequestedClaim(path = it) },
                        satisfiesFully = paths != null,
                    )
                }
            }
    }

    override suspend fun resolveSelectedCredentials(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedRequest: ResolvedOid4vpRequest,
        selectedCredentialIdsByRequirement: Map<String, List<String>>,
    ): List<SelectedCredential> =
        resolveSelection(context, state, resolvedRequest, selectedCredentialIdsByRequirement, verified = true)

    override suspend fun resolveSelectedCredentialsForPreparation(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedRequest: ResolvedOid4vpRequest,
        selectedCredentialIdsByRequirement: Map<String, List<String>>,
    ): List<SelectedCredential> =
        resolveSelection(context, state, resolvedRequest, selectedCredentialIdsByRequirement, verified = false)

    private suspend fun resolveSelection(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedRequest: ResolvedOid4vpRequest,
        selectedCredentialIdsByRequirement: Map<String, List<String>>,
        verified: Boolean,
    ): List<SelectedCredential> {
        val operationMatcher = authorityMatcher?.forOperation()
        val queries = resolvedRequest.dcqlQuery?.credentials.orEmpty()
        val approvedRequirements = state.credentialSelection?.requirements.orEmpty().associateBy { it.id }
        val selectedCredentials = mutableListOf<SelectedCredential>()
        val now = Clock.System.now()

        for (query in queries) {
            for (credentialRecordId in selectedCredentialIdsByRequirement[query.id].orEmpty().distinct()) {
                val opened = openSelectedInstance(context, resolvedRequest, query, credentialRecordId, now, operationMatcher, verified)
                    ?: error("Credential record '$credentialRecordId' has no presentable instance of the requested type")
                val instance = opened.instance
                val requirement = approvedRequirements[query.id]
                val approved = requirement?.candidateDisclosures?.find { it.credentialId == credentialRecordId }
                // Once the session recorded previews for a requirement, a credential is shared only against the
                // preview the holder approved. One without a row was never shown, so it fails closed. A state
                // that carries no selection for the query (a direct resolution, a nested request) has nothing to
                // compare against and is resolved as before.
                val previewRequired = CredentialFormat.fromValueLenient(query.format)?.hasOid4vpDisclosurePreview() == true
                if (approved == null && previewRequired && requirement?.candidateDisclosures?.isNotEmpty() == true) {
                    throw Oid4vpDisclosurePreviewMismatchException(
                        "Credential record '$credentialRecordId' has no approved preview for query '${query.id}'",
                    )
                }
                if (approved != null) {
                    val current = opened.disclosedClaimPaths(resolvedRequest, query.id, credentialClaimValuesResolver)
                    if (!approved.satisfiesFully || current != approved.disclosedClaims.map { it.path }) {
                        throw Oid4vpDisclosurePreviewMismatchException(
                            "Credential record '$credentialRecordId' no longer matches the preview for query '${query.id}'",
                        )
                    }
                }
                val holderVerificationMethod =
                    if (instance.format.isHolderBoundVcdm()) {
                        val resolver = holderVerificationMethodResolver
                            ?: error("OID4VP VCDM selection requires an explicit holder signing-identifier association")
                        val holderKeyRef = instance.holderKeyRef
                            ?: error("VCDM credential '${instance.id}' holder key reference is missing")
                        val configuredMethod = resolver.resolve(context.walletUnitId, holderKeyRef)
                            ?: error("VCDM credential '${instance.id}' holder verification-method association is missing")
                        val storedMethod = holderKeyRef.kid
                            ?: error("VCDM credential '${instance.id}' did not persist its holder verification method")
                        if (configuredMethod.value != storedMethod) {
                            error("VCDM credential '${instance.id}' holder verification-method association changed after storage")
                        }
                        configuredMethod
                    } else {
                        null
                    }
                selectedCredentials +=
                    SelectedCredential(
                        credentialQueryId = query.id,
                        credentialId = instance.id,
                        presentation = instance.presentationElement(),
                        credentialFormat = instance.format,
                        holderKeyRef = instance.holderKeyRef?.alias,
                        holderId = selectedHolderId(context.walletUnitId, instance),
                        holderVerificationMethod = holderVerificationMethod?.value,
                        holderJwtVpSigningIdentifier = holderVerificationMethod?.toJwtVpSigningIdentifier(),
                        holderSigningAlgorithm = holderVerificationMethod?.signingAlgorithm,
                        dataIntegrityCryptosuite =
                            if (instance.format.isDataIntegrity) {
                                selectDataIntegrityCryptosuite(resolvedRequest, instance.format, requireNotNull(holderVerificationMethod))
                            } else {
                                null
                            },
                    )
            }
        }

        return selectedCredentials
    }

    private suspend fun openSelectedInstance(
        context: WalletInteractionContext,
        request: ResolvedOid4vpRequest,
        query: DcqlCredentialQuery,
        credentialRecordId: String,
        now: kotlin.time.Instant,
        operationMatcher: Oid4vpCredentialAuthorityMatcher?,
        verified: Boolean,
    ): OpenedOid4vpInstance? {
        val envelope = credentialStore.requireEnvelope(context.walletUnitId, credentialRecordId)
        return if (query.normalizedTrustedAuthorities == null) {
            envelope.openPresentableOid4vpInstance(now, query, opener(context.walletUnitId, envelope, verified))
        } else {
            eligibleInstance(context, request, query, envelope, now, operationMatcher, verified)
        }
    }

    override suspend fun resolve(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Oid4vpPresentationSecurityContext =
        Oid4vpPresentationSecurityContext(
            keyRef = context.securityAttribute(Oid4vpPresentationSecurityAttributes.KEY_REF),
            walletUnitId = context.securityAttribute(Oid4vpPresentationSecurityAttributes.WALLET_UNIT_ID),
            walletAccountId = context.securityAttribute(Oid4vpPresentationSecurityAttributes.WALLET_ACCOUNT_ID),
            activationDecisionId = context.securityAttribute(Oid4vpPresentationSecurityAttributes.ACTIVATION_DECISION_ID),
            operationType = context.securityAttribute(Oid4vpPresentationSecurityAttributes.OPERATION_TYPE),
            operationBinding = context.securityAttribute(Oid4vpPresentationSecurityAttributes.OPERATION_BINDING),
            operationHash = context.securityAttribute(Oid4vpPresentationSecurityAttributes.OPERATION_HASH),
            nonce = context.securityAttribute(Oid4vpPresentationSecurityAttributes.NONCE),
        )

    override suspend fun recordPresentationSubmitted(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedRequest: ResolvedOid4vpRequest,
        selectedCredentialIdsByRequirement: Map<String, List<String>>,
        selectedCredentials: List<SelectedCredential>,
    ) {
        if (selectedCredentials.isEmpty() || selectedCredentialIdsByRequirement.isEmpty()) return

        val selectedInstanceIdsByRequirement =
            selectedCredentials
                .groupBy { it.credentialQueryId }
                .mapValues { (_, credentials) -> credentials.map { it.credentialId }.toSet() }
        val selectedRequirementIdsByRecordAndInstance = linkedMapOf<String, MutableMap<String, MutableSet<String>>>()
        for ((requirementId, credentialRecordIds) in selectedCredentialIdsByRequirement) {
            val selectedInstanceIds = selectedInstanceIdsByRequirement[requirementId].orEmpty()
            if (selectedInstanceIds.isEmpty()) continue
            for (credentialRecordId in credentialRecordIds.distinct()) {
                val requirementIdsByInstance = selectedRequirementIdsByRecordAndInstance.getOrPut(credentialRecordId) { linkedMapOf() }
                for (instanceId in selectedInstanceIds) {
                    requirementIdsByInstance.getOrPut(instanceId) { linkedSetOf() }.add(requirementId)
                }
            }
        }
        if (selectedRequirementIdsByRecordAndInstance.isEmpty()) return
        val verifierRef = resolvedRequest.verifierInfo.clientId.toVerifierRef()
        val boundAt = Clock.System.now()
        for ((credentialRecordId, requirementIdsByInstance) in selectedRequirementIdsByRecordAndInstance) {
            val updateResult =
                credentialStore.updateCredentialEnvelope(context.walletUnitId, credentialRecordId) { record ->
                    if (record.instances.none { it.id in requirementIdsByInstance }) return@updateCredentialEnvelope record
                    record.copy(
                        instances =
                            record.instances.map { instance ->
                                val presentationIds = requirementIdsByInstance[instance.id].orEmpty()
                                if (presentationIds.isEmpty()) {
                                    instance
                                } else {
                                    instance.copy(
                                        bindingRefs =
                                            instance.bindingRefs +
                                                presentationIds.map { presentationId ->
                                                    CredentialBindingRef(
                                                        verifierRef = verifierRef,
                                                        boundAt = boundAt,
                                                        presentationId = presentationId,
                                                        interactionId = context.sessionId.value,
                                                    )
                                                },
                                        updatedAt = boundAt,
                                    )
                                }
                            },
                        updatedAt = boundAt,
                        syncState = record.syncState.copy(localRevision = record.syncState.localRevision + 1),
                    )
                }
            if (updateResult.isErr) error("Failed to update wallet presentation history: ${updateResult.error.code}")
            if (updateResult.value == null) error("Failed to update wallet presentation history: credential record is unavailable")
        }
    }

    private suspend fun candidateMetadata(
        context: WalletInteractionContext,
        resolvedRequest: ResolvedOid4vpRequest,
        query: DcqlCredentialQuery,
        operationMatcher: Oid4vpCredentialAuthorityMatcher?,
    ): List<CredentialMetadata> {
        val walletUnitId = context.walletUnitId
        val requestedTypeRefs = query.credentialTypeRefs()
        val metadata =
            if (requestedTypeRefs.isNotEmpty()) {
                val collected = linkedMapOf<String, CredentialMetadata>()
                for (ref in requestedTypeRefs) {
                    val result = credentialStore.findByCredentialTypeRef(walletUnitId, ref)
                    if (result.isErr) error("Failed to query wallet credential metadata: ${result.error.code}")
                    for (candidate in result.value) {
                        collected[candidate.credentialRecordId] = candidate
                    }
                }
                collected.values.toList()
            } else {
                val format = CredentialFormat.fromValueLenient(query.format)
                val result =
                    credentialStore.listMetadata(
                        walletUnitId = walletUnitId,
                        filter =
                            CredentialMetadataFilter(
                                formats = format?.let { setOf(it) }.orEmpty(),
                                lifecycleStates = setOf(CredentialLifecycleState.ACTIVE),
                            ),
                    )
                if (result.isErr) error("Failed to query wallet credential metadata: ${result.error.code}")
                result.value
            }

        val now = Clock.System.now()
        val candidates = mutableListOf<CredentialMetadata>()
        val typeConstrained = w3cTypeValuesMatcher.constrains(query)
        for (candidate in metadata) {
            if (!candidate.isPresentationCandidate()) continue
            if (query.normalizedTrustedAuthorities != null) {
                val envelope = credentialStore.requireEnvelope(walletUnitId, candidate.credentialRecordId)
                if (eligibleInstance(context, resolvedRequest, query, envelope, now, operationMatcher) != null) candidates += candidate
                continue
            }
            // Matching reads a body only for an mdoc (its signed validity), for claims and for W3C type_values, and then
            // only the body of the copy that would be presented: the checks below apply to that copy alone.
            val presentable = if (candidate.format.isMdoc || query.claims != null || typeConstrained) {
                val envelope = credentialStore.requireEnvelope(walletUnitId, candidate.credentialRecordId)
                envelope.openPresentableOid4vpInstance(now, query, opener(walletUnitId, envelope))
            } else {
                null
            }
            val presentableInstance = presentable?.instance
            if (typeConstrained && !w3cTypeValuesMatcher.matches(query, presentableInstance)) continue
            if (candidate.format.isMdoc) {
                if (presentableInstance == null) continue
            }
            if (query.claims != null) {
                val claimResolver = credentialClaimValuesResolver ?: continue
                val opened = presentable ?: continue
                val matchesOption =
                    resolvedRequest.credentialDisclosurePathOptionsOrEmpty(query.id).any { option ->
                        option.all { path -> claimResolver.containsDisclosurePath(opened.record, opened.instance.id, path) }
                    }
                if (!matchesOption) continue
            }
            candidates += candidate
        }
        return candidates
    }

    private suspend fun eligibleInstance(
        context: WalletInteractionContext,
        request: ResolvedOid4vpRequest,
        query: DcqlCredentialQuery,
        envelope: CredentialRecord,
        now: kotlin.time.Instant,
        operationMatcher: Oid4vpCredentialAuthorityMatcher?,
        verified: Boolean = false,
    ): OpenedOid4vpInstance? {
        val matcher = operationMatcher ?: return null
        val typeConstrained = w3cTypeValuesMatcher.constrains(query)
        // The newest copy that passes every check is the one presented, so copies are opened newest first and the
        // search stops at the first that passes; an older copy is opened only when every newer one failed a check.
        return envelope.openPresentableOid4vpInstance(now, query, opener(context.walletUnitId, envelope, verified)) accepts@{ opened ->
            val instance = opened.instance
            if (typeConstrained && !w3cTypeValuesMatcher.matches(query, instance)) return@accepts false
            if (query.claims != null) {
                val claims = credentialClaimValuesResolver ?: return@accepts false
                if (!request.credentialDisclosurePathOptionsOrEmpty(query.id).any { option ->
                        option.all { claims.containsDisclosurePath(opened.record, instance.id, it) }
                    }) return@accepts false
            }
            matcher.matches(context, instance, query)
        }
    }

    /**
     * Opens the record with the body of one instance, for [openPresentableOid4vpInstance]. [verified] reads with every
     * store check ([WalletCredentialStore.getVerifiedCredentialWithInstanceBody]); only the read of the copy to be
     * presented asks for it.
     */
    private fun opener(
        walletUnitId: String,
        envelope: CredentialRecord,
        verified: Boolean = false,
    ): suspend (com.sphereon.wallet.credential.CredentialInstance) -> CredentialRecord =
        { instance -> credentialStore.requireCredentialWithInstanceBody(walletUnitId, envelope.id, instance.id, verified) }

    private suspend fun WalletCredentialStore.requireEnvelope(
        walletUnitId: String,
        credentialRecordId: String,
    ): CredentialRecord {
        val result = getCredentialEnvelope(walletUnitId, credentialRecordId)
        if (result.isErr) error("Failed to open wallet credential '$credentialRecordId': ${result.error.code}")
        return result.value ?: error("Wallet credential '$credentialRecordId' was not found")
    }

    private suspend fun WalletCredentialStore.requireCredentialWithInstanceBody(
        walletUnitId: String,
        credentialRecordId: String,
        credentialInstanceId: String,
        verified: Boolean,
    ): CredentialRecord {
        val result =
            if (verified) {
                getVerifiedCredentialWithInstanceBody(walletUnitId, credentialRecordId, credentialInstanceId)
            } else {
                getCredentialWithInstanceBody(walletUnitId, credentialRecordId, credentialInstanceId)
            }
        if (result.isErr) error("Failed to open wallet credential '$credentialRecordId': ${result.error.code}")
        return result.value ?: error("Wallet credential '$credentialRecordId' was not found")
    }

    private suspend fun selectedHolderId(
        walletUnitId: String,
        instance: com.sphereon.wallet.credential.CredentialInstance,
    ): String? {
        val format = instance.format
        if (!format.isHolderBoundVcdm()) return null
        val holderKeyRef = instance.holderKeyRef ?: error("VCDM credential '${instance.id}' holder key reference is missing")
        return holderIdentityResolver.resolve(walletUnitId, holderKeyRef)
            ?.takeIf { it.isNotBlank() }
            ?: error("VCDM credential '${instance.id}' holder identifier is missing")
    }
}

/**
 * Candidate matching uses the same ordered DCQL claim options as holder response creation. The
 * existing format-specific claim resolver provides namespace/element paths for mdoc and flattened
 * paths for SD-JWT; claim values are compared only in memory and are never placed in interaction
 * state or candidate projections.
 */
private fun ResolvedOid4vpRequest.credentialDisclosurePathOptionsOrEmpty(credentialQueryId: String): List<List<List<JsonElement>>> =
    runCatching { credentialDisclosurePathOptions(credentialQueryId) }.getOrNull().orEmpty()

internal fun Map<String, JsonElement>.containsDisclosurePath(
    path: List<JsonElement>,
): Boolean {
    val first = path.firstOrNull() as? JsonPrimitive ?: return false
    if (!first.isString) return false
    val firstValue = this[first.content] ?: return false
    return firstValue.containsDisclosurePath(path.drop(1))
}

private fun JsonElement.containsDisclosurePath(path: List<JsonElement>): Boolean {
    var selected = listOf(this)
    for (component in path) {
        val next = mutableListOf<JsonElement>()
        for (value in selected) {
            when {
                component == JsonNull -> {
                    val array = value as? JsonArray ?: return false
                    next.addAll(array)
                }
                component is JsonPrimitive && component.isString -> {
                    val objectValue = value as? JsonObject ?: return false
                    objectValue[component.content]?.let(next::add)
                }
                component is JsonPrimitive -> {
                    val index = component.intOrNull?.takeIf { it >= 0 } ?: return false
                    val array = value as? JsonArray ?: return false
                    array.getOrNull(index)?.let(next::add)
                }
                else -> return false
            }
        }
        selected = next
        if (selected.isEmpty()) return false
    }
    return selected.isNotEmpty()
}

/**
 * The VCDM credential formats the wallet holds and presents with a holder signing-identifier association:
 * `jwt_vc_json`, `jwt_vc_json-ld` and `ldp_vc` (VCDM 1.1) and `vc`, `vc+jwt` and `vc+cose` (VCDM 2.0).
 */
private fun CredentialFormat.isHolderBoundVcdm(): Boolean =
    this == CredentialFormat.JWT_VC_JSON || this == CredentialFormat.JWT_VC_JSON_LD || this == CredentialFormat.VC_JWT ||
        this == CredentialFormat.VC_COSE || isDataIntegrity

private fun selectDataIntegrityCryptosuite(
    resolvedRequest: ResolvedOid4vpRequest,
    format: CredentialFormat,
    holderMethod: com.sphereon.wallet.credential.WalletHolderVerificationMethod,
): String {
    val compatible =
        when (holderMethod.signingAlgorithm) {
            SignatureAlgorithm.ED25519 -> listOf("eddsa-rdfc-2022", "eddsa-jcs-2022")
            SignatureAlgorithm.ECDSA_SHA256,
            SignatureAlgorithm.ECDSA_SHA384,
            -> listOf("ecdsa-rdfc-2019")
            else -> error("OID4VP Data Integrity does not support holder key algorithm ${holderMethod.signingAlgorithm}")
        }
    val verifierAllowlist =
        resolvedRequest.clientMetadata
            ?.vpFormatsSupported
            ?.get(format.value)
            ?.cryptosuiteValues
    return compatible.firstOrNull { verifierAllowlist == null || it in verifierAllowlist }
        ?: error("OID4VP verifier and holder key have no mutually supported Data Integrity cryptosuite")
}

private fun com.sphereon.wallet.credential.WalletHolderVerificationMethod.toJwtVpSigningIdentifier(): HolderJwtVpSigningIdentifier =
    when (kind) {
        com.sphereon.wallet.credential.WalletHolderIdentifierKind.DID_VERIFICATION_METHOD ->
            HolderJwtVpSigningIdentifier.DidVerificationMethod(value)
        com.sphereon.wallet.credential.WalletHolderIdentifierKind.JWKS_KID ->
            HolderJwtVpSigningIdentifier.JwksKid(value)
        com.sphereon.wallet.credential.WalletHolderIdentifierKind.MANAGED_KID ->
            HolderJwtVpSigningIdentifier.ManagedKid(value)
        com.sphereon.wallet.credential.WalletHolderIdentifierKind.X509 ->
            HolderJwtVpSigningIdentifier.X509(value, certificateChain)
    }

private fun com.sphereon.wallet.credential.CredentialInstance.presentationElement(): JsonElement {
    val raw = requireRaw()
    if (!format.isDataIntegrity) return JsonPrimitive(raw)
    val parsed = try {
        Json.parseToJsonElement(raw)
    } catch (expected: Exception) {
        error("Data Integrity credential '$id' is not valid JSON: ${expected.message}")
    }
    require(parsed is JsonObject) { "Data Integrity credential '$id' must be a JSON object" }
    return parsed
}

private fun WalletInteractionContext.securityAttribute(key: String): String? = attributes[key]?.takeIf { it.isNotBlank() }

internal fun DcqlCredentialQuery.credentialTypeRefs(): Set<CredentialTypeRef> {
    val format = CredentialFormat.fromValueLenient(format)

    return buildSet {
        val sdJwtFormat = format?.takeIf { it.isSdJwt } ?: CredentialFormat.SD_JWT_VC
        val vctValues = meta["vct_values"]
        if (vctValues is JsonArray) {
            for (entry in vctValues) {
                if (entry is JsonPrimitive && entry.isString) {
                    add(
                        CredentialTypeRef(
                            format = sdJwtFormat,
                            kind = CredentialTypeRefKind.SD_JWT_VCT,
                            value = entry.content,
                            source = CredentialTypeRefSource.IMPORT_METADATA,
                            primary = true,
                        ),
                    )
                }
            }
        }

        val doctypeValue = meta["doctype_value"]
        if (doctypeValue is JsonPrimitive && doctypeValue.isString) {
            add(
                CredentialTypeRef(
                    format = CredentialFormat.MSO_MDOC,
                    kind = CredentialTypeRefKind.MDOC_DOCTYPE,
                    value = doctypeValue.content,
                    source = CredentialTypeRefSource.IMPORT_METADATA,
                    primary = true,
                ),
            )
        }

        // `type_values` carry expanded type IRIs (OpenID4VP 1.0 Appendix B.1.1) while stored type references keep the
        // types as the credential writes them, so they never select store entries; the W3C candidates of such a query
        // come from the format listing and are filtered by their expanded types (see W3cTypeValuesMatcher).
        val w3cFormat = format?.takeUnless { it.isSdJwt || it.isMdoc } ?: CredentialFormat.JWT_VC_JSON
        addAll(
            credentialW3cTypeRefs(
                format = w3cFormat,
                types = jsonStringList(meta["types"]),
            ),
        )
    }
}

private fun CredentialMetadata.isPresentationCandidate(): Boolean =
    activeInstanceCount > 0 &&
        lifecycleSummary.lifecycleState == CredentialLifecycleState.ACTIVE &&
        lifecycleSummary.validityState != CredentialValidityState.NOT_YET_VALID &&
        lifecycleSummary.validityState != CredentialValidityState.EXPIRED

private fun credentialW3cTypeRefs(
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
                source = CredentialTypeRefSource.IMPORT_METADATA,
                primary = it == primaryType,
            )
        }.toSet()
}

private fun jsonStringList(element: JsonElement?): List<String> =
    when (element) {
        is JsonArray -> element.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
        is JsonPrimitive -> element.contentOrNull?.let(::listOf).orEmpty()
        else -> emptyList()
    }

private fun String.toVerifierRef(): IdentifierRef {
    val verifierType = if (startsWith("did:")) IdentifierType.DID else IdentifierType("https")
    return IdentifierRef(type = verifierType, value = this)
}
