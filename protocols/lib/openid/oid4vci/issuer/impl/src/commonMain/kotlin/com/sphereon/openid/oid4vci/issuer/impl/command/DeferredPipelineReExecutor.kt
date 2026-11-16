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

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.Err
import com.sphereon.data.store.credential.design.CredentialDesignService
import com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector
import com.sphereon.data.store.credential.design.impl.mapper.Oid4vciDesignMapper
import com.sphereon.data.store.credential.design.model.ClaimPresentation
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.common.model.CredentialResponse
import com.sphereon.openid.oid4vci.common.model.CredentialResponseItem
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SdPolicy
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.spi.IssuerFederationEntityResolver
import com.sphereon.openid.oid4vci.issuer.store.CredentialIssuanceSessionStore
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * File-private helper that owns the pipeline re-execution flow on
 * `/deferred_credential`. Pulled out of [HandleDeferredCredentialRequestCommandImpl] so the
 * command class stays at a single concern (status routing + access-token validation + entry
 * lifecycle) while the multi-step re-execution machinery sits in its own testable unit.
 *
 * Instantiated only when an OID4VCI lifecycle hook is wired in; EDK binds the connector-backed
 * implementation while pure-IDK sessions without a lifecycle correlation id fall through.
 */
class DeferredPipelineReExecutor(
    private val deferredStore: DeferredCredentialStore,
    private val sessionStore: CredentialIssuanceSessionStore,
    private val attributeContributor: CredentialAttributeContributor,
    private val lifecycleHook: Oid4vciIssuanceLifecycleHook,
    private val issuerConfigProvider: Oid4vciIssuerConfigProvider,
    private val formatHandlers: Set<CredentialFormatHandler>,
    private val credentialDesignService: CredentialDesignService?,
    private val tenantIdProvider: () -> String?,
    private val businessModeProvider: () -> String? = { null },
    private val federationEntityResolver: IssuerFederationEntityResolver? = null,
    private val issuanceDesignVersionSelector: IssuanceDesignVersionSelector? = null,
    private val governedContentValidatorFactory: com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory? = null,
    private val governedCredentialTransformerFactory: com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformerFactory? = null,
) {
    /**
     * Run the DEFERRED pipeline phase, re-check completeness, and if every binding is complete
     * and not awaiting approval dispatch the matching [CredentialFormatHandler]. Returns:
     * - `null` when the session has no pipeline binding, or any pipeline step / format-handler
     *   step short-circuits; the caller falls back to the 202 response
     * - `Ok(CredentialResponse)` carrying the credential when re-execution succeeds
     *
     * Re-execution failures (ContributeAttributesCommand returning Err, format handler erroring,
     * the format handler signalling `deferred = true` again) are intentionally swallowed so a
     * transient source-side issue keeps the deferred poll alive.
     */
    suspend fun attempt(
        entry: DeferredCredentialEntry,
        tokenContext: ValidatedTokenContext,
    ): IdkResult<CredentialResponse, IdkError>? {
        val session = sessionStore.get(entry.issuanceSessionId).getOrElse { null }
        val correlationId = session?.lifecycleCorrelationId
        return when {
            session == null || correlationId == null -> null
            !runDeferredPhaseAndPipelineIsReady(correlationId, session.sessionId) -> null
            else -> issueCredential(entry, tokenContext, session)
        }
    }

    private suspend fun runDeferredPhaseAndPipelineIsReady(
        correlationId: String,
        protocolSessionId: String,
    ): Boolean {
        val contributeResult =
            lifecycleHook.recordPhase(
                Oid4vciPhaseLifecycleArgs(
                    correlationId = correlationId,
                    protocolSessionId = protocolSessionId,
                    phase = Oid4vciIssuancePhase.DEFERRED,
                ),
            )
        if (contributeResult.isErr) {
            return false
        }
        val verdictsResult =
            lifecycleHook.evaluateCompleteness(
                Oid4vciCompletenessLifecycleArgs(correlationId = correlationId),
            )
        if (verdictsResult.isErr) {
            return false
        }
        val verdict = verdictsResult.value
        return !verdict.shouldDefer && !verdict.awaitingApproval && verdict.missingRequiredClaims.isEmpty()
    }

    private suspend fun issueCredential(
        entry: DeferredCredentialEntry,
        tokenContext: ValidatedTokenContext,
        session: IssuanceSession,
    ): IdkResult<CredentialResponse, IdkError>? {
        val correlationId = session.lifecycleCorrelationId ?: return null
        // A deferred credential carries no holder key and was not reserved when the request deferred, so a session bound
        // to an invitation is never signed here: one invitation yields one credential, decided before signing.
        if (session.boundUsageToken != null) return null
        issuerConfigProvider.prepare()
        val inputs = prepareDispatchInputs(entry, tokenContext, session) ?: return null
        if (entry.designSelection == null || session.designSelections?.get(inputs.configId) != entry.designSelection) {
            return persistDeferredDesignFailure(deferredStore, entry,
                com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.ISSUANCE_DESIGN_REBIND_REQUIRED)
        }
        val tenantId = tenantIdProvider() ?: return null
        val resolvedDesign = resolveSessionIssuanceDesign(credentialDesignService, session, tenantId, inputs.configId, inputs.configuration.format, governedContentValidatorFactory)
        if (resolvedDesign.isErr) {
            if (resolvedDesign.error.category == com.sphereon.core.api.error.ErrorCategory.NOT_FOUND ||
                resolvedDesign.error.code == INVALID_CREDENTIAL_CONFIGURATION) {
                return persistDeferredDesignFailure(deferredStore, entry,
                    com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.ISSUANCE_DESIGN_REBIND_REQUIRED)
            }
            return null // A temporarily unavailable owner must remain retryable.
        }
        val designContext = resolvedDesign.value?.let { mapDesignToContext(it.design.claims) } ?: DesignContext.EMPTY
        val isSdJwt = inputs.configuration.format == com.sphereon.openid.oid4vc.common.CredentialFormat.SD_JWT_VC.value
        if (isSdJwt && designContext.claims.isNotEmpty() && typedSdPolicyProjection(designContext.claims, inputs.attributes) == null) {
            return persistDeferredDesignFailure(deferredStore, entry,
                com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.UNSUPPORTED_TYPED_SD_POLICY)
        }
        val governedValidation = prepareGovernedContent(credentialDesignService, requireNotNull(entry.designSelection), tenantId, inputs.configuration.format, governedContentValidatorFactory)
            .getOrElse { return null }
        val governedTransformer = prepareGovernedTransformer(credentialDesignService, requireNotNull(entry.designSelection), tenantId, inputs.configuration.format, governedCredentialTransformerFactory)
            .getOrElse { return null }
        if (governedValidation != null && inputs.handler !is com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatingFormatHandler) return null
        val issuanceContext = (buildIssuanceContext(inputs, tokenContext, designContext) ?: return null).copy(governedContentValidator = governedValidation, governedCredentialTransformer = governedTransformer, tenantId = tenantId)
        if (!(supportsStructuralCredentialSubject(inputs.configuration.format) && designContext.claims.isNotEmpty()) &&
            missingMandatoryClaimPaths(issuanceContext.mandatoryClaims, issuanceContext.attributes).isNotEmpty()) {
            return null
        }
        val businessMode = businessModeProvider()
        if (businessMode != "ordinary" && businessMode != "required") {
            return Err(IdkError.FORBIDDEN_ERROR(message = "issuer_business_policy_not_configured"))
        }
        com.sphereon.openid.oid4vci.issuer.lifecycle.authorizeIssuerBusinessAction(
            businessMode == "required",
            com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciBusinessAuthorizationArgs(
                session.instanceId, session.sessionId, correlationId, inputs.configId,
            ), lifecycleHook,
        ).getOrElse { return Err(it) }
        val preIssueRan =
            contributeOid4vciPhase(
                correlationId = correlationId,
                protocolSessionId = session.sessionId,
                phase = Oid4vciIssuancePhase.PRE_ISSUE,
                fields = preIssuePhaseFields(inputs, issuanceContext),
            )
        if (!preIssueRan) return null
        val response = runDispatch(entry, inputs, issuanceContext) ?: return null
        // A terminal failure (for example a refused prepared credential) is reported as is.
        if (response.isErr) return response
        val postIssuanceRan =
            contributeOid4vciPhase(
                correlationId = correlationId,
                protocolSessionId = session.sessionId,
                phase = Oid4vciIssuancePhase.POST_ISSUANCE,
                fields = response.value.toPostIssuancePhaseFields(inputs.configId),
            )
        return if (postIssuanceRan) response else null
    }

    private suspend fun prepareDispatchInputs(
        entry: DeferredCredentialEntry,
        tokenContext: ValidatedTokenContext,
        session: IssuanceSession,
    ): DispatchInputs? {
        val configId = entry.credentialConfigurationId
        val configuration = issuerConfigProvider.credentialConfigurations[configId]
        val mergedInputs = configuration?.let { mergeIssuanceInputs(session, tokenContext, configId) }
        if (configuration == null || mergedInputs == null) {
            return null
        }
        val request = CredentialRequest(credentialConfigurationId = configId, format = configuration.format)
        val handler = formatHandlers.firstOrNull { it.canHandle(request, configuration) } ?: return null
        return DispatchInputs(
            configId = configId,
            issuerInstanceId = session.instanceId,
            configuration = configuration,
            attributes = mergedInputs.attributes,
            vcdmProperties = mergedInputs.vcdmProperties,
            credentialId = mergedInputs.credentialId,
            credentialSubjects = mergedInputs.credentialSubjects,
            preparedCredential = mergedInputs.preparedCredential,
            bindHolderToCredentialSubject = mergedInputs.bindHolderToCredentialSubject,
            holderDid = entry.holderDid,
            request = request,
            handler = handler,
            deferredTransactionId = entry.transactionId,
        )
    }

    /**
     * Invoke the resolved format handler, persist the produced credential onto the entry as
     * READY, and signal that the owner should reload and atomically consume it before responding.
     *
     * The credential is persisted as READY, not DELIVERED. The command reloads this durable value
     * and performs the same READY -> DELIVERED compare-and-append used by a later wallet poll.
     */
    private suspend fun runDispatch(
        entry: DeferredCredentialEntry,
        inputs: DispatchInputs,
        issuanceContext: IssuanceContext,
    ): IdkResult<CredentialResponse, IdkError>? {
        val frozenAttributes = kotlinx.serialization.json.Json.parseToJsonElement(
            kotlinx.serialization.json.JsonObject(issuanceContext.attributes).toString(),
        ) as kotlinx.serialization.json.JsonObject
        val frozenContext = issuanceContext.copy(
            attributes = frozenAttributes,
            sdPolicies = issuanceContext.sdPolicies.toMap(),
        )
        var handlerContext = frozenContext
        val governedValidator = frozenContext.governedContentValidator
        if (governedValidator != null &&
            inputs.configuration.format == com.sphereon.openid.oid4vc.common.CredentialFormat.SD_JWT_VC.value
        ) {
            // Validate the exact frozen emitted claim set before claiming the non-retryable
            // signing boundary. The SD-JWT handler receives a no-op validator because this same
            // prepared validator has already accepted these immutable values here.
            val claims = com.sphereon.openid.oid4vci.issuer.impl.format.governedSdJwtApplicationClaims(
                frozenContext.attributes,
                frozenContext.sdPolicies,
            ).getOrElse { return null }
            governedValidator.validate(claims).getOrElse { return null }
            handlerContext = frozenContext.copy(
                governedContentValidator = com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedContentValidator { Ok(Unit) },
            )
        }
        // Claim the signing boundary with the durable owner before invoking a format handler.
        // If another poll won, this poll stays on the 202 path. Once claimed, an interrupted or
        // failed external signing operation remains ISSUING and is never retried automatically.
        deferredStore.update(entry.copy(status = DeferredCredentialStatus.ISSUING))
            .getOrElse { error ->
                if (error.code == "DEFERRED_STATE_CONFLICT") return null
                return Err(error)
            }
        val issued = inputs.handler.issueCredential(inputs.request, handlerContext)
        if (issued.isErr) {
            // A refused prepared credential never becomes valid on a retry. Move the claimed entry
            // to the terminal FAILED state instead of leaving it ISSUING.
            if (issued.error.code == com.sphereon.openid.oid4vci.issuer.impl.format.INVALID_PREPARED_CREDENTIAL) {
                return persistDeferredDesignFailure(
                    deferredStore, entry,
                    com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.INVALID_PREPARED_CREDENTIAL,
                )
            }
            return null
        }
        val envelope = issued.value.takeUnless { it.deferred } ?: return null
        val persisted =
            deferredStore.update(
                entry.copy(
                    status = DeferredCredentialStatus.READY,
                    credentialResponse = envelope.credential,
                    notificationId = envelope.notificationId ?: entry.notificationId,
                ),
            )
        return if (persisted.isErr) {
            Err(persisted.error)
        } else {
            Ok(
                CredentialResponse(
                    credentials = listOf(CredentialResponseItem(credential = envelope.credential)),
                    notificationId = envelope.notificationId,
                ),
            )
        }
    }

    /**
     * Merge the session-side attribute bag with the contributor's final-phase contributions.
     * Priority mirrors [HandleCredentialRequestCommandImpl]: preSeeded → accumulated → contributed.
     * Returns `null` if the contributor errors so the caller falls back to the 202 path.
     */
    private suspend fun mergeIssuanceInputs(
        session: IssuanceSession,
        tokenContext: ValidatedTokenContext,
        configId: String,
    ): MergedIssuanceInputs? {
        val merged = mutableMapOf<String, JsonElement>()
        session.preSeededAttributes?.let { merged.putAll(it) }
        session.accumulatedAttributes?.let { merged.putAll(it) }
        val contributed =
            attributeContributor
                .contribute(session, tokenContext, configId)
                .getOrElse { return null }
        merged.putAll(contributed.attributes)
        // A prepared credential is the complete content (the offer data fed the step that prepared
        // it), so pre-seeded and accumulated attributes are not merged into it.
        if (contributed.preparedCredential != null) {
            return MergedIssuanceInputs(
                attributes = emptyMap(),
                vcdmProperties = JsonObject(emptyMap()),
                credentialId = contributed.credentialId,
                credentialSubjects = emptyList(),
                preparedCredential = contributed.preparedCredential,
                bindHolderToCredentialSubject = contributed.bindHolderToCredentialSubject,
            )
        }
        return MergedIssuanceInputs(
            attributes = merged,
            vcdmProperties = contributed.vcdmProperties,
            credentialId = contributed.credentialId,
            credentialSubjects = contributed.credentialSubjects,
            preparedCredential = contributed.preparedCredential,
            bindHolderToCredentialSubject = contributed.bindHolderToCredentialSubject,
        )
    }

    private suspend fun contributeOid4vciPhase(
        correlationId: String,
        protocolSessionId: String,
        phase: Oid4vciIssuancePhase,
        fields: Map<String, JsonElement>,
    ): Boolean =
        lifecycleHook
            .recordPhase(
                Oid4vciPhaseLifecycleArgs(
                    correlationId = correlationId,
                    protocolSessionId = protocolSessionId,
                    phase = phase,
                    fields = fields,
                ),
            ).isOk

    private suspend fun buildIssuanceContext(
        inputs: DispatchInputs,
        tokenContext: ValidatedTokenContext,
        designContext: DesignContext,
    ): IssuanceContext? {
        val signingConfig = issuerConfigProvider.signingConfigReloadingOnMiss(inputs.configId) ?: return null
        // A validity window is optional on the direct path too. Preserve its absence so the
        // format handler omits exp rather than leaving an otherwise-ready deferred entry pending.
        val expirationInDays = signingConfig.expirationInDays
        val typedSd = inputs.configuration.format == com.sphereon.openid.oid4vc.common.CredentialFormat.SD_JWT_VC.value
        val typedSubject = supportsStructuralCredentialSubject(inputs.configuration.format) && designContext.claims.isNotEmpty()
        val policies = if (typedSd && designContext.claims.isNotEmpty())
            typedSdPolicyProjection(designContext.claims, inputs.attributes) ?: return null
        else designContext.sdPolicies
        if (typedSd && inputs.attributes.containsKey("ld") &&
            missingMandatoryTypedClaimPaths(designContext.claims.filter { it.mandatory }.map { it.path }, inputs.attributes).isNotEmpty()) return null
        if (typedSubject) {
            val subjects =
                inputs.credentialSubjects.ifEmpty {
                    inputs.preparedCredential?.let { preparedCredentialSubjects(it) ?: listOf(JsonObject(emptyMap())) }
                        ?: listOf(JsonObject(inputs.attributes))
                }
            if (subjects.any { missingMandatoryTypedClaimPaths(designContext.claims.filter { it.mandatory }.map { claim -> claim.path }, it).isNotEmpty() }) return null
        }
        // DIIP v5 Appendix B, as on the immediate path. A membership that cannot be determined
        // keeps the transaction pending, like every other re-execution failure, so the next poll
        // retries instead of issuing a credential without the required federation content.
        val federationEntityIdentifier =
            resolveIssuerFederationEntityIdentifier(federationEntityResolver, issuerConfigProvider.issuerIdentifier)
                .getOrElse { return null }
        return IssuanceContext(
            subject = tokenContext.subject,
            clientId = tokenContext.clientId,
            issuerIdentifier = issuerConfigProvider.issuerIdentifier,
            issuerInstanceId = inputs.issuerInstanceId,
            credentialConfigurationId = inputs.configId,
            credentialConfiguration = inputs.configuration,
            // Holder binding key is not stored on the deferred entry; the format handlers
            // all tolerate a null binding (cnf claim is then omitted) which is the right
            // behaviour for re-execution that didn't see a fresh proof.
            holderBindingKey = null,
            attributes = inputs.attributes,
            vcdmProperties = inputs.vcdmProperties,
            credentialId = inputs.credentialId,
            credentialSubjects = inputs.credentialSubjects,
            preparedCredential = inputs.preparedCredential,
            bindHolderToCredentialSubject = inputs.bindHolderToCredentialSubject,
            holderDid = inputs.holderDid,
            sdPolicies = policies,
            mandatoryClaims = if (typedSubject) emptySet() else designContext.mandatoryClaims,
            signingKeyAlias = signingConfig.signingKeyAlias,
            signingKeyMode = signingConfig.signingKeyMode,
            signingVerificationMethodId = signingConfig.signingVerificationMethodId,
            dataIntegrityCryptosuite = signingConfig.dataIntegrityCryptosuite,
            signingX5c = signingConfig.signingX5c,
            issuanceClockSkewInSeconds = issuerConfigProvider.issuanceClockSkewInSeconds,
            expirationInDays = expirationInDays,
            federationEntityIdentifier = federationEntityIdentifier,
        )
    }

    private fun preIssuePhaseFields(
        inputs: DispatchInputs,
        issuanceContext: IssuanceContext,
    ): Map<String, JsonElement> =
        listOfNotNull(
            "oid4vci.credentialConfigurationId" to JsonPrimitive(inputs.configId),
            "oid4vci.credentialFormat" to JsonPrimitive(inputs.configuration.format.toString()),
            "oid4vci.subject" to JsonPrimitive(issuanceContext.subject),
            issuanceContext.clientId?.let { "oid4vci.clientId" to JsonPrimitive(it) },
            "oid4vci.issuerIdentifier" to JsonPrimitive(issuanceContext.issuerIdentifier),
            "oid4vci.deferredTransactionId" to JsonPrimitive(inputs.deferredTransactionId),
        ).toMap()

    private fun CredentialResponse.toPostIssuancePhaseFields(configId: String): Map<String, JsonElement> =
        buildMap {
            put("oid4vci.credentialConfigurationId", JsonPrimitive(configId))
            put("oid4vci.credentialCount", JsonPrimitive(credentials?.size ?: 0))
            notificationId?.let { put("oid4vci.notificationId", JsonPrimitive(it)) }
            transactionId?.let { put("oid4vci.transactionId", JsonPrimitive(it)) }
        }

    /**
     * Resolve `sdPolicies` + `mandatoryClaims` from the credential-design store. When no design
     * service is wired in or the design lookup fails the returned context is empty, mirroring
     * the default [IssuanceContext] values [HandleCredentialRequestCommandImpl] uses for the
     * same fallback path.
     */
    private fun mapDesignToContext(claims: List<ClaimPresentation>): DesignContext {
        val sdPolicies = designIssuanceSdPolicies(claims)
        val mandatoryClaims: Set<String> =
            claims
                .filter { it.mandatory }
                .map { Oid4vciDesignMapper.claimPathString(it) }
                .toSet()
        return DesignContext(sdPolicies, mandatoryClaims, claims)
    }

    private data class DispatchInputs(
        val configId: String,
        val issuerInstanceId: String,
        val configuration: CredentialConfigurationSupported,
        val attributes: Map<String, JsonElement>,
        val vcdmProperties: JsonObject,
        val credentialId: String?,
        val credentialSubjects: List<JsonObject>,
        val preparedCredential: JsonObject?,
        val bindHolderToCredentialSubject: Boolean = false,
        val holderDid: String? = null,
        val request: CredentialRequest,
        val handler: CredentialFormatHandler,
        val deferredTransactionId: String,
    )

    private data class MergedIssuanceInputs(
        val attributes: Map<String, JsonElement>,
        val vcdmProperties: JsonObject,
        val credentialId: String?,
        val credentialSubjects: List<JsonObject>,
        val preparedCredential: JsonObject?,
        val bindHolderToCredentialSubject: Boolean = false,
    )

    private data class DesignContext(
        val sdPolicies: Map<String, SdPolicy>,
        val mandatoryClaims: Set<String>,
        val claims: List<ClaimPresentation>,
    ) {
        companion object {
            val EMPTY = DesignContext(emptyMap(), emptySet(), emptyList())
        }
    }
}

/** Persist the permanent result before returning it so later polls see the same diagnosis. */
internal suspend fun persistDeferredDesignFailure(
    store: DeferredCredentialStore, entry: DeferredCredentialEntry,
    code: com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode,
): IdkResult<CredentialResponse, IdkError> {
    val failed = entry.copy(status = DeferredCredentialStatus.FAILED, failureCode = code)
    store.update(failed).getOrElse { return Err(it) }
    return Err(requireNotNull(deferredFailureError(failed)))
}
