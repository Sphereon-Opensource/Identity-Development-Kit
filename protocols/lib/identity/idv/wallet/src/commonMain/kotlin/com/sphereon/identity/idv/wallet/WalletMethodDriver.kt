/*
 * Copyright 2023-2026 Sphereon International B.V.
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

package com.sphereon.identity.idv.wallet

import com.sphereon.attribute.flow.AttributePath
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionScope
import com.sphereon.identity.idv.model.AttributeMapping
import com.sphereon.identity.idv.model.AuthMethodReference
import com.sphereon.identity.idv.model.CallbackComplete
import com.sphereon.identity.idv.model.CallbackFailed
import com.sphereon.identity.idv.model.CallbackOutcome
import com.sphereon.identity.idv.model.CallbackPending
import com.sphereon.identity.idv.model.CallbackWork
import com.sphereon.identity.idv.model.CancelAcknowledged
import com.sphereon.identity.idv.model.CancelOutcome
import com.sphereon.identity.idv.model.CancelWork
import com.sphereon.identity.idv.model.DispatchOutcome
import com.sphereon.identity.idv.model.DispatchWork
import com.sphereon.identity.idv.model.DriverError
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import com.sphereon.identity.idv.model.IdvError
import com.sphereon.identity.idv.model.IdvEvidence
import com.sphereon.identity.idv.model.IdvEvidenceType
import com.sphereon.identity.idv.model.IdvMethodDefinition
import com.sphereon.identity.idv.model.IdvMethodDriver
import com.sphereon.identity.idv.model.IdvMethodType
import com.sphereon.identity.idv.model.IdvNodeId
import com.sphereon.identity.idv.model.IdvNodeResult
import com.sphereon.identity.idv.model.PendingDispatch
import com.sphereon.identity.idv.model.PollAction
import com.sphereon.identity.idv.model.PollComplete
import com.sphereon.identity.idv.model.PollFailed
import com.sphereon.identity.idv.model.PollOutcome
import com.sphereon.identity.idv.model.PollPending
import com.sphereon.identity.idv.model.PollWork
import com.sphereon.identity.idv.model.RedirectAction
import com.sphereon.identity.idv.model.ResolvedIdentifier
import com.sphereon.identity.idv.model.SubmitFailed
import com.sphereon.identity.idv.model.SubmitOutcome
import com.sphereon.identity.idv.model.SubmitWork
import com.sphereon.identity.idv.model.WalletMethodDefinition
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestMethod
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestInput
import com.sphereon.openid.oid4vp.universal.GetAuthorizationRequestStatusOutput
import com.sphereon.openid.oid4vp.verifier.CredentialTrustDecision
import com.sphereon.openid.oid4vp.verifier.CredentialTrustValidationMode
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * [IdvMethodDriver] for `wallet`: the person presents a credential over OpenID for Verifiable
 * Presentations, asked for with the method's DCQL query.
 *
 * Dispatch asks the method's verifier instance for a presentation request. The verifier derives its own
 * client identifier, hosts the request and response endpoints, validates the presentation and decides
 * issuer trust through the trust domains attached to it; this driver keeps no issuer list. The pending
 * action is a redirect to the request URI the wallet opens. Poll and callback read the verifier's
 * session: the step completes only when the verifier verified the response, its validation is valid,
 * every credential has an enforced trusted decision, and the claims the query requires are present.
 * Mapped claims become verified attributes and, where a mapping names an identifier type, identifiers.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<IdvMethodDriver>())
class WalletMethodDriver(
    private val sessionContext: SessionContext,
    private val verifier: WalletPresentationClient,
    private val stateStore: WalletDriverStateStore,
    private val clock: Clock = Clock.System,
) : IdvMethodDriver {
    override val methodType: IdvMethodType = IdvMethodType.WALLET

    override suspend fun dispatch(work: DispatchWork): IdkResult<DispatchOutcome, IdvError> {
        val definition =
            work.methodDefinition as? WalletMethodDefinition
                ?: return Err(driverError(work.nodeId, work.methodDefinition, "Wallet driver received unsupported method definition"))
        val dcqlQuery =
            parseQuery(definition.dcqlQuery)
                ?: return Err(driverError(work.nodeId, definition, "The method's DCQL query is not valid"))
        val tenantId = tenantId()
        val created =
            verifier
                .create(
                    tenantId,
                    CreateAuthorizationRequestInput(
                        dcqlQuery = dcqlQuery,
                        verifierId = definition.verifierInstanceId,
                        authorizationRequestMethod = AuthorizationRequestMethod.REQUEST_URI,
                        ttlSeconds = REQUEST_LIFETIME.inWholeSeconds,
                    ),
                ).getOrElse { error ->
                    return Err(driverError(work.nodeId, definition, "The verifier could not create the presentation request: ${error.message.defaultMessage}"))
                }
        val requestUri =
            created.requestUri?.takeIf { it.isNotBlank() }
                ?: return Err(driverError(work.nodeId, definition, "The verifier returned no request URI"))
        val now = clock.now()
        val expiresAt = now + REQUEST_LIFETIME
        stateStore.put(
            WalletDriverState(
                tenantId = tenantId,
                executionId = work.executionId.value,
                nodeId = work.nodeId.value,
                methodId = definition.id.value,
                verifierId = definition.verifierInstanceId,
                correlationId = created.correlationId,
                requestUri = requestUri,
                issuedAt = now,
                expiresAt = expiresAt,
            ),
        )
        return Ok(PendingDispatch(RedirectAction(url = requestUri, callbackRef = created.correlationId, expiresAt = expiresAt)))
    }

    override suspend fun submit(work: SubmitWork): IdkResult<SubmitOutcome, IdvError> =
        Ok(SubmitFailed(driverError(work.nodeId, work.methodDefinition, "Wallet verification completes through the verifier, not a submit")))

    /** The person returned from the wallet: the verifier's session decides, exactly as on a poll. */
    override suspend fun callback(work: CallbackWork): IdkResult<CallbackOutcome, IdvError> =
        when (val outcome = check(work.executionId.value, work.nodeId, work.methodDefinition)) {
            is Outcome.Complete -> Ok(CallbackComplete(outcome.result))
            is Outcome.Pending -> Ok(CallbackPending(PollAction(nextCheckAt = clock.now() + POLL_INTERVAL, pollIntervalMs = POLL_INTERVAL.inWholeMilliseconds)))
            is Outcome.Failed -> Ok(CallbackFailed(outcome.error))
        }

    override suspend fun poll(work: PollWork): IdkResult<PollOutcome, IdvError> =
        when (val outcome = check(work.executionId.value, work.nodeId, work.methodDefinition)) {
            is Outcome.Complete -> Ok(PollComplete(outcome.result))
            is Outcome.Pending -> Ok(PollPending(PollAction(nextCheckAt = clock.now() + POLL_INTERVAL, pollIntervalMs = POLL_INTERVAL.inWholeMilliseconds)))
            is Outcome.Failed -> Ok(PollFailed(outcome.error))
        }

    override suspend fun cancel(work: CancelWork): IdkResult<CancelOutcome, IdvError> {
        val removed = stateStore.remove(tenantId(), work.executionId.value, work.nodeId.value)
        return Ok(CancelAcknowledged(cleanedUp = removed != null))
    }

    private sealed interface Outcome {
        data class Complete(val result: IdvNodeResult) : Outcome

        data object Pending : Outcome

        data class Failed(val error: IdvError) : Outcome
    }

    private suspend fun check(
        executionId: String,
        nodeId: IdvNodeId,
        methodDefinition: IdvMethodDefinition,
    ): Outcome {
        val definition =
            methodDefinition as? WalletMethodDefinition
                ?: return Outcome.Failed(driverError(nodeId, methodDefinition, "Wallet driver received unsupported method definition"))
        val tenantId = tenantId()
        val pending =
            stateStore.get(tenantId, executionId, nodeId.value)
                ?: return Outcome.Failed(driverError(nodeId, definition, "No wallet presentation request found"))
        val now = clock.now()
        val status =
            verifier.status(tenantId, pending.correlationId).getOrElse { error ->
                if (error.isNotFound()) {
                    stateStore.remove(tenantId, executionId, nodeId.value)
                    return Outcome.Failed(driverError(nodeId, definition, "The verifier no longer knows the presentation request"))
                }
                return Outcome.Failed(driverError(nodeId, definition, "The verifier could not be asked for the presentation: ${error.message.defaultMessage}"))
            }
        if (status.correlationId != pending.correlationId) {
            return Outcome.Failed(driverError(nodeId, definition, "The verifier answered for another presentation request"))
        }
        return when (status.status) {
            AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED -> {
                // A verified session is read once; a second poll cannot complete the step again.
                stateStore.remove(tenantId, executionId, nodeId.value)
                    ?: return Outcome.Failed(driverError(nodeId, definition, "The presentation was already used"))
                val query = parseQuery(definition.dcqlQuery)
                    ?: return Outcome.Failed(driverError(nodeId, definition, "The method's DCQL query is not valid"))
                evaluate(nodeId, definition, query, pending, status)
            }

            AuthorizationSessionStatus.ERROR -> {
                stateStore.remove(tenantId, executionId, nodeId.value)
                Outcome.Failed(driverError(nodeId, definition, "The verifier rejected the presentation"))
            }

            else -> {
                val expiresAt = status.expiresAt?.let(Instant::fromEpochMilliseconds) ?: pending.expiresAt
                if (now >= expiresAt || now >= pending.expiresAt) {
                    stateStore.remove(tenantId, executionId, nodeId.value)
                    Outcome.Failed(driverError(nodeId, definition, "The presentation request expired"))
                } else {
                    Outcome.Pending
                }
            }
        }
    }

    private fun evaluate(
        nodeId: IdvNodeId,
        definition: WalletMethodDefinition,
        query: DcqlQuery,
        pending: WalletDriverState,
        status: GetAuthorizationRequestStatusOutput,
    ): Outcome {
        val validation = status.validation ?: return Outcome.Failed(driverError(nodeId, definition, "The verifier reported no validation"))
        if (!validation.valid) return Outcome.Failed(driverError(nodeId, definition, "The presentation is not valid"))
        val credentials = status.verifiedData?.credentialClaims.orEmpty()
        if (credentials.isEmpty()) return Outcome.Failed(driverError(nodeId, definition, "The presentation holds no credential"))
        val decisions = validation.trustDecisions
        // Issuer trust is the verifier's decision through its trust domains; one credential without an enforced "trusted" fails the step.
        if (decisions.isEmpty() || decisions.any { !it.isEnforcedTrusted() }) {
            return Outcome.Failed(driverError(nodeId, definition, "The verifier did not establish trust in the credential issuer"))
        }
        val trustedQueries = decisions.mapTo(HashSet()) { it.credentialQueryId }
        if (credentials.any { it.id !in trustedQueries }) {
            return Outcome.Failed(driverError(nodeId, definition, "A credential has no trust decision"))
        }
        val byQuery = credentials.groupBy { it.id }
        if (byQuery.values.any { it.size != 1 }) {
            return Outcome.Failed(driverError(nodeId, definition, "A credential query was answered by more than one credential"))
        }
        val claimsByQuery = byQuery.mapValues { (_, answers) -> JsonObject(answers.single().claims.orEmpty()) }
        missingRequiredClaims(query, claimsByQuery)?.let { reason -> return Outcome.Failed(driverError(nodeId, definition, reason)) }

        // A mapping source is a claim path, optionally prefixed by the credential query id (`<queryId>.<path>`).
        val claims = mergedClaims(claimsByQuery)
        val missingMapped = definition.attributeMappings.filter { it.required && extractValue(it.sourceAttribute, claims) == null }
        if (missingMapped.isNotEmpty()) {
            return Outcome.Failed(driverError(nodeId, definition, "The credential lacks required claims: ${missingMapped.joinToString { it.sourceAttribute.value }}"))
        }
        val attributes = buildMappedAttributes(definition.attributeMappings, claims)
        val assurance = definition.assurance.maxAssurance
        val result =
            IdvNodeResult(
                nodeId = nodeId,
                methodId = definition.id,
                identifiers = buildIdentifiers(definition.attributeMappings, attributes, assurance),
                attributes = attributes,
                assurance = assurance,
                aal = definition.assurance.maxAal,
                // Holder key binding: the wallet proved possession of the key the credential is bound to.
                amr = setOf(AuthMethodReference.HWK),
                evidence =
                    IdvEvidence(
                        provider = pending.verifierId,
                        method = "wallet",
                        timestamp = clock.now(),
                        metadata =
                            buildMap {
                                put("verifier_id", JsonPrimitive(pending.verifierId))
                                put("correlation_id", JsonPrimitive(pending.correlationId))
                                put("credential_type", JsonPrimitive(definition.credentialType))
                                definition.dcqlQueryId?.let { put("dcql_query_id", JsonPrimitive(it)) }
                                put("credential_types", JsonArray(credentials.map { JsonPrimitive(it.type) }))
                                put(
                                    "trust_domains",
                                    JsonArray(decisions.mapNotNull { it.trust.matchedTrustDomainId }.distinct().map(::JsonPrimitive)),
                                )
                            },
                        evidenceType = IdvEvidenceType.ELECTRONIC_RECORD,
                    ),
                trustFramework = definition.trustFramework ?: definition.compliance.trustFramework,
                evidenceStrength = definition.compliance.evidenceStrength,
                proofingScenario = definition.compliance.proofingScenario,
            )
        return Outcome.Complete(result)
    }

    private fun CredentialTrustDecision.isEnforcedTrusted(): Boolean =
        trust.enabled && trust.trusted == true && trust.mode == CredentialTrustValidationMode.DEFAULT_ENFORCE

    private fun IdkError.isNotFound(): Boolean = category == ErrorCategory.NOT_FOUND || code == "NOT_FOUND_ERROR"

    private fun buildMappedAttributes(
        mappings: List<AttributeMapping>,
        claims: Map<String, JsonElement>,
    ): Map<AttributePath, JsonElement> =
        buildMap {
            mappings.forEach { mapping -> extractValue(mapping.sourceAttribute, claims)?.let { put(mapping.targetAttribute, it) } }
        }

    private fun buildIdentifiers(
        mappings: List<AttributeMapping>,
        attributes: Map<AttributePath, JsonElement>,
        assurance: EidasAssuranceLevel,
    ): List<ResolvedIdentifier> =
        mappings.mapNotNull { mapping ->
            val identifierType = mapping.identifierType ?: return@mapNotNull null
            val value = (attributes[mapping.targetAttribute] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
            ResolvedIdentifier(type = identifierType, value = value, verified = true, assurance = assurance)
        }

    private fun driverError(
        nodeId: IdvNodeId,
        definition: IdvMethodDefinition,
        message: String,
    ): DriverError = DriverError(message = message, nodeId = nodeId, methodId = definition.id)

    /** The tenant of the session that runs the step. */
    private fun tenantId(): String = sessionContext.context.tenant.tenantId

    companion object {
        /** How long the person has to answer the presentation request. */
        val REQUEST_LIFETIME = 10.minutes

        private val POLL_INTERVAL = 3.seconds

        private val QUERY_JSON = Json { ignoreUnknownKeys = true }

        fun parseQuery(dcqlQuery: String): DcqlQuery? = runCatching { QUERY_JSON.decodeFromString<DcqlQuery>(dcqlQuery) }.getOrNull()

        /**
         * Why the verified [claimsByQuery] do not satisfy [query], or null when they do. Without
         * `credential_sets` every credential query must be answered; with them, every required set needs
         * one option whose credential queries were all answered. Within an answered credential query,
         * without `claim_sets` every requested claim must be present; with them, one claim set must be.
         */
        fun missingRequiredClaims(
            query: DcqlQuery,
            claimsByQuery: Map<String, JsonObject>,
        ): String? {
            val answered = claimsByQuery.keys
            val credentialSets = query.credential_sets
            if (credentialSets.isNullOrEmpty()) {
                val unanswered = query.credentials.map { it.id }.filter { it !in answered }
                if (unanswered.isNotEmpty()) return "The presentation does not answer credential queries: ${unanswered.joinToString()}"
            } else {
                credentialSets.filter { it.required }.forEach { set ->
                    if (set.options.none { option -> option.all { it in answered } }) {
                        return "The presentation does not answer a required credential set"
                    }
                }
            }
            query.credentials.filter { it.id in answered }.forEach { credentialQuery ->
                val claims = claimsByQuery.getValue(credentialQuery.id)
                missingClaims(credentialQuery, claims)?.let { return it }
            }
            return null
        }

        private fun missingClaims(
            credentialQuery: DcqlCredentialQuery,
            claims: JsonObject,
        ): String? {
            val claimQueries = credentialQuery.claims.orEmpty()
            if (claimQueries.isEmpty()) return null
            val present = claimQueries.map { claimQuery -> claimQuery to (resolvePath(claims, claimQuery.path.components) != null) }
            val claimSets = credentialQuery.claim_sets
            if (claimSets.isNullOrEmpty()) {
                val missing = present.filterNot { it.second }.map { (claimQuery, _) -> claimQuery.id ?: pathLabel(claimQuery.path.components) }
                return if (missing.isEmpty()) null else "Credential '${credentialQuery.id}' lacks required claims: ${missing.joinToString()}"
            }
            val presentIds = present.filter { it.second }.mapNotNull { it.first.id }.toSet()
            return if (claimSets.any { set -> set.all { it in presentIds } }) null else "Credential '${credentialQuery.id}' lacks every claim set of the query"
        }

        private fun pathLabel(components: List<JsonElement>): String = components.joinToString(".") { (it as? JsonPrimitive)?.contentOrNull ?: "*" }

        /** Follows a DCQL claims path pointer: a string selects a member, an integer an array element, null every element. */
        fun resolvePath(
            root: JsonElement,
            components: List<JsonElement>,
        ): JsonElement? {
            var current: List<JsonElement> = listOf(root)
            for (component in components) {
                current =
                    current.flatMap { node ->
                        when {
                            component is JsonNull -> (node as? JsonArray)?.toList().orEmpty()
                            component is JsonPrimitive && component.isString -> listOfNotNull((node as? JsonObject)?.get(component.content))
                            component is JsonPrimitive -> listOfNotNull(component.longOrNull?.let { index -> (node as? JsonArray)?.getOrNull(index.toInt()) })
                            else -> emptyList()
                        }
                    }.filter { it !is JsonNull }
                if (current.isEmpty()) return null
            }
            return current.singleOrNull() ?: JsonArray(current)
        }

        /**
         * One claim map for attribute mapping: every credential's claims under its query id, and, when the
         * presentation holds a single credential, also at the top level so `given_name` reads directly.
         */
        fun mergedClaims(claimsByQuery: Map<String, JsonObject>): Map<String, JsonElement> =
            buildMap {
                if (claimsByQuery.size == 1) putAll(claimsByQuery.values.single())
                claimsByQuery.forEach { (queryId, claims) -> put(queryId, claims) }
            }

        internal fun extractValue(
            attributePath: AttributePath,
            claims: Map<String, JsonElement>,
        ): JsonElement? {
            claims[attributePath.value]?.let { return it }
            val segments = attributePath.value.split('.').filter { it.isNotBlank() }
            if (segments.isEmpty()) return null
            return resolvePath(JsonObject(claims), segments.map(::JsonPrimitive))
        }
    }
}
