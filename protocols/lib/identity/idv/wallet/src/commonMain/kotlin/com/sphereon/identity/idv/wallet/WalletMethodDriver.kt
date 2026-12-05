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
import com.sphereon.identity.idv.model.AuthAssuranceLevel
import com.sphereon.identity.idv.model.AuthMethodReference
import com.sphereon.identity.idv.model.CallbackComplete
import com.sphereon.identity.idv.model.CallbackFailed
import com.sphereon.identity.idv.model.CallbackOutcome
import com.sphereon.identity.idv.model.CallbackPending
import com.sphereon.identity.idv.model.CallbackWork
import com.sphereon.identity.idv.model.CancelAcknowledged
import com.sphereon.identity.idv.model.CancelOutcome
import com.sphereon.identity.idv.model.CancelWork
import com.sphereon.identity.idv.model.DigitalCredentialsAction
import com.sphereon.identity.idv.model.DigitalCredentialsRequest
import com.sphereon.identity.idv.model.DispatchOutcome
import com.sphereon.identity.idv.model.DispatchWork
import com.sphereon.identity.idv.model.DriverError
import com.sphereon.identity.idv.model.CoroutineIdvEvidenceReader
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import com.sphereon.identity.idv.model.IdvApplicantKind
import com.sphereon.identity.idv.model.IdvBindingMethod
import com.sphereon.identity.idv.model.IdvBindingRecord
import com.sphereon.identity.idv.model.IdvComponentRef
import com.sphereon.identity.idv.model.IdvError
import com.sphereon.identity.idv.model.IdvEvidenceId
import com.sphereon.identity.idv.model.IdvEvidenceRecord
import com.sphereon.identity.idv.model.IdvEvidenceRole
import com.sphereon.identity.idv.model.IdvEvidenceType
import com.sphereon.identity.idv.model.IdvStepAudit
import com.sphereon.identity.idv.model.IdvTask
import com.sphereon.identity.idv.model.IdvTrustAnchorRef
import com.sphereon.identity.idv.model.IdvValidationResult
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
import com.sphereon.identity.idv.model.WalletPresentationChannel
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestMethod
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestInput
import com.sphereon.openid.oid4vp.universal.GetAuthorizationRequestStatusOutput
import com.sphereon.openid.oid4vp.verifier.CredentialHolderKeyStorage
import com.sphereon.openid.oid4vp.verifier.CredentialHolderUserAuthentication
import com.sphereon.openid.oid4vp.verifier.CredentialIssuerListProfile
import com.sphereon.openid.oid4vp.verifier.CredentialTrustDecision
import com.sphereon.openid.oid4vp.verifier.CredentialTrustValidation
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
 * The step's levels follow [levelsOf]: device binding, PID or other attestation, the channel, and the kind of
 * applicant the run proves (read from the run evidence). Its evidence and binding records follow [evidenceOf].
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
        val channels = definition.presentationChannels
        val now = clock.now()
        val expiresAt = now + REQUEST_LIFETIME

        // Digital Credentials API: a signed request object the browser hands to the wallet; the response
        // comes back to the step's callback and goes to the verifier from there.
        val dcApi =
            if (WalletPresentationChannel.DC_API in channels) {
                val origin = originOf(work.callbackBaseUrl)
                    ?: return Err(driverError(work.nodeId, definition, "The step's address has no web origin for a Digital Credentials API request"))
                val created =
                    verifier
                        .create(
                            tenantId,
                            CreateAuthorizationRequestInput(
                                dcqlQuery = dcqlQuery,
                                verifierId = definition.verifierInstanceId,
                                authorizationRequestMethod = AuthorizationRequestMethod.DC_API,
                                responseMode = DC_API_RESPONSE_MODE,
                                expectedOrigins = listOf(origin),
                                ttlSeconds = REQUEST_LIFETIME.inWholeSeconds,
                            ),
                        ).getOrElse { error ->
                            return Err(driverError(work.nodeId, definition, "The verifier could not create the Digital Credentials API request: ${error.message.defaultMessage}"))
                        }
                val requestObject =
                    created.request?.takeIf { it.isNotBlank() }
                        ?: return Err(driverError(work.nodeId, definition, "The verifier returned no request object for the Digital Credentials API"))
                created.correlationId to DigitalCredentialsRequest(
                    protocol = DigitalCredentialsRequest.PROTOCOL_OPENID4VP_SIGNED,
                    data = JsonObject(mapOf("request" to JsonPrimitive(requestObject))),
                )
            } else {
                null
            }

        // A link or QR code to a wallet app.
        val redirect =
            if (WalletPresentationChannel.REDIRECT in channels) {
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
                RedirectAction(url = requestUri, callbackRef = created.correlationId, expiresAt = expiresAt)
            } else {
                null
            }

        if (dcApi == null && redirect == null) {
            return Err(driverError(work.nodeId, definition, "The wallet method allows no presentation channel"))
        }
        val primaryCorrelation = dcApi?.first ?: redirect!!.callbackRef
        stateStore.put(
            WalletDriverState(
                tenantId = tenantId,
                executionId = work.executionId.value,
                nodeId = work.nodeId.value,
                methodId = definition.id.value,
                verifierId = definition.verifierInstanceId,
                correlationId = primaryCorrelation,
                requestUri = redirect?.url.orEmpty(),
                channel = if (dcApi != null) WalletPresentationChannel.DC_API else WalletPresentationChannel.REDIRECT,
                issuedAt = now,
                expiresAt = expiresAt,
                alternatives =
                    if (dcApi != null && redirect != null) {
                        listOf(WalletDriverSession(redirect.callbackRef, WalletPresentationChannel.REDIRECT))
                    } else {
                        emptyList()
                    },
            ),
        )
        val action =
            if (dcApi != null) {
                DigitalCredentialsAction(requests = listOf(dcApi.second), callbackRef = dcApi.first, expiresAt = expiresAt, redirect = redirect)
            } else {
                redirect!!
            }
        return Ok(PendingDispatch(action))
    }

    override suspend fun submit(work: SubmitWork): IdkResult<SubmitOutcome, IdvError> =
        Ok(SubmitFailed(driverError(work.nodeId, work.methodDefinition, "Wallet verification completes through the verifier, not a submit")))

    /**
     * The person returned from the wallet: the verifier's session decides, exactly as on a poll. A
     * Digital Credentials API response the browser received comes along as callback data
     * [DigitalCredentialsAction.RESPONSE_PARAMETER] and is handed to the verifier first.
     */
    override suspend fun callback(work: CallbackWork): IdkResult<CallbackOutcome, IdvError> {
        val response = work.callbackData[DigitalCredentialsAction.RESPONSE_PARAMETER]?.takeIf { it.isNotBlank() }
        if (response != null) {
            verifier.submitDigitalCredentialsResponse(tenantId(), response).getOrElse { error ->
                return Ok(CallbackFailed(driverError(work.nodeId, work.methodDefinition, "The verifier refused the wallet's response: ${error.message.defaultMessage}")))
            }
        }
        return when (val outcome = check(work.executionId.value, work.nodeId, work.methodDefinition)) {
            is Outcome.Complete -> Ok(CallbackComplete(outcome.result))
            is Outcome.Pending -> Ok(CallbackPending(PollAction(nextCheckAt = clock.now() + POLL_INTERVAL, pollIntervalMs = POLL_INTERVAL.inWholeMilliseconds)))
            is Outcome.Failed -> Ok(CallbackFailed(outcome.error))
        }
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
        // The step may have offered the same query on more than one channel; the first verified answer completes it.
        val sessions = listOf(WalletDriverSession(pending.correlationId, pending.channel)) + pending.alternatives
        var notFound = 0
        var rejected = 0
        var expired = 0
        for (session in sessions) {
            val answer = verifier.status(tenantId, session.correlationId)
            if (answer.isErr) {
                val error = answer.error
                if (!error.isNotFound()) {
                    return Outcome.Failed(driverError(nodeId, definition, "The verifier could not be asked for the presentation: ${error.message.defaultMessage}"))
                }
                notFound++
                continue
            }
            val status = answer.value
            if (status.correlationId != session.correlationId) {
                return Outcome.Failed(driverError(nodeId, definition, "The verifier answered for another presentation request"))
            }
            when (status.status) {
                AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED -> {
                    // A verified session is read once; a second poll cannot complete the step again.
                    stateStore.remove(tenantId, executionId, nodeId.value)
                        ?: return Outcome.Failed(driverError(nodeId, definition, "The presentation was already used"))
                    val query = parseQuery(definition.dcqlQuery)
                        ?: return Outcome.Failed(driverError(nodeId, definition, "The method's DCQL query is not valid"))
                    val answered = pending.copy(correlationId = session.correlationId, channel = session.channel, alternatives = emptyList())
                    return evaluate(nodeId, definition, query, answered, status, CoroutineIdvEvidenceReader.current().applicant)
                }

                AuthorizationSessionStatus.ERROR -> rejected++

                else -> {
                    val expiresAt = status.expiresAt?.let(Instant::fromEpochMilliseconds) ?: pending.expiresAt
                    if (now >= expiresAt || now >= pending.expiresAt) expired++
                }
            }
        }
        // Still open while one channel can still be answered.
        if (notFound + rejected + expired < sessions.size) return Outcome.Pending
        stateStore.remove(tenantId, executionId, nodeId.value)
        val reason =
            when {
                rejected > 0 -> "The verifier rejected the presentation"
                expired > 0 -> "The presentation request expired"
                else -> "The verifier no longer knows the presentation request"
            }
        return Outcome.Failed(driverError(nodeId, definition, reason))
    }

    private fun evaluate(
        nodeId: IdvNodeId,
        definition: WalletMethodDefinition,
        query: DcqlQuery,
        pending: WalletDriverState,
        status: GetAuthorizationRequestStatusOutput,
        applicant: IdvApplicantKind?,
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
        val presented = credentials.map { credential ->
            PresentedCredential(credential.type, decisions.filter { it.credentialQueryId == credential.id }.map { it.trust })
        }
        val levels = levelsOf(definition, query, presented, pending.channel, applicant)
        val records =
            evidenceOf(
                nodeId = nodeId,
                mappings = definition.attributeMappings,
                credentials =
                    credentials.map { credential ->
                        EvaluatedCredential(
                            queryId = credential.id,
                            type = credential.type,
                            claims = claimsByQuery.getValue(credential.id),
                            trust = decisions.filter { it.credentialQueryId == credential.id }.map { it.trust },
                        )
                    },
                levels = levels,
                applicant = applicant,
                verifierId = pending.verifierId,
            )
        // A level the presentation does not reach stays absent, on the step and on its identifiers.
        val result =
            IdvNodeResult(
                nodeId = nodeId,
                methodId = definition.id,
                identifiers = buildIdentifiers(definition.attributeMappings, attributes, levels.identityAssurance),
                attributes = attributes,
                identityAssurance = levels.identityAssurance,
                authenticationAssurance = levels.authenticationAssurance,
                phishingResistant = levels.phishingResistant,
                amr = levels.amr,
                evidence = records.evidence,
                bindings = records.bindings,
                audit =
                    IdvStepAudit(
                        provider = pending.verifierId,
                        method = "wallet",
                        timestamp = clock.now(),
                        metadata =
                            buildMap {
                                put("verifier_id", JsonPrimitive(pending.verifierId))
                                put("correlation_id", JsonPrimitive(pending.correlationId))
                                put("credential_type", JsonPrimitive(definition.credentialType))
                                put("device_bound", JsonPrimitive(levels.deviceBound))
                                put("pid", JsonPrimitive(levels.pid))
                                put("channel", JsonPrimitive(pending.channel.name.lowercase()))
                                put("phishing_resistant", JsonPrimitive(levels.phishingResistant))
                                levels.identityAssurance?.let { put("identity_assurance", JsonPrimitive(it.serializedValue)) }
                                levels.authenticationAssurance?.let { put("authentication_assurance", JsonPrimitive(it.name.lowercase())) }
                                // Electronic identification with the EUDI Wallet at assurance level high (910/2014 Art 5a(11)).
                                if (levels.eidasHigh) put("eidas_acr", JsonPrimitive(EIDAS_LOA_HIGH))
                                definition.dcqlQueryId?.let { put("dcql_query_id", JsonPrimitive(it)) }
                                put("credential_types", JsonArray(credentials.map { JsonPrimitive(it.type) }))
                                put(
                                    "trust_domains",
                                    JsonArray(decisions.mapNotNull { it.trust.matchedTrustDomainId }.distinct().map(::JsonPrimitive)),
                                )
                            },
                    ),
                trustFramework = definition.trustFramework ?: definition.compliance.trustFramework,
                evidenceStrength = definition.compliance.evidenceStrength,
                applicantPresence = definition.compliance.applicantPresence,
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
        assurance: EidasAssuranceLevel?,
    ): List<ResolvedIdentifier> =
        mappings.mapNotNull { mapping ->
            val identifierType = mapping.identifierType ?: return@mapNotNull null
            val value = (attributes[mapping.targetAttribute] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
            ResolvedIdentifier(type = identifierType, value = value, verified = true, identityAssurance = assurance)
        }

    private fun driverError(
        nodeId: IdvNodeId,
        definition: IdvMethodDefinition,
        message: String,
    ): DriverError = DriverError(message = message, nodeId = nodeId, methodId = definition.id)

    /** The tenant of the session that runs the step. */
    private fun tenantId(): String = sessionContext.context.tenant.tenantId

    /** One presented credential: its type and the verifier's trust decisions for it. */
    data class PresentedCredential(
        val type: String,
        val trust: List<CredentialTrustValidation>,
    )

    /**
     * What one credential's trust decision supports as an authenticator, weakest first. Every presented credential
     * must reach a tier for the presentation to reach it.
     */
    enum class AuthenticatorTier {
        /** Possession of the holder key only: AAL1, amr `pop`. */
        KEY_POSSESSION,

        /** A hardware keystore of a certified EUDI Wallet with the wallet's multi-factor user authentication: AAL2. */
        CERTIFIED_WALLET_KEYSTORE,

        /** A WSCA/WSCD key at level of security high, unlocked by the WSCD's user authentication: AAL2, AAL3 when phishing resistant. */
        WSCD_HIGH,

        /** A PID whose issuer matched a PID Provider list in the verifier's trust domain: as [WSCD_HIGH], plus eIDAS LoA high. */
        PID,
    }

    /**
     * The levels of one verified presentation, before the engine's cap by the method profile.
     *
     * - Without a verified device-binding proof the presentation gives attributes only: no authentication and no
     *   identity level (ETSI TS 119 461 VAL-8.3.4, BIN-8.4.1: an eID is validated and bound only by authenticating
     *   with it).
     * - A PID (a PID type whose issuer the verifier qualified against a PID Provider list in its trust domain) with
     *   its device binding verified is an eID means: identity high ([eid]), and the WSCD key unlocked by the
     *   wallet's user authentication is a multi-factor cryptographic authenticator: AAL3 and phishing resistant over
     *   the Digital Credentials API, AAL2 over a redirect. amr `hwk`, `user`, `mfa`; eIDAS LoA high applies.
     * - Any other device-bound attestation (EAA, QEAA, PuB-EAA): what the issuer's trust domain states about holder
     *   keys. WSCD storage at high: as a PID, without eIDAS LoA high. A certified wallet keystore: AAL2. No
     *   statement: AAL1 by possession of the holder key, amr `pop`. For a natural person it is supplementary
     *   evidence and sets no identity level; for a legal person it is identity evidence at the method's level.
     */
    data class PresentationLevels(
        val deviceBound: Boolean,
        val pid: Boolean,
        val identityAssurance: EidasAssuranceLevel?,
        val authenticationAssurance: AuthAssuranceLevel?,
        val phishingResistant: Boolean,
        val amr: Set<AuthMethodReference>,
        val eidasHigh: Boolean,
        /** True when a PID was presented with its device binding verified: an eID means. */
        val eid: Boolean = false,
    )

    /** One verified credential of a presentation: its query id, type, disclosed claims and the verifier's trust decisions. */
    data class EvaluatedCredential(
        val queryId: String,
        val type: String,
        val claims: JsonObject,
        val trust: List<CredentialTrustValidation>,
    )

    /** The typed evidence and binding records of one presentation. */
    data class PresentationEvidence(
        val evidence: List<IdvEvidenceRecord>,
        val bindings: List<IdvBindingRecord>,
    )

    companion object {
        /** Proof of possession of the holder key (RFC 8176). */
        val AMR_POP: AuthMethodReference = AuthMethodReference("pop")
        private val AMR_HWK = AuthMethodReference("hwk")
        private val AMR_USER = AuthMethodReference("user")

        const val EIDAS_LOA_HIGH: String = "http://eidas.europa.eu/LoA/high"

        fun levelsOf(
            definition: WalletMethodDefinition,
            query: DcqlQuery,
            credentials: List<PresentedCredential>,
            channel: WalletPresentationChannel,
            applicant: IdvApplicantKind? = null,
        ): PresentationLevels {
            val deviceBound = WalletPresentationLevels.holderBound(query)
            val tier = credentials.takeIf { it.isNotEmpty() }?.minOf(::tierOf) ?: AuthenticatorTier.KEY_POSSESSION
            val pid = tier == AuthenticatorTier.PID
            // An eID means: a PID whose issuer is a listed PID Provider, presented with its device binding verified.
            val eid = deviceBound && credentials.any { tierOf(it) == AuthenticatorTier.PID }
            val profile = definition.assurance
            val identityCap = profile.maxIdentityAssurance.takeIf { profile.providesIdentityEvidence }
            val identity =
                when {
                    eid -> identityCap?.let { minOf(EidasAssuranceLevel.HIGH, it) }
                    // Attestations are identity evidence only for a legal person (ETSI TS 119 461 USE-9.3), and only bound.
                    applicant == IdvApplicantKind.LEGAL_PERSON && deviceBound && credentials.isNotEmpty() -> identityCap
                    // A PID without verified binding, or an attestation for a natural person: supplementary, no level.
                    else -> null
                }
            val dcApi = channel == WalletPresentationChannel.DC_API
            val asserted =
                when {
                    !deviceBound -> null
                    tier >= AuthenticatorTier.WSCD_HIGH -> if (dcApi) AuthAssuranceLevel.AAL3 else AuthAssuranceLevel.AAL2
                    tier == AuthenticatorTier.CERTIFIED_WALLET_KEYSTORE -> AuthAssuranceLevel.AAL2
                    else -> AuthAssuranceLevel.AAL1
                }
            val authentication = asserted?.takeIf { profile.providesAuthentication }?.let { minOf(it, profile.maxAuthenticationAssurance) }
            val amr =
                when {
                    authentication == null -> emptySet()
                    tier >= AuthenticatorTier.CERTIFIED_WALLET_KEYSTORE -> setOf(AMR_HWK, AMR_USER, AuthMethodReference.MFA)
                    else -> setOf(AMR_POP)
                }
            return PresentationLevels(
                deviceBound = deviceBound,
                pid = pid,
                identityAssurance = identity,
                authenticationAssurance = authentication,
                // Phishing resistance comes from the channel: the Digital Credentials API binds the response to the verifier's origin.
                phishingResistant = authentication != null && dcApi,
                amr = amr,
                // eIDAS LoA high names identity and authentication together: only when every credential is the bound PID.
                eidasHigh = pid && eid && identity == EidasAssuranceLevel.HIGH,
                eid = eid,
            )
        }

        /** The scheme of an EUDI Wallet PID presented as an eID means. */
        const val SCHEME_EUDI_PID: String = "eudi_pid"

        /** The component that validated the presentation, as named in evidence records. */
        const val VERIFIER_COMPONENT: String = "oid4vp_verifier"

        /**
         * The evidence and binding records of a verified presentation, one evidence record per credential.
         *
         * - A PID that is an eID means ([PresentationLevels.eid], the PID Provider listed and the device binding
         *   verified): `eid_means` evidence, authoritative, at the presentation's identity level, bound by
         *   `eid_authentication`.
         * - Any other credential: `attestation` evidence. It is authoritative only when the applicant is a legal
         *   person and supplementary otherwise. With a verified device binding it is bound by `holder_key`; without
         *   one it carries no binding, so its attributes stay unbound.
         *
         * Each record validates the mapped attributes whose claims that credential disclosed.
         */
        fun evidenceOf(
            nodeId: IdvNodeId,
            mappings: List<AttributeMapping>,
            credentials: List<EvaluatedCredential>,
            levels: PresentationLevels,
            applicant: IdvApplicantKind?,
            verifierId: String? = null,
        ): PresentationEvidence {
            val evidence = mutableListOf<IdvEvidenceRecord>()
            val bindings = mutableListOf<IdvBindingRecord>()
            credentials.forEach { credential ->
                val id = IdvEvidenceId("${nodeId.value}:${credential.queryId}")
                val eid = levels.eid && tierOf(PresentedCredential(credential.type, credential.trust)) == AuthenticatorTier.PID
                val single = credentials.size == 1
                val validated =
                    mappings
                        .filter { mapping ->
                            val source = mapping.sourceAttribute.value
                            source.startsWith("${credential.queryId}.") ||
                                (single || !credentials.any { source.startsWith("${it.queryId}.") }) &&
                                extractValue(mapping.sourceAttribute, credential.claims) != null
                        }.mapTo(LinkedHashSet()) { it.targetAttribute }
                val anchor =
                    credential.trust.firstNotNullOfOrNull { trust ->
                        trust.matchedTrustDomainId?.let { IdvTrustAnchorRef(trustDomainId = it, anchorId = trust.matchedAnchorId) }
                    }
                evidence +=
                    IdvEvidenceRecord(
                        id = id,
                        type = if (eid) IdvEvidenceType.EID_MEANS else IdvEvidenceType.ATTESTATION,
                        role = if (eid || applicant == IdvApplicantKind.LEGAL_PERSON) IdvEvidenceRole.AUTHORITATIVE else IdvEvidenceRole.SUPPLEMENTARY,
                        validation =
                            IdvValidationResult(
                                typeAccepted = true,
                                issuerTrusted = true,
                                signatureValid = true,
                                withinValidity = true,
                                genuine = true,
                                checks =
                                    buildSet {
                                        add(CHECK_SIGNATURE)
                                        add(CHECK_ISSUER_TRUST)
                                        if (levels.deviceBound) add(CHECK_DEVICE_BINDING)
                                    },
                            ),
                        trustAnchorRef = anchor,
                        assertedLevel = if (eid) levels.identityAssurance else null,
                        scheme = if (eid) SCHEME_EUDI_PID else null,
                        attributesValidated = validated,
                        componentRef = IdvComponentRef(type = VERIFIER_COMPONENT, providerInstanceId = verifierId),
                        tasks =
                            buildSet {
                                add(IdvTask.COLLECTION)
                                add(IdvTask.VALIDATION)
                                if (levels.deviceBound) add(IdvTask.BINDING)
                            },
                    )
                when {
                    eid -> bindings += IdvBindingRecord(evidenceId = id, method = IdvBindingMethod.EID_AUTHENTICATION, passed = true)
                    levels.deviceBound -> bindings += IdvBindingRecord(evidenceId = id, method = IdvBindingMethod.HOLDER_KEY, passed = true)
                }
            }
            return PresentationEvidence(evidence, bindings)
        }

        /** The presentation's signatures verified. */
        const val CHECK_SIGNATURE: String = "presentation_signature"

        /** The issuer was trusted through the verifier's trust domain. */
        const val CHECK_ISSUER_TRUST: String = "issuer_trust"

        /** The holder proved possession of the key the credential is bound to (KB-JWT or mdoc device signature). */
        const val CHECK_DEVICE_BINDING: String = "device_binding"

        /**
         * The tier one credential reaches, from the verifier's trust decisions only; the weakest decision counts.
         * A PID type counts as a PID only when its issuer matched a PID Provider list. Otherwise the trust domain's
         * holder authentication statement decides: WSCD key storage reaches [AuthenticatorTier.WSCD_HIGH] unless the
         * statement names only wallet-level user authentication, a certified wallet keystore reaches
         * [AuthenticatorTier.CERTIFIED_WALLET_KEYSTORE], and no statement leaves key possession. Unspecified user
         * authentication is what the key storage implies (ARF WIAM_14 for the WSCD, WIAM_15 for a certified wallet).
         */
        fun tierOf(credential: PresentedCredential): AuthenticatorTier {
            if (credential.trust.isEmpty()) return AuthenticatorTier.KEY_POSSESSION
            return credential.trust.minOf { trust ->
                val holder = trust.holderAuthentication
                val stated =
                    when (holder?.keyStorage) {
                        CredentialHolderKeyStorage.WSCD_HIGH ->
                            if (holder.userAuthentication == CredentialHolderUserAuthentication.WALLET_MULTI_FACTOR) {
                                AuthenticatorTier.CERTIFIED_WALLET_KEYSTORE
                            } else {
                                AuthenticatorTier.WSCD_HIGH
                            }
                        CredentialHolderKeyStorage.CERTIFIED_WALLET_KEYSTORE -> AuthenticatorTier.CERTIFIED_WALLET_KEYSTORE
                        CredentialHolderKeyStorage.UNSPECIFIED, null -> AuthenticatorTier.KEY_POSSESSION
                    }
                val pidProvider = trust.issuerListProfile == CredentialIssuerListProfile.PID_PROVIDER
                if (WalletPresentationLevels.isPid(credential.type) && pidProvider) AuthenticatorTier.PID else stated
            }
        }

        /** How long the person has to answer the presentation request. */
        val REQUEST_LIFETIME = 10.minutes

        /** Response mode of a Digital Credentials API request: the wallet encrypts the response to the verifier. */
        const val DC_API_RESPONSE_MODE: String = "dc_api.jwt"

        /** The web origin (`scheme://host[:port]`) of [url], or null when it has none. */
        fun originOf(url: String?): String? {
            val value = url?.trim().orEmpty()
            val schemeEnd = value.indexOf("://").takeIf { it > 0 } ?: return null
            val scheme = value.substring(0, schemeEnd).lowercase()
            if (scheme != "https" && scheme != "http") return null
            val rest = value.substring(schemeEnd + 3)
            val authority = rest.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@')
            if (authority.isBlank()) return null
            return "$scheme://${authority.lowercase()}"
        }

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
