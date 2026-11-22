/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.iso18013

import com.sphereon.mdoc.engagement.MdocEngagementManager
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationRequest
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletDisclosureSummary
import com.sphereon.wallet.interaction.WalletDisplayMessage
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletEntryPointKind
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionActionType
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionProtocolAdapter
import com.sphereon.wallet.interaction.WalletInteractionSession
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletInteractionSensitiveInputPurpose
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletProtocolCapability
import com.sphereon.wallet.interaction.WalletProtocolExecutionRequest
import com.sphereon.wallet.interaction.WalletProtocolMatch
import com.sphereon.wallet.interaction.WalletRegistrationDecision
import com.sphereon.wallet.interaction.WalletSecurityContextAttributes
import com.sphereon.wallet.interaction.WalletSecurityGateResult
import com.sphereon.wallet.interaction.WalletSecurityOperation
import com.sphereon.wallet.interaction.WalletSecurityGrantValidation
import com.sphereon.wallet.interaction.validateFor
import com.sphereon.wallet.interaction.WalletTrustPolicyAction
import com.sphereon.wallet.interaction.classifiedWalletInteractionError
import kotlin.time.Clock

class Iso18013WalletInteractionProtocolAdapter(
    private val disclosureExecutor: Iso18013DisclosureExecutor,
    private val engagementManager: MdocEngagementManager? = null,
    priority: Int = 80,
) : WalletInteractionProtocolAdapter {
    override val capability: WalletProtocolCapability =
        WalletProtocolCapability(
            adapterId = ADAPTER_ID,
            protocol = WalletProtocol.ISO18013,
            flowKinds = listOf(WalletInteractionFlowKind.AttendedPresent, WalletInteractionFlowKind.CredentialPresent),
            priority = priority,
            labelKey = "wallet.interaction.adapter.iso18013",
        )

    override suspend fun canHandle(entryPoint: WalletEntryPoint): WalletProtocolMatch {
        val raw = entryPoint.raw.orEmpty().lowercase()
        return when {
            raw.startsWith("mdoc://") -> WalletProtocolMatch.strong(capability.priority, "iso18013.match.website_retrieval")
            raw.startsWith("mdoc:") -> WalletProtocolMatch.strong(capability.priority, "iso18013.match.reverse_engagement")
            raw.startsWith("mdoc-openid4vp://") -> WalletProtocolMatch.strong(capability.priority, "iso18013.match.openid4vp_presentation_exchange")
            entryPoint.kind == WalletEntryPointKind.NFC_HANDOVER -> WalletProtocolMatch.strong(capability.priority, "iso18013.match.nfc_handover")
            entryPoint.kind == WalletEntryPointKind.BLE_HANDOVER -> WalletProtocolMatch.strong(capability.priority, "iso18013.match.ble_handover")
            entryPoint.kind == WalletEntryPointKind.WIFI_AWARE_HANDOVER -> WalletProtocolMatch.weak(capability.priority, "iso18013.match.wifi_aware_handover_model_only")
            else -> WalletProtocolMatch.none
        }
    }

    override suspend fun start(
        context: WalletInteractionContext,
        entryPoint: WalletEntryPoint,
    ): WalletInteractionSession {
        context.storePrivate(
            mapOf(
                "entry_point.raw" to entryPoint.raw.orEmpty(),
                "entry_point.fingerprint" to entryPoint.summary().fingerprint.orEmpty(),
                "entry_point.kind" to entryPoint.kind.name,
            ),
        )
        if (entryPoint.kind == WalletEntryPointKind.WIFI_AWARE_HANDOVER) {
            val state =
                base(context, entryPoint).copy(
                    status = WalletInteractionStatus.UnsupportedEntryPoint,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.ISO18013_TRANSPORT_UNAVAILABLE,
                            messageKey = "wallet.interaction.error.iso18013_transport_unavailable",
                        ),
                )
            return WalletInteractionSession(context.sessionId, state)
        }

        val toAppResult = entryPoint.raw?.let { uri -> engagementManager?.toApp(uri, autoStart = false) }
        if (toAppResult != null && toAppResult.isErr) {
            val state =
                base(context, entryPoint).copy(
                    status = WalletInteractionStatus.Failed,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.ISO18013_ENGAGEMENT_FAILED,
                            messageKey = "wallet.interaction.error.iso18013_engagement_failed",
                        ),
                )
            return WalletInteractionSession(context.sessionId, state)
        }

        val reader =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.MDOC_READER,
                // Until the reader authenticates its request it names no party.
                identifier = UNIDENTIFIED_READER_IDENTIFIER,
            )
        val trust =
            context.trustResolver
                .resolve(
                    WalletCounterpartyTrustRequest(
                        counterparty = reader,
                        protocol = WalletProtocol.ISO18013,
                    ),
                ).let { trust -> trust.copy(policyAction = context.trustPolicy.evaluate(trust).action) }
        if (trust.policyAction == WalletTrustPolicyAction.BLOCK) {
            val state =
                base(context, entryPoint).copy(
                    status = WalletInteractionStatus.Failed,
                    disclosure = WalletDisclosureSummary(verifier = reader),
                    counterparty = reader,
                    trust = trust,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.ISO18013_READER_BLOCKED,
                            messageKey = "wallet.interaction.error.mdoc_reader_blocked",
                        ),
                )
            return WalletInteractionSession(context.sessionId, state)
        }
        val started =
            base(context, entryPoint).copy(
                status =
                    if (trust.policyAction == WalletTrustPolicyAction.ASK_USER ||
                        trust.policyAction == WalletTrustPolicyAction.FIRST_CONTACT_PROMPT
                    ) {
                        WalletInteractionStatus.TrustReview
                    } else {
                        WalletInteractionStatus.DisclosureConsent
                    },
                counterparty = reader,
                trust = trust,
                disclosure =
                    WalletDisclosureSummary(
                        verifier = reader,
                    ),
            )
        // ISO/IEC 18013-5 asks for consent on the requested data elements, so the reader's request is received and
        // reviewed before the holder is asked anything. An executor that cannot do that keeps the earlier flow.
        val state =
            when (val received = disclosureExecutor.receiveRequest(context, started)) {
                Iso18013RequestReceiveResult.NotSupported -> started
                is Iso18013RequestReceiveResult.Failed ->
                    started.copy(
                        status = WalletInteractionStatus.Failed,
                        terminal = true,
                        error = classifiedWalletInteractionError(received.code, received.messageKey, received.arguments),
                    )
                is Iso18013RequestReceiveResult.Received -> context.reviewedState(started, trust, received.review)
            }
        return WalletInteractionSession(context.sessionId, state)
    }

    /**
     * The state after the reader's request was reviewed, as the OpenID4VP path decides it: a blocked reader or a
     * request the wallet provider's relying-party policy refuses is stopped and the reader told so; a request that
     * goes beyond the registration (or whose registration could not be confirmed) under
     * [com.sphereon.wallet.interaction.WalletOverAskingPolicy.WARN_AND_APPROVE] goes to the trust review, where the
     * holder confirms it; otherwise the holder reviews what is shared.
     */
    private suspend fun WalletInteractionContext.reviewedState(
        started: WalletInteractionState,
        initialTrust: com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary,
        review: Iso18013RequestReview,
    ): WalletInteractionState {
        val registrationReview = review.decision == WalletRegistrationDecision.WARN_AND_APPROVE
        storePrivate(
            mapOf(
                Iso18013MdocDisclosureExecutor.DEVICE_REQUEST_RECEIVED_PRIVATE_KEY to "true",
                REGISTRATION_REVIEW_PRIVATE_KEY to registrationReview.toString(),
            ),
        )
        // The reader is known once its request is received: the encounter is recorded with the identity of its reader
        // authentication certificate, so the wallet's contact for this party is found or created as for OpenID4VP.
        val encounter = recordCounterpartyEncounter(WalletProtocol.ISO18013, readerCounterparty(requireNotNull(started.counterparty), review))
        val reader = encounter.counterparty
        val trust =
            (review.trust?.let { resolved -> resolved.copy(policyAction = trustPolicy.evaluate(resolved).action) } ?: initialTrust)
                .copy(counterparty = reader)
        val reviewed =
            started.copy(
                counterparty = reader,
                counterpartyEncounter = encounter,
                trust = trust,
                credentialSelection = review.selection,
                disclosure = WalletDisclosureSummary(verifier = reader, requestedClaims = review.requestedClaims),
            )
        val refusal =
            when {
                trust.policyAction == WalletTrustPolicyAction.BLOCK ->
                    WalletInteractionFailureCodes.ISO18013_READER_BLOCKED to "wallet.interaction.error.mdoc_reader_blocked"
                review.decision == WalletRegistrationDecision.REJECT_OVER_ASKING ->
                    WalletInteractionFailureCodes.ISO18013_READER_OVER_ASKING to "wallet.interaction.error.reader_over_asking"
                review.decision == WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED ->
                    WalletInteractionFailureCodes.ISO18013_REGISTRATION_CERTIFICATE_REQUIRED to "wallet.interaction.error.registration_certificate_required"
                else -> null
            }
        if (refusal != null) {
            val outcome = disclosureExecutor.refuse(this, reviewed)
            return reviewed.copy(
                status = WalletInteractionStatus.Failed,
                terminal = true,
                error =
                    classifiedWalletInteractionError(
                        code = refusal.first,
                        messageKey = refusal.second,
                        arguments =
                            buildMap {
                                review.selection.overAskingPolicy?.let { put("policy", it.name) }
                                put("registrationInvalid", review.registrationInvalid.toString())
                                put(Iso18013MdocDisclosureExecutor.READER_INFORMED_ARGUMENT, (outcome == Iso18013RefusalOutcome.READER_INFORMED).toString())
                            },
                    ),
            )
        }
        // A party the wallet met for the first time gets its contact named before anything else.
        if (encounter.organizationCreated) return reviewed.copy(status = WalletInteractionStatus.CounterpartyNotice)
        return reviewed.copy(status = reviewed.reviewStatus(registrationReview, encounter.firstInteraction))
    }

    /** The trust review when the holder must look at the reader first, else the share step. */
    private fun WalletInteractionState.reviewStatus(
        registrationReview: Boolean,
        firstInteraction: Boolean,
    ): WalletInteractionStatus =
        when {
            registrationReview ||
                firstInteraction ||
                trust?.policyAction == WalletTrustPolicyAction.ASK_USER ||
                trust?.policyAction == WalletTrustPolicyAction.FIRST_CONTACT_PROMPT
            -> WalletInteractionStatus.TrustReview
            else -> shareStatus()
        }

    /** Names or links the contact of a reader met for the first time, as the OpenID4VP flow does, then goes on. */
    private suspend fun WalletInteractionContext.resolveCounterpartyContact(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState {
        val encounter = sessionState.counterpartyEncounter
        val decision = action.counterpartyAssociation
        if (sessionState.status != WalletInteractionStatus.CounterpartyNotice || encounter == null || decision == null) {
            return sessionState.copy(
                revision = sessionState.revision + 1,
                error =
                    classifiedWalletInteractionError(
                        code = WalletInteractionFailureCodes.ISO18013_ACTION_COUNTERPARTY_RESOLUTION_NOT_ALLOWED,
                        messageKey = "wallet.interaction.error.action_not_allowed",
                    ),
            )
        }
        val resolvedEncounter =
            counterpartyEncounterRegistry.resolveAssociation(
                WalletCounterpartyAssociationRequest(
                    walletUnitId = sessionState.walletUnitId,
                    encounter = encounter,
                    decision = decision,
                ),
            )
        require(resolvedEncounter.resolved) { "wallet_counterparty_association_unresolved" }
        require(resolvedEncounter.associationCandidates.isEmpty()) { "wallet_counterparty_association_candidates_remaining" }
        require(resolvedEncounter.counterparty.role == encounter.counterparty.role) { "wallet_counterparty_association_role_changed" }
        require(resolvedEncounter.counterparty.identifier == encounter.counterparty.identifier) { "wallet_counterparty_association_identifier_changed" }
        val counterparty = resolvedEncounter.counterparty
        val registrationReview =
            privateSessionStore.get(sessionId, capability.adapterId)?.values?.get(REGISTRATION_REVIEW_PRIVATE_KEY) == "true"
        val resolved =
            sessionState.copy(
                revision = sessionState.revision + 1,
                counterparty = counterparty,
                counterpartyEncounter = resolvedEncounter,
                trust = sessionState.trust?.copy(counterparty = counterparty),
                disclosure = sessionState.disclosure?.copy(verifier = counterparty),
                error = null,
            )
        return resolved.copy(status = resolved.reviewStatus(registrationReview, resolvedEncounter.firstInteraction))
    }

    override suspend fun onCancelled(
        context: WalletInteractionContext,
        sessionState: WalletInteractionState,
    ) {
        // A cancelled session tells the reader that nothing is shared, like a decline.
        disclosureExecutor.refuse(context, sessionState)
    }

    /** The holder chooses what is shared when the request asks for documents, else only confirms. */
    private fun WalletInteractionState.shareStatus(): WalletInteractionStatus =
        if (credentialSelection?.requirements.orEmpty().isEmpty()) {
            WalletInteractionStatus.DisclosureConsent
        } else {
            WalletInteractionStatus.CredentialSelection
        }

    override suspend fun handle(
        context: WalletInteractionContext,
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState =
        when (action.type) {
            WalletInteractionActionType.DECLINE -> {
                // The holder refused: the reader is told that nothing is shared instead of losing the session silently.
                disclosureExecutor.refuse(context, sessionState)
                sessionState.next(WalletInteractionStatus.Cancelled, terminal = true)
            }

            WalletInteractionActionType.CONTINUE,
            WalletInteractionActionType.SELECT_CREDENTIALS,
            -> {
                if (sessionState.status == WalletInteractionStatus.CounterpartyNotice) {
                    // The contact is named first; nothing is shared from this step.
                    sessionState.copy(
                        revision = sessionState.revision + 1,
                        error =
                            classifiedWalletInteractionError(
                                code = WalletInteractionFailureCodes.ISO18013_ACTION_COUNTERPARTY_RESOLUTION_NOT_ALLOWED,
                                messageKey = "wallet.interaction.error.action_not_allowed",
                            ),
                    )
                } else if (sessionState.status == WalletInteractionStatus.TrustReview) {
                    sessionState.copy(
                        status = sessionState.shareStatus(),
                        revision = sessionState.revision + 1,
                    )
                } else {
                    context.storeSelection(sessionState, action)
                    context.authorizeMdocDisclosure(sessionState)
                }
            }

            WalletInteractionActionType.APPROVE_SECURITY_CHALLENGE -> {
                val grant = action.sensitiveInputRef?.let { context.sensitiveInputAuthority.consumeSecurityGrant(sessionState.sessionId, it) }
                val validation =
                    grant?.validateFor(
                        sessionState.securityChallenge,
                        sessionState.walletUnitId,
                        sessionState.counterparty?.identifier,
                        Clock.System.now().epochSeconds,
                    )
                if (grant == null || validation is WalletSecurityGrantValidation.Invalid) {
                    sessionState.next(
                        status = WalletInteractionStatus.Failed,
                        error =
                            classifiedWalletInteractionError(
                                WalletInteractionFailureCodes.ISO18013_SECURITY_GRANT_REF_INVALID,
                                "wallet.interaction.error.security_grant_ref_invalid",
                            ),
                    )
                } else {
                    context.storePrivate(mapOf("security_grant_id" to grant.grantId))
                    context.applyDisclosureResult(
                        sessionState.copy(revision = sessionState.revision + 1, securityChallenge = null),
                    )
                }
            }

            WalletInteractionActionType.RESOLVE_COUNTERPARTY_CONTACT -> {
                context.resolveCounterpartyContact(sessionState, action)
            }

            else -> {
                sessionState.next()
            }
        }

    private suspend fun WalletInteractionContext.authorizeMdocDisclosure(sessionState: WalletInteractionState): WalletInteractionState {
        val operationId = "${sessionState.sessionId.value}-mdoc-share"
        val operationBinding =
            securityAttribute(WalletSecurityContextAttributes.OPERATION_BINDING)
                ?: "operation:$operationId"
        val result =
            authorizeProtocolOperation(
                WalletProtocolExecutionRequest(
                    operationId = operationId,
                    sessionId = sessionState.sessionId,
                    sessionWalletUnitId = sessionState.walletUnitId,
                    protocol = WalletProtocol.ISO18013,
                    operation = WalletSecurityOperation.PRESENT_CREDENTIALS,
                    audience = sessionState.counterparty?.identifier,
                    keyRef = securityAttribute(WalletSecurityContextAttributes.KEY_REF),
                    walletUnitId = securityAttribute(WalletSecurityContextAttributes.WALLET_UNIT_ID),
                    walletAccountId = securityAttribute(WalletSecurityContextAttributes.WALLET_ACCOUNT_ID),
                    activationDecisionId = securityAttribute(WalletSecurityContextAttributes.ACTIVATION_DECISION_ID),
                    operationType = securityAttribute(WalletSecurityContextAttributes.OPERATION_TYPE),
                    operationBinding = operationBinding,
                    operationHash = securityAttribute(WalletSecurityContextAttributes.OPERATION_HASH),
                    nonce = securityAttribute(WalletSecurityContextAttributes.NONCE),
                ),
            )
        return when (result) {
            is WalletSecurityGateResult.Authorized -> {
                storePrivate(mapOf("security_grant_id" to result.grant.grantId))
                applyDisclosureResult(sessionState.copy(revision = sessionState.revision + 1, securityChallenge = null))
            }

            is WalletSecurityGateResult.ChallengeRequired -> {
                sessionState.copy(
                    status = WalletInteractionStatus.SecurityUnlockRequired,
                    revision = sessionState.revision + 1,
                    securityChallenge = result.challenge,
                )
            }

            is WalletSecurityGateResult.Denied -> {
                disclosureExecutor.refuse(this, sessionState)
                sessionState.next(
                    status = WalletInteractionStatus.Failed,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.ISO18013_SECURITY_DENIED,
                            messageKey = result.reasonKey,
                            arguments = result.arguments,
                        ),
                )
            }
        }
    }

    private suspend fun WalletInteractionContext.applyDisclosureResult(sessionState: WalletInteractionState): WalletInteractionState =
        when (val result = disclosureExecutor.sendDeviceResponse(this, sessionState)) {
            is Iso18013DisclosureExecutionResult.Sent -> {
                sessionState.next(
                    status = WalletInteractionStatus.Completed,
                    terminal = true,
                    message = WalletDisplayMessage(titleKey = result.titleKey),
                )
            }

            is Iso18013DisclosureExecutionResult.Sharing -> {
                sessionState.copy(
                    status = WalletInteractionStatus.Sharing,
                    message = WalletDisplayMessage(titleKey = result.titleKey),
                    error = null,
                )
            }

            is Iso18013DisclosureExecutionResult.RedirectRequired -> {
                val handoffRef =
                    sensitiveInputAuthority.register(
                        sessionId = sessionState.sessionId,
                        purpose = WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF,
                        value = result.redirectUri,
                    )
                sessionState.copy(
                    status = WalletInteractionStatus.AuthorizationRequired,
                    authorizationHandoffRef = handoffRef,
                    error = null,
                )
            }

            is Iso18013DisclosureExecutionResult.Failed -> {
                sessionState.next(
                    status = WalletInteractionStatus.Failed,
                    terminal = !result.retryable,
                    error =
                        classifiedWalletInteractionError(
                            code = result.code,
                            messageKey = result.messageKey,
                            arguments = result.arguments,
                        ),
                )
            }
        }

    /** Keeps the credentials the holder chose for the requested documents; a choice outside the candidates is ignored. */
    private suspend fun WalletInteractionContext.storeSelection(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ) {
        val requirements = sessionState.credentialSelection?.requirements.orEmpty().associateBy { it.id }
        val chosen =
            action.selection
                ?.selectedCredentialIdsByRequirement
                .orEmpty()
                .flatMap { (requirementId, ids) -> ids.filter { it in requirements[requirementId]?.candidateCredentialIds.orEmpty() } }
                .distinct()
        if (chosen.isNotEmpty()) {
            storePrivate(mapOf(Iso18013MdocDisclosureExecutor.SELECTED_CREDENTIAL_IDS_PRIVATE_KEY to chosen.joinToString(",")))
        }
    }

    private suspend fun WalletInteractionContext.storePrivate(values: Map<String, String>) {
        val sanitized = values.filterValues { it.isNotBlank() }
        if (sanitized.isEmpty()) return
        val existing = privateSessionStore.get(sessionId, capability.adapterId)?.values.orEmpty()
        privateSessionStore.put(
            sessionId,
            WalletInteractionPrivateSessionData(
                namespace = capability.adapterId,
                values = existing + sanitized,
            ),
        )
    }

    private fun base(
        context: WalletInteractionContext,
        entryPoint: WalletEntryPoint,
    ): WalletInteractionState =
        context.baseState(
            status = WalletInteractionStatus.DisclosureConsent,
            flowKind = WalletInteractionFlowKind.AttendedPresent,
            protocol = WalletProtocol.ISO18013,
            adapterId = capability.adapterId,
            entryPoint = entryPoint,
        )

    companion object {
        const val ADAPTER_ID: String = "iso18013"

        /** Private session key: the request goes beyond the registration and the holder confirms it on the trust review. */
        internal const val REGISTRATION_REVIEW_PRIVATE_KEY: String = "registration_review"
    }
}

private fun WalletInteractionContext.securityAttribute(key: String): String? = attributes[key]?.takeIf { it.isNotBlank() }
