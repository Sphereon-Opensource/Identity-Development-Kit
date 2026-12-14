/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.openid.oid4vci.common.model.AuthorizationCodeOfferGrant
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.common.model.CredentialOfferGrants
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.holder.Oid4vciHolderService
import com.sphereon.oauth2.client.util.extractQueryParameters
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.eudiContext
import com.sphereon.wallet.interaction.WalletApprovalOperation
import com.sphereon.wallet.interaction.WalletApprovalOperations
import com.sphereon.wallet.interaction.WalletSecurityGrant
import com.sphereon.wallet.interaction.WalletNestedPresentationExecutionResult
import com.sphereon.wallet.interaction.WalletAttendedAuthorizationRegistry
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationRequest
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.selfAssertedDisplayNameSource
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCredentialBranding
import com.sphereon.wallet.interaction.WalletCredentialOfferInfoDescriptor
import com.sphereon.wallet.interaction.WalletCredentialOfferSummary
import com.sphereon.wallet.interaction.WalletCredentialPreview
import com.sphereon.wallet.interaction.WalletDeferredRetrievalSummary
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
import com.sphereon.wallet.interaction.WalletSecurityContextAttributes
import com.sphereon.wallet.interaction.WalletSecurityGateResult
import com.sphereon.wallet.interaction.WalletSecurityOperation
import com.sphereon.wallet.interaction.WalletSecurityGrantValidation
import com.sphereon.wallet.interaction.validateFor
import com.sphereon.wallet.interaction.WalletTrustPolicyAction
import com.sphereon.wallet.interaction.WalletTrustSource
import com.sphereon.wallet.interaction.WalletTrustSourceType
import com.sphereon.wallet.interaction.WalletTrustStatus
import com.sphereon.wallet.interaction.WalletRelyingPartyPolicy
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationRequest
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResult
import com.sphereon.wallet.interaction.admitForIssuer
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.wallet.interaction.WalletTxCodeSpec
import com.sphereon.wallet.interaction.classifiedWalletInteractionError
import com.sphereon.wallet.interaction.walletInteractionStage
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.Json
import kotlin.time.Clock

/** From the second consecutive rejected tx code on, the holder is told the offer may have expired. */
private const val POSSIBLY_EXPIRED_AFTER_REJECTIONS = 2

class Oid4vciWalletInteractionProtocolAdapter(
    private val holder: Oid4vciHolderService? = null,
    private val issuanceExecutor: Oid4vciIssuanceExecutor,
    private val attendedAuthorizationRegistry: WalletAttendedAuthorizationRegistry = WalletAttendedAuthorizationRegistry.none,
    priority: Int = 100,
    /** Decides whether a missing or invalid issuer registration certificate warns or refuses the offer. */
    private val relyingPartyPolicy: WalletRelyingPartyPolicy = WalletRelyingPartyPolicy.default,
    private val clock: Clock = Clock.System,
) : WalletInteractionProtocolAdapter {
    override val capability: WalletProtocolCapability =
        WalletProtocolCapability(
            adapterId = ADAPTER_ID,
            protocol = WalletProtocol.OID4VCI,
            flowKinds = listOf(WalletInteractionFlowKind.CredentialReceive),
            priority = priority,
            labelKey = "wallet.interaction.adapter.oid4vci",
        )

    override suspend fun canHandle(entryPoint: WalletEntryPoint): WalletProtocolMatch {
        if (entryPoint.kind == WalletEntryPointKind.PARSED_OBJECT && entryPoint.parsedType == ISSUE_PARSED_TYPE) {
            return WalletProtocolMatch.strong(capability.priority, "oid4vci.match.wallet_initiated_issuance")
        }
        if (entryPoint.kind == WalletEntryPointKind.PARSED_OBJECT && entryPoint.parsedType == REFRESH_PARSED_TYPE) {
            return WalletProtocolMatch.strong(capability.priority, "oid4vci.match.credential_refresh")
        }
        if (entryPoint.kind == WalletEntryPointKind.PARSED_OBJECT && entryPoint.parsedType == DIGITAL_CREDENTIAL_PROTOCOL) {
            return WalletProtocolMatch.strong(capability.priority, "oid4vci.match.digital_credentials_api")
        }
        val raw = entryPoint.raw ?: return WalletProtocolMatch.none
        val lower = raw.lowercase()
        return when {
            lower.startsWith("openid-credential-offer://") -> {
                WalletProtocolMatch.strong(capability.priority, "oid4vci.match.credential_offer_uri")
            }

            "credential_offer=" in lower || "credential_offer_uri=" in lower -> {
                WalletProtocolMatch.strong(capability.priority, "oid4vci.match.credential_offer_parameter")
            }

            entryPoint.kind == WalletEntryPointKind.HTTPS_LINK && "credential" in lower && "offer" in lower -> {
                WalletProtocolMatch.weak(capability.priority, "oid4vci.match.https_credential_offer_candidate")
            }

            else -> {
                WalletProtocolMatch.none
            }
        }
    }

    override suspend fun start(
        context: WalletInteractionContext,
        entryPoint: WalletEntryPoint,
    ): WalletInteractionSession {
        if (entryPoint.kind == WalletEntryPointKind.PARSED_OBJECT && entryPoint.parsedType == REFRESH_PARSED_TYPE) {
            return startRefresh(context, entryPoint)
        }
        val walletInitiatedOffer =
            if (entryPoint.kind == WalletEntryPointKind.PARSED_OBJECT && entryPoint.parsedType == ISSUE_PARSED_TYPE) {
                entryPoint.parsed.walletInitiatedCredentialOfferOrNull()
                    ?: return invalidWalletInitiatedIssuance(context, entryPoint)
            } else {
                null
            }
        val rawOffer =
            walletInitiatedOffer?.let { Json.encodeToString(CredentialOffer.serializer(), it) }
                ?: entryPoint.raw?.let(::unwrapBrowserCredentialOfferInvocation)
                ?: entryPoint.parsed
                    ?.takeIf { entryPoint.parsedType == DIGITAL_CREDENTIAL_PROTOCOL }
                    ?.toString()
        context.updateOid4vciState { it.copy(entryPointRaw = rawOffer) }
        context.storePrivate(mapOf("entry_point.fingerprint" to entryPoint.summary().fingerprint.orEmpty()))
        val parsed = walletInteractionStage("oid4vci.offer-parse") { rawOffer?.let { raw -> holder?.let { context.parseOfferOnce(it, raw) } } }
        val offer = parsed?.takeIf { it.isOk }?.value
        val resolved =
            walletInteractionStage("oid4vci.offer-resolve") {
                offer?.let { parsedOffer -> holder?.let { context.resolveOfferOnce(it, checkNotNull(rawOffer), parsedOffer) } }?.takeIf { it.isOk }?.value
            }

        if (parsed != null && parsed.isErr) {
            val state =
                context
                    .baseState(
                        status = WalletInteractionStatus.Failed,
                        flowKind = WalletInteractionFlowKind.CredentialReceive,
                        protocol = WalletProtocol.OID4VCI,
                        adapterId = capability.adapterId,
                        entryPoint = entryPoint,
                    ).copy(
                        terminal = true,
                        error =
                            classifiedWalletInteractionError(
                                code = WalletInteractionFailureCodes.OID4VCI_OFFER_PARSE_FAILED,
                                messageKey = "wallet.interaction.error.oid4vci_offer_parse_failed",
                            ),
                    )
            return WalletInteractionSession(context.sessionId, state)
        }

        val unresolvedSummary = (offer ?: fallbackOffer(entryPoint)).toSummary(resolved?.issuerMetadata)
        val encounter =
            walletInteractionStage("oid4vci.counterparty-encounter") {
                context.recordCounterpartyEncounter(WalletProtocol.OID4VCI, unresolvedSummary.issuer)
            }
        val summary = unresolvedSummary.copy(issuer = encounter.counterparty)
        context.storePrivate(
            mapOf(
                "credential_issuer" to summary.issuer.identifier,
                "credential_configuration_ids" to summary.credentialConfigurationIds.joinToString(","),
                "pre_authorized_code_available" to summary.preAuthorizedCodeAvailable.toString(),
                "authorization_code_available" to summary.authorizationCodeAvailable.toString(),
            ),
        )
        val trust =
            walletInteractionStage("oid4vci.trust-resolve") {
                context.trustResolver
                    .resolve(
                        WalletCounterpartyTrustRequest(
                            counterparty = summary.issuer,
                            protocol = WalletProtocol.OID4VCI,
                            relyingPartyCertificates = resolved?.issuerMetadata?.relyingPartyCertificates(),
                        ),
                    ).let { trust -> trust.copy(policyAction = context.trustPolicy.evaluate(trust).action) }
                    .copy(counterparty = summary.issuer)
            }
        // Issuance checks (ETSI TS 119 472-3): an accepted issuer registration certificate must list the offered types.
        // Before the registration certificate becomes mandatory a gap only warns, unless the policy makes it a hard stop.
        // Only an issuer acting in the EUDI Wallet ecosystem is checked; any other issuer keeps its existing flow.
        val offeredConfigurations =
            resolved?.issuerMetadata?.credentialConfigurationsSupported.orEmpty().filterKeys { it in summary.credentialConfigurationIds }
        val registrationOutcome =
            trust.relyingParty
                ?.takeIf { it.eudiContext }
                ?.let { issuerRegistrationOutcome(it, offeredConfigurations, relyingPartyPolicy, clock.now()) }
        // The outcome stays with the offer so the holder sees whether the issuer registered to issue what it offers.
        val assessedSummary = summary.copy(registeredForOffer = registrationOutcome?.let { it == Oid4vciIssuerRegistrationOutcome.REGISTERED })
        if (registrationOutcome == Oid4vciIssuerRegistrationOutcome.REFUSE) {
            val state =
                context
                    .baseState(
                        status = WalletInteractionStatus.Failed,
                        flowKind = WalletInteractionFlowKind.CredentialReceive,
                        protocol = WalletProtocol.OID4VCI,
                        adapterId = capability.adapterId,
                        entryPoint = entryPoint,
                    ).copy(
                        counterparty = summary.issuer,
                        counterpartyEncounter = encounter,
                        trust = trust,
                        credentialOffer = assessedSummary,
                        terminal = true,
                        error =
                            classifiedWalletInteractionError(
                                code = WalletInteractionFailureCodes.OID4VCI_ISSUER_REGISTRATION_REQUIRED,
                                messageKey = "wallet.interaction.error.issuer_registration_required",
                            ),
                    )
            return WalletInteractionSession(context.sessionId, state)
        }
        val registrationWarning = registrationOutcome == Oid4vciIssuerRegistrationOutcome.WARN
        val issuerAuthentication =
            walletInteractionStage("oid4vci.issuer-authentication") {
                context.resolveIssuerAuthentication(summary.issuer, trust.issuerAuthentication)
            }
        val trustedListRecognized =
            trust.status != WalletTrustStatus.TRUSTED &&
                trustedListMatchesIssuer(issuerAuthentication?.trustedX509Anchors, summary.issuer.identifier)
        val resolvedTrust =
            if (trustedListRecognized) {
                trust.copy(
                    status = WalletTrustStatus.TRUSTED,
                    policyAction = WalletTrustPolicyAction.ALLOW,
                    sources =
                        trust.sources +
                            WalletTrustSource(
                                type = WalletTrustSourceType.EUDI_TRUSTED_LIST,
                                identifier = "trust-domain:trusted-list",
                                labelKey = "wallet.interaction.trust.source.eudi_trusted_list",
                            ),
                    diagnostics =
                        trust.diagnostics.filterNot { it == "wallet.interaction.trust.no_matching_anchor" } +
                            "wallet.interaction.trust.trusted_list_matched",
                    issuerAuthentication = issuerAuthentication,
                )
            } else {
                trust.copy(issuerAuthentication = issuerAuthentication)
            }
        if (!encounter.organizationCreated && resolvedTrust.policyAction == WalletTrustPolicyAction.BLOCK) {
            val state =
                context
                    .baseState(
                        status = WalletInteractionStatus.Failed,
                        flowKind = WalletInteractionFlowKind.CredentialReceive,
                        protocol = WalletProtocol.OID4VCI,
                        adapterId = capability.adapterId,
                        entryPoint = entryPoint,
                    ).copy(
                        counterparty = summary.issuer,
                        counterpartyEncounter = encounter,
                        trust = resolvedTrust,
                        issuerAuthentication = issuerAuthentication,
                        credentialOffer = assessedSummary,
                        terminal = true,
                        error =
                            classifiedWalletInteractionError(
                                code = WalletInteractionFailureCodes.OID4VCI_ISSUER_BLOCKED,
                                messageKey = "wallet.interaction.error.issuer_blocked",
                            ),
                    )
            return WalletInteractionSession(context.sessionId, state)
        }
        val status =
            when {
                encounter.organizationCreated -> WalletInteractionStatus.CounterpartyNotice
                registrationWarning ||
                    encounter.firstInteraction ||
                    resolvedTrust.policyAction == WalletTrustPolicyAction.WARN ||
                    resolvedTrust.policyAction == WalletTrustPolicyAction.ASK_USER ||
                    resolvedTrust.policyAction == WalletTrustPolicyAction.FIRST_CONTACT_PROMPT -> WalletInteractionStatus.TrustReview
                else -> WalletInteractionStatus.CredentialOfferReview
            }
        val state =
            context
                .baseState(
                    status = status,
                    flowKind = WalletInteractionFlowKind.CredentialReceive,
                    protocol = WalletProtocol.OID4VCI,
                    adapterId = capability.adapterId,
                    entryPoint = entryPoint,
                ).copy(
                    counterparty = summary.issuer,
                    counterpartyEncounter = encounter,
                    trust = resolvedTrust,
                    issuerAuthentication = issuerAuthentication,
                    credentialOffer = assessedSummary,
                    txCode =
                        if (summary.txCodeRequired) {
                            offer?.grants?.preAuthorizedCode?.txCode.toTxCodeSpec()
                        } else {
                            null
                        },
                    credentialPreview = summary.credentialConfigurationIds.map { id -> WalletCredentialPreview(id = id, name = id) },
                )
        return WalletInteractionSession(context.sessionId, state)
    }

    /**
     * A browser wallet accepts the complete browser invocation as an opaque entry point. The
     * protocol adapter is therefore the first layer that interprets a `credential_offer_uri`
     * wrapper. When that wrapper carries an OID4VCI deep link, hand the actual offer link to the
     * holder parser. A normal HTTPS offer document remains unchanged so the holder can fetch it
     * according to OID4VCI.
     */
    private fun unwrapBrowserCredentialOfferInvocation(rawEntryPoint: String): String {
        val nestedOffer = extractQueryParameters(rawEntryPoint)["credential_offer_uri"] ?: return rawEntryPoint
        return nestedOffer.takeIf { it.startsWith(CREDENTIAL_OFFER_SCHEME, ignoreCase = true) } ?: rawEntryPoint
    }

    private fun invalidWalletInitiatedIssuance(
        context: WalletInteractionContext,
        entryPoint: WalletEntryPoint,
    ): WalletInteractionSession =
        WalletInteractionSession(
            context.sessionId,
            context
                .baseState(
                    status = WalletInteractionStatus.Failed,
                    flowKind = WalletInteractionFlowKind.CredentialReceive,
                    protocol = WalletProtocol.OID4VCI,
                    adapterId = capability.adapterId,
                    entryPoint = entryPoint,
                ).copy(
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.OID4VCI_WALLET_INITIATED_INPUT_INVALID,
                            messageKey = "wallet.interaction.error.oid4vci_wallet_initiated_input_invalid",
                        ),
                ),
        )

    /**
     * Wallet-initiated credential refresh: a "normal engine session" per the
     * entry-point contract, but one that skips the offer/trust/tx-code pipeline entirely - there is
     * no issuer counterparty interaction to review, the wallet itself is driving reissuance of a
     * credential it already holds - and drives straight to a terminal state from this single
     * `start()` call, rather than waiting on a `handle()`-driven action like the offer flow does.
     */
    private suspend fun startRefresh(
        context: WalletInteractionContext,
        entryPoint: WalletEntryPoint,
    ): WalletInteractionSession {
        val baseState =
            context.baseState(
                status = WalletInteractionStatus.Completed,
                flowKind = WalletInteractionFlowKind.CredentialReceive,
                protocol = WalletProtocol.OID4VCI,
                adapterId = capability.adapterId,
                entryPoint = entryPoint,
            )
        val credentialRecordId = entryPoint.parsed.refreshCredentialRecordIdOrNull()
        val credentialInstanceId = entryPoint.parsed.refreshCredentialInstanceIdOrNull()
        if (credentialRecordId == null) {
            val state =
                baseState.copy(
                    status = WalletInteractionStatus.Failed,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.OID4VCI_REFRESH_CREDENTIAL_RECORD_ID_MISSING,
                            messageKey = "wallet.interaction.error.oid4vci_refresh_credential_record_id_missing",
                        ),
                )
            return WalletInteractionSession(context.sessionId, state)
        }
        val result = issuanceExecutor.refreshCredential(context, baseState, credentialRecordId, credentialInstanceId)
        val state =
            when (result) {
                is Oid4vciIssuanceExecutionResult.Received -> {
                    baseState.copy(
                        status = WalletInteractionStatus.Completed,
                        terminal = true,
                        credentialPreview = result.credentialPreview.withoutReceipts().ifEmpty { baseState.credentialPreview },
                        receivedCredentialPreview = result.credentialPreview,
                        message = WalletDisplayMessage(titleKey = result.titleKey),
                        error = null,
                    )
                }

                is Oid4vciIssuanceExecutionResult.Failed -> {
                    baseState.copy(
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

                is Oid4vciIssuanceExecutionResult.Deferred,
                is Oid4vciIssuanceExecutionResult.AuthorizationRequired,
                is Oid4vciIssuanceExecutionResult.NestedPresentationRequired,
                is Oid4vciIssuanceExecutionResult.ProofApprovalRequired,
                Oid4vciIssuanceExecutionResult.TxCodeRejected,
                -> {
                    // A wallet-initiated refresh never involves deferred issuance, an authorization
                    // redirect, or a nested OID4VP presentation - an executor returning one of these
                    // here is an internal contract violation, surfaced as a typed terminal failure
                    // instead of propagating a mismatched UI state to the client.
                    baseState.copy(
                        status = WalletInteractionStatus.Failed,
                        terminal = true,
                        error =
                            classifiedWalletInteractionError(
                                code = WalletInteractionFailureCodes.OID4VCI_REFRESH_UNEXPECTED_RESULT,
                                messageKey = "wallet.interaction.error.oid4vci_refresh_unexpected_result",
                            ),
                    )
                }
            }
        return WalletInteractionSession(context.sessionId, state)
    }

    override suspend fun handle(
        context: WalletInteractionContext,
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState =
        when (action.type) {
            WalletInteractionActionType.DECLINE -> {
                // Declining the presentation an Interactive Authorization asked for ends that authorization at the
                // server too: the wallet answers with an access_denied Authorization Error Response.
                if (sessionState.status == WalletInteractionStatus.CredentialSelection ||
                    sessionState.status == WalletInteractionStatus.DisclosureConsent
                ) {
                    issuanceExecutor.declineInteractiveAuthorization(context, sessionState)
                }
                sessionState.next(WalletInteractionStatus.Cancelled, terminal = true)
            }

            WalletInteractionActionType.RESOLVE_COUNTERPARTY_CONTACT -> {
                context.resolveCounterpartyContact(sessionState, action)
            }

            WalletInteractionActionType.CONTINUE -> {
                when (sessionState.status) {
                    WalletInteractionStatus.TrustReview ->
                        sessionState.copy(
                            status = WalletInteractionStatus.CredentialOfferReview,
                            revision = sessionState.revision + 1,
                            error = null,
                        )
                    WalletInteractionStatus.DisclosureConsent -> context.authorizeHolderOperation(sessionState, action)
                    WalletInteractionStatus.Failed ->
                        if (sessionState.canRetryHolderKeyProvisioning()) {
                            context.receiveCredentials(sessionState.copy(error = null), action)
                        } else {
                            sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_CONTINUE_NOT_ALLOWED)
                        }
                    else -> sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_CONTINUE_NOT_ALLOWED)
                }
            }

            WalletInteractionActionType.SELECT_CREDENTIALS -> {
                when (sessionState.status) {
                    WalletInteractionStatus.CredentialOfferReview -> context.acceptCredentialOffer(sessionState, action)
                    WalletInteractionStatus.CredentialSelection -> context.approveInteractiveAuthorizationPresentation(sessionState, action)
                    else -> sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_SELECTION_NOT_ALLOWED)
                }
            }

            WalletInteractionActionType.SUBMIT_TX_CODE -> {
                if (sessionState.status != WalletInteractionStatus.TxCodeRequired) {
                    sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_TX_CODE_NOT_ALLOWED)
                } else {
                    val txCode =
                        action.sensitiveInputRef?.let { ref ->
                            context.sensitiveInputAuthority.consume(
                                sessionId = sessionState.sessionId,
                                purpose = WalletInteractionSensitiveInputPurpose.OID4VCI_TRANSACTION_CODE,
                                ref = ref,
                            )
                        }
                    if (txCode.isNullOrBlank()) {
                        sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_TX_CODE_REF_INVALID)
                    } else {
                        context.updateOid4vciState { it.copy(txCode = txCode) }
                        context.receiveCredentials(sessionState, action)
                    }
                }
            }

            WalletInteractionActionType.AUTH_CALLBACK -> {
                if (sessionState.status != WalletInteractionStatus.AuthorizationRequired) {
                    sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_AUTH_CALLBACK_NOT_ALLOWED)
                } else {
                    val callback =
                        action.sensitiveInputRef?.let { ref ->
                            context.sensitiveInputAuthority.consume(
                                sessionId = sessionState.sessionId,
                                purpose = WalletInteractionSensitiveInputPurpose.OID4VCI_AUTHORIZATION_CALLBACK,
                                ref = ref,
                            )
                        }
                    if (callback.isNullOrBlank()) {
                        sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_AUTH_CALLBACK_REF_INVALID)
                    } else {
                        context.updateOid4vciState { it.copy(authorizationCallback = callback) }
                        val resumed =
                            context.applyIssuanceResult(
                                sessionState.copy(
                                    revision = sessionState.revision + 1,
                                    authorizationHandoffRef = null,
                                    error = null,
                                ),
                                action,
                            )
                        if (resumed.error?.code == WalletInteractionFailureCodes.OID4VCI_AUTHORIZATION_STATE_MISMATCH) {
                            // A redirect for another receive must not end this one; it keeps waiting for its own.
                            resumed.copy(
                                status = WalletInteractionStatus.AuthorizationRequired,
                                terminal = false,
                                authorizationHandoffRef = sessionState.authorizationHandoffRef,
                            )
                        } else {
                            resumed
                        }
                    }
                }
            }

            WalletInteractionActionType.APPROVE_SECURITY_CHALLENGE -> {
                if (sessionState.status != WalletInteractionStatus.SecurityUnlockRequired) {
                    sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_SECURITY_GRANT_NOT_ALLOWED)
                } else {
                    val grant =
                        action.sensitiveInputRef?.let { ref ->
                            walletInteractionStage("oid4vci.security-grant-consume") {
                                context.sensitiveInputAuthority.consumeSecurityGrant(sessionState.sessionId, ref)
                            }
                        }
                    val validation =
                        grant?.validateFor(
                            sessionState.securityChallenge,
                            sessionState.walletUnitId,
                            sessionState.counterparty?.identifier,
                            Clock.System.now().epochSeconds,
                        )
                    if (grant == null || validation is WalletSecurityGrantValidation.Invalid) {
                        sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_SECURITY_GRANT_REF_INVALID)
                    } else if (sessionState.securityChallenge?.operations.orEmpty().isNotEmpty()) {
                        val operations = requireNotNull(sessionState.securityChallenge).operations
                        if (context.privateValue(NESTED_PRESENTATION_APPROVAL_PRIVATE_KEY) == NESTED_PRESENTATION_APPROVAL_PENDING) {
                            context.applyNestedPresentationApproval(sessionState, grant, operations, action)
                        } else {
                            context.applyProofApproval(sessionState, grant, operations, action)
                        }
                    } else {
                        val operationBinding = grant.evidence["operation_binding"].orEmpty()
                        context.storePrivate(
                            mapOf(
                                "security_grant_id" to grant.grantId,
                                SECURITY_OPERATION_BINDING_PRIVATE_KEY to operationBinding,
                            ),
                        )
                        walletInteractionStage("oid4vci.attended-authorize") {
                            attendedAuthorizationRegistry.authorize(sessionState.walletUnitId, operationBinding, grant)
                        }
                        context.applyIssuanceResult(
                            sessionState.copy(
                                revision = sessionState.revision + 1,
                                securityChallenge = null,
                            ),
                            action,
                        )
                    }
                }
            }

            WalletInteractionActionType.RETRY_DEFERRED_RETRIEVAL,
            WalletInteractionActionType.RESUME_DEFERRED_RETRIEVAL,
            -> {
                context.applyIssuanceResult(
                    sessionState.copy(
                        status = WalletInteractionStatus.DeferredRetrievalPending,
                        revision = sessionState.revision + 1,
                        error = null,
                    ),
                )
            }

            else -> {
                sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_NOT_ALLOWED)
            }
        }

    private suspend fun WalletInteractionContext.resolveCounterpartyContact(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState {
        if (sessionState.status != WalletInteractionStatus.CounterpartyNotice) {
            return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_ACTION_COUNTERPARTY_RESOLUTION_NOT_ALLOWED)
        }
        val encounter = sessionState.counterpartyEncounter
            ?: return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_COUNTERPARTY_ENCOUNTER_MISSING)
        val decision = action.counterpartyAssociation
            ?: return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_COUNTERPARTY_ASSOCIATION_MISSING)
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
        val trust =
            trustResolver
                .resolve(
                    WalletCounterpartyTrustRequest(
                        counterparty = counterparty,
                        protocol = WalletProtocol.OID4VCI,
                    ),
                ).let { resolved -> resolved.copy(policyAction = trustPolicy.evaluate(resolved).action) }
                .copy(counterparty = counterparty)
        val issuerAuthentication = resolveIssuerAuthentication(counterparty, trust.issuerAuthentication)
        val resolvedTrust = trust.copy(issuerAuthentication = issuerAuthentication)
        val offer = sessionState.credentialOffer?.copy(issuer = counterparty)
        if (resolvedTrust.policyAction == WalletTrustPolicyAction.BLOCK) {
            return sessionState.copy(
                status = WalletInteractionStatus.Failed,
                revision = sessionState.revision + 1,
                counterparty = counterparty,
                counterpartyEncounter = resolvedEncounter,
                trust = resolvedTrust,
                issuerAuthentication = issuerAuthentication,
                credentialOffer = offer,
                terminal = true,
                error =
                    classifiedWalletInteractionError(
                        code = WalletInteractionFailureCodes.OID4VCI_ISSUER_BLOCKED,
                        messageKey = "wallet.interaction.error.issuer_blocked",
                    ),
            )
        }
        val nextStatus =
            if (resolvedEncounter.firstInteraction ||
                resolvedTrust.policyAction == WalletTrustPolicyAction.WARN ||
                resolvedTrust.policyAction == WalletTrustPolicyAction.ASK_USER ||
                resolvedTrust.policyAction == WalletTrustPolicyAction.FIRST_CONTACT_PROMPT
            ) {
                WalletInteractionStatus.TrustReview
            } else {
                WalletInteractionStatus.CredentialOfferReview
            }
        return sessionState.copy(
            status = nextStatus,
            revision = sessionState.revision + 1,
            counterparty = counterparty,
            counterpartyEncounter = resolvedEncounter,
            trust = resolvedTrust,
            issuerAuthentication = issuerAuthentication,
            credentialOffer = offer,
            error = null,
        )
    }

    private suspend fun WalletInteractionContext.acceptCredentialOffer(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState {
        val offered = sessionState.credentialOffer?.credentialConfigurationIds.orEmpty()
        val selected =
            action.selection
                ?.selectedCredentialIdsByRequirement
                .orEmpty()
                .values
                .flatten()
        if (selected.isEmpty()) return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_OFFER_SELECTION_EMPTY)
        if (selected.size != selected.distinct().size) return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_OFFER_SELECTION_DUPLICATE)
        if (selected.any { it !in offered }) return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_OFFER_SELECTION_UNKNOWN)

        val accepted =
            sessionState.copy(
                selectedCredentialConfigurationIds = selected,
                revision = sessionState.revision + 1,
                error = null,
            )
        return if (sessionState.credentialOffer?.txCodeRequired == true) {
            accepted.copy(status = WalletInteractionStatus.TxCodeRequired)
        } else {
            receiveCredentials(accepted, action)
        }
    }

    /**
     * Holder keys are provisioned before the grant is redeemed, so continuing after that failure
     * provisions them again and then redeems the still-unspent grant. A provisioning failure after a
     * redemption continues with the stored token instead; the spent grant is never exchanged again.
     */
    private fun WalletInteractionState.canRetryHolderKeyProvisioning(): Boolean =
        !terminal &&
            (
                error?.code == WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_STEP_UP_REQUIRED ||
                    error?.code == WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED ||
                    error?.code == WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED_AFTER_REDEMPTION
            )

    /**
     * Continues a receive after the holder accepted the offer: the token exchange, the holder keys
     * and the prepared proofs follow, and the holder approves those proofs before anything is
     * signed. The operation binding names this receive from the start, so the approval, the
     * prepared proofs and every signature carry the same one.
     */
    private suspend fun WalletInteractionContext.receiveCredentials(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState {
        val operationBinding =
            securityAttribute(WalletSecurityContextAttributes.OPERATION_BINDING)
                ?: "operation:${holderProofOperationId(sessionState)}"
        storePrivate(mapOf(SECURITY_OPERATION_BINDING_PRIVATE_KEY to operationBinding))
        return applyIssuanceResult(sessionState.copy(revision = sessionState.revision + 1, securityChallenge = null), action)
    }

    private fun holderProofOperationId(sessionState: WalletInteractionState): String = "${sessionState.sessionId.value}-holder-proof"

    /**
     * Asks the holder to approve the prepared proofs of this receive on this wallet unit, once. A
     * composition that needs no attended approval authorizes them directly.
     */
    private suspend fun WalletInteractionContext.requestProofApproval(
        sessionState: WalletInteractionState,
        required: Oid4vciIssuanceExecutionResult.ProofApprovalRequired,
        action: WalletInteractionAction?,
    ): WalletInteractionState {
        val result =
            walletInteractionStage("oid4vci.security-gate") {
                authorizeProtocolOperation(
                    WalletProtocolExecutionRequest(
                        operationId = holderProofOperationId(sessionState),
                        sessionId = sessionState.sessionId,
                        sessionWalletUnitId = sessionState.walletUnitId,
                        protocol = WalletProtocol.OID4VCI,
                        operation = WalletSecurityOperation.PRESENT_PROOF,
                        audience = required.audience,
                        walletUnitId = sessionState.walletUnitId,
                        walletAccountId = required.walletAccountId,
                        operationBinding = required.operationBinding,
                        operations = required.operations,
                    ),
                )
            }
        return when (result) {
            is WalletSecurityGateResult.Authorized ->
                applyProofApproval(sessionState, result.grant, required.operations, action)

            is WalletSecurityGateResult.ChallengeRequired ->
                sessionState.copy(
                    status = WalletInteractionStatus.SecurityUnlockRequired,
                    securityChallenge = result.challenge.copy(operations = required.operations),
                    error = null,
                )

            is WalletSecurityGateResult.Denied ->
                sessionState.next(
                    status = WalletInteractionStatus.Failed,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.OID4VCI_SECURITY_DENIED,
                            messageKey = result.reasonKey,
                            arguments = result.arguments,
                        ),
                )
        }
    }

    /**
     * Records the holder's approval of exactly [operations] and signs them. The grant handed to the
     * signer lists the approved operations from this server's own challenge, never from the client.
     */
    private suspend fun WalletInteractionContext.applyProofApproval(
        sessionState: WalletInteractionState,
        grant: WalletSecurityGrant,
        operations: List<WalletApprovalOperation>,
        action: WalletInteractionAction?,
    ): WalletInteractionState {
        val pending = oid4vciState().pendingProofs
        val prepared = pending?.prepared?.proofs.orEmpty().map { WalletApprovalOperation(it.keyRef.keyRef ?: it.keyRef.keyId, it.digestBinding) }
        if (pending == null || prepared != operations) {
            return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_SECURITY_GRANT_REF_INVALID)
        }
        val operationBinding = pending.prepared.proofs.first().operationBinding
        val listedGrant =
            grant.copy(
                evidence =
                    grant.evidence +
                        mapOf(
                            "operation_binding" to operationBinding,
                            WalletApprovalOperations.EVIDENCE_KEY to WalletApprovalOperations.encode(operations),
                        ),
            )
        storePrivate(mapOf("security_grant_id" to grant.grantId, SECURITY_OPERATION_BINDING_PRIVATE_KEY to operationBinding))
        updateOid4vciState { it.copy(pendingProofs = it.pendingProofs?.copy(approved = true)) }
        walletInteractionStage("oid4vci.attended-authorize") {
            attendedAuthorizationRegistry.authorize(sessionState.walletUnitId, operationBinding, listedGrant)
        }
        return applyIssuanceResult(sessionState.copy(revision = sessionState.revision + 1, securityChallenge = null), action)
    }

    private fun WalletInteractionState.rejectAction(code: String): WalletInteractionState =
        copy(
            revision = revision + 1,
            error =
                classifiedWalletInteractionError(
                    code = code,
                    messageKey = "wallet.interaction.error.action_not_allowed",
                ),
        )

    /**
     * The holder shared credentials for the presentation an Interactive Authorization asked for. As for a direct
     * presentation, the holder-key signatures it needs are prepared first and the holder approves exactly those, once,
     * before anything is signed. A composition whose signatures need no listed approval keeps the holder-operation gate.
     */
    private suspend fun WalletInteractionContext.approveInteractiveAuthorizationPresentation(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState {
        val operations =
            when (val prepared = issuanceExecutor.prepareInteractiveAuthorizationPresentation(this, sessionState, action)) {
                is WalletNestedPresentationExecutionResult.Success -> prepared.value
                is WalletNestedPresentationExecutionResult.Failed ->
                    return sessionState.next(
                        status = WalletInteractionStatus.Failed,
                        terminal = !prepared.retryable,
                        error = classifiedWalletInteractionError(prepared.code, prepared.messageKey, prepared.arguments),
                    )
            }
        if (operations.isEmpty()) return authorizeHolderOperation(sessionState, action)
        val operationBinding =
            privateValue(SECURITY_OPERATION_BINDING_PRIVATE_KEY)
                ?: return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_SECURITY_GRANT_REF_INVALID)
        // The prepared list is kept server-side; an approval is only accepted for exactly this list.
        storePrivate(
            mapOf(
                NESTED_PRESENTATION_APPROVAL_PRIVATE_KEY to NESTED_PRESENTATION_APPROVAL_PENDING,
                NESTED_PRESENTATION_OPERATIONS_PRIVATE_KEY to WalletApprovalOperations.encode(operations),
            ),
        )
        val approval =
            authorizeProtocolOperation(
                WalletProtocolExecutionRequest(
                    operationId = "${sessionState.sessionId.value}-interactive-authorization-presentation",
                    sessionId = sessionState.sessionId,
                    sessionWalletUnitId = sessionState.walletUnitId,
                    protocol = WalletProtocol.OID4VCI,
                    operation = WalletSecurityOperation.PRESENT_CREDENTIALS,
                    audience = sessionState.counterparty?.identifier,
                    walletUnitId = sessionState.walletUnitId,
                    operationBinding = operationBinding,
                    operations = operations,
                ),
            )
        return when (approval) {
            is WalletSecurityGateResult.Authorized -> applyNestedPresentationApproval(sessionState, approval.grant, operations, action)
            is WalletSecurityGateResult.ChallengeRequired ->
                sessionState.copy(
                    status = WalletInteractionStatus.SecurityUnlockRequired,
                    revision = sessionState.revision + 1,
                    securityChallenge = approval.challenge.copy(operations = operations),
                    error = null,
                )
            is WalletSecurityGateResult.Denied ->
                sessionState.next(
                    status = WalletInteractionStatus.Failed,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.OID4VCI_SECURITY_DENIED,
                            messageKey = approval.reasonKey,
                            arguments = approval.arguments,
                        ),
                )
        }
    }

    /**
     * Records the holder's approval of exactly [operations], the signatures of the prepared Interactive Authorization
     * presentation, and continues the authorization with it. The grant handed to the signer lists the approved
     * operations from this server's own challenge, never from the client.
     */
    private suspend fun WalletInteractionContext.applyNestedPresentationApproval(
        sessionState: WalletInteractionState,
        grant: WalletSecurityGrant,
        operations: List<WalletApprovalOperation>,
        action: WalletInteractionAction?,
    ): WalletInteractionState {
        val operationBinding =
            privateValue(SECURITY_OPERATION_BINDING_PRIVATE_KEY)
                ?: return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_SECURITY_GRANT_REF_INVALID)
        // Only the list this server prepared and challenged for can be approved, never one carried by the request.
        val prepared = privateValue(NESTED_PRESENTATION_OPERATIONS_PRIVATE_KEY)
        if (prepared == null || prepared != WalletApprovalOperations.encode(operations)) {
            return sessionState.rejectAction(WalletInteractionFailureCodes.OID4VCI_SECURITY_GRANT_REF_INVALID)
        }
        storePrivate(
            mapOf(
                "security_grant_id" to grant.grantId,
                NESTED_PRESENTATION_APPROVAL_PRIVATE_KEY to NESTED_PRESENTATION_APPROVAL_DONE,
            ),
        )
        attendedAuthorizationRegistry.authorize(
            sessionState.walletUnitId,
            operationBinding,
            grant.copy(
                evidence =
                    grant.evidence +
                        mapOf(
                            "operation_binding" to operationBinding,
                            WalletApprovalOperations.EVIDENCE_KEY to WalletApprovalOperations.encode(operations),
                        ),
            ),
        )
        return applyIssuanceResult(sessionState.copy(revision = sessionState.revision + 1, securityChallenge = null), action)
    }

    private suspend fun WalletInteractionContext.privateValue(key: String): String? =
        privateSessionStore.get(sessionId, capability.adapterId)?.values?.get(key)?.takeIf(String::isNotBlank)

    private suspend fun WalletInteractionContext.authorizeHolderOperation(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState {
        val operationId = "${sessionState.sessionId.value}-holder-proof"
        // Explicit launch attribute wins; otherwise bind to this protocol operation (same default
        // the security gate used to synthesize before operationBinding became a required field).
        val operationBinding =
            securityAttribute(WalletSecurityContextAttributes.OPERATION_BINDING)
                ?: "operation:$operationId"
        val result =
            walletInteractionStage("oid4vci.security-gate") {
                authorizeProtocolOperation(
                    WalletProtocolExecutionRequest(
                        operationId = operationId,
                        sessionId = sessionState.sessionId,
                        sessionWalletUnitId = sessionState.walletUnitId,
                        protocol = WalletProtocol.OID4VCI,
                        operation = WalletSecurityOperation.PRESENT_PROOF,
                        audience = sessionState.counterparty?.identifier,
                        keyRef = securityAttribute(WalletSecurityContextAttributes.KEY_REF),
                        walletUnitId = securityAttribute(WalletSecurityContextAttributes.WALLET_UNIT_ID)
                            ?: sessionState.walletUnitId,
                        walletAccountId = securityAttribute(WalletSecurityContextAttributes.WALLET_ACCOUNT_ID),
                        activationDecisionId = securityAttribute(WalletSecurityContextAttributes.ACTIVATION_DECISION_ID),
                        operationType = securityAttribute(WalletSecurityContextAttributes.OPERATION_TYPE),
                        operationBinding = operationBinding,
                        operationHash = securityAttribute(WalletSecurityContextAttributes.OPERATION_HASH),
                        nonce = securityAttribute(WalletSecurityContextAttributes.NONCE),
                    ),
                )
            }
        return when (result) {
            is WalletSecurityGateResult.Authorized -> {
                val operationBinding = result.grant.evidence["operation_binding"].orEmpty()
                storePrivate(
                    mapOf(
                        "security_grant_id" to result.grant.grantId,
                        SECURITY_OPERATION_BINDING_PRIVATE_KEY to operationBinding,
                    ),
                )
                walletInteractionStage("oid4vci.attended-authorize") {
                    attendedAuthorizationRegistry.authorize(sessionState.walletUnitId, operationBinding, result.grant)
                }
                applyIssuanceResult(sessionState.copy(revision = sessionState.revision + 1, securityChallenge = null), action)
            }

            is WalletSecurityGateResult.ChallengeRequired -> {
                sessionState.copy(
                    status = WalletInteractionStatus.SecurityUnlockRequired,
                    revision = sessionState.revision + 1,
                    securityChallenge = result.challenge,
                )
            }

            is WalletSecurityGateResult.Denied -> {
                sessionState.next(
                    status = WalletInteractionStatus.Failed,
                    terminal = true,
                    error =
                        classifiedWalletInteractionError(
                            code = WalletInteractionFailureCodes.OID4VCI_SECURITY_DENIED,
                            messageKey = result.reasonKey,
                            arguments = result.arguments,
                        ),
                )
            }
        }
    }

    /** Receipts describe stored bodies and belong only on [WalletInteractionState.receivedCredentialPreview]. */
    private fun List<WalletCredentialPreview>.withoutReceipts(): List<WalletCredentialPreview> = map { it.copy(receipt = null) }

    private suspend fun WalletInteractionContext.applyIssuanceResult(
        sessionState: WalletInteractionState,
        action: WalletInteractionAction? = null,
    ): WalletInteractionState =
        when (val result = walletInteractionStage("oid4vci.issuance-execute") { issuanceExecutor.requestCredential(this, sessionState, action) }) {
            is Oid4vciIssuanceExecutionResult.Received -> {
                val received =
                    sessionState.copy(
                        credentialPreview = result.credentialPreview.withoutReceipts().ifEmpty { sessionState.credentialPreview },
                        receivedCredentialPreview = result.credentialPreview,
                        message = WalletDisplayMessage(titleKey = result.titleKey),
                        error = null,
                    )
                // The credential is stored, which is the success. The executor tells the issuer (OID4VCI 1.0
                // Section 11) after this step returns; the receipt never waits for that report or depends on it.
                received.next(
                    status = WalletInteractionStatus.Completed,
                    terminal = true,
                    message = WalletDisplayMessage(titleKey = result.titleKey),
                )
            }

            is Oid4vciIssuanceExecutionResult.Deferred -> {
                sessionState.copy(
                    status = WalletInteractionStatus.DeferredRetrievalPending,
                    deferred =
                        WalletDeferredRetrievalSummary(
                            intervalSeconds = result.intervalSeconds,
                            attempt = result.attempt,
                            resumable = result.resumable,
                        ),
                    error = null,
                )
            }

            is Oid4vciIssuanceExecutionResult.ProofApprovalRequired -> requestProofApproval(sessionState, result, action)

            is Oid4vciIssuanceExecutionResult.AuthorizationRequired -> {
                val handoffRef =
                    sensitiveInputAuthority.register(
                        sessionId = sessionState.sessionId,
                        purpose = WalletInteractionSensitiveInputPurpose.OID4VCI_AUTHORIZATION_HANDOFF,
                        value = result.authorizationUrl,
                    )
                sessionState.copy(
                    status = WalletInteractionStatus.AuthorizationRequired,
                    authorizationHandoffRef = handoffRef,
                    error = null,
                )
            }

            is Oid4vciIssuanceExecutionResult.NestedPresentationRequired -> {
                sessionState.copy(
                    status =
                        if (result.credentialSelection
                                ?.requirements
                                .orEmpty()
                                .isEmpty()
                        ) {
                            WalletInteractionStatus.DisclosureConsent
                        } else {
                            WalletInteractionStatus.CredentialSelection
                        },
                    credentialSelection = result.credentialSelection,
                    disclosure = result.disclosure,
                    error = null,
                )
            }

            Oid4vciIssuanceExecutionResult.TxCodeRejected -> {
                // The wrong code is forgotten; the offer and pre-authorized code stay for the retry.
                updateOid4vciState { it.copy(txCode = null, txCodeRejections = it.txCodeRejections + 1) }
                val rejections = oid4vciState().txCodeRejections
                sessionState
                    .next(status = WalletInteractionStatus.TxCodeRequired)
                    .copy(
                        txCode =
                            (sessionState.txCode ?: WalletTxCodeSpec(descriptionKey = "wallet.interaction.tx_code.required"))
                                .copy(rejected = true, possiblyExpired = rejections >= POSSIBLY_EXPIRED_AFTER_REJECTIONS),
                    )
            }

            is Oid4vciIssuanceExecutionResult.Failed -> {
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

    /** The offer's tx_code object as UI-safe guidance; the description stays plain text, at most 300 characters. */
    private fun com.sphereon.openid.oid4vci.common.model.TxCodeConfig?.toTxCodeSpec(): WalletTxCodeSpec =
        WalletTxCodeSpec(
            inputMode = this?.inputMode?.takeIf(String::isNotBlank),
            length = this?.length?.takeIf { it > 0 },
            descriptionKey = "wallet.interaction.tx_code.required",
            arguments =
                this?.description?.trim()?.take(300)?.takeIf(String::isNotEmpty)
                    ?.let { mapOf("description" to it) }
                    .orEmpty(),
        )

    private fun localizedClaimNames(displays: List<com.sphereon.openid.oid4vci.common.model.ClaimDisplay>?): Map<String, String> =
        displays.orEmpty()
            .mapNotNull { display -> display.locale?.takeIf(String::isNotBlank)?.let { it to display.name } }
            .filter { (_, name) -> name.isNotBlank() }
            .distinctBy { (locale, _) -> locale.lowercase() }
            .toMap()

    private fun CredentialOffer.toSummary(metadata: CredentialIssuerMetadata? = null): WalletCredentialOfferSummary {
        val issuerDisplays = metadata?.display.orEmpty()
        val activeIssuerDisplay = issuerDisplays.firstOrNull()
        val issuer =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.ISSUER,
                identifier = credentialIssuer,
                displayName = activeIssuerDisplay?.name ?: credentialIssuer,
                displayNameSource = selfAssertedDisplayNameSource(activeIssuerDisplay?.name),
                logoUri = activeIssuerDisplay?.logo?.uri ?: issuerDisplays.firstNotNullOfOrNull { it.logo?.uri },
                localizedBranding =
                    issuerDisplays.map { display ->
                        com.sphereon.wallet.interaction.WalletCounterpartyLocalizedBranding(
                            locale = display.locale,
                            name = display.name,
                            logoUri = display.logo?.uri,
                            logoAltText = display.logo?.altText,
                            description = display.description,
                            backgroundImageUri = display.backgroundImage?.uri,
                            backgroundColor = display.backgroundColor,
                            textColor = display.textColor,
                        )
                    },
            )
        val preAuth = grants?.preAuthorizedCode
        val auth = grants?.authorizationCode
        return WalletCredentialOfferSummary(
            issuer = issuer,
            credentialConfigurationIds = credentialConfigurationIds,
            preAuthorizedCodeAvailable = preAuth != null,
            authorizationCodeAvailable = auth != null,
            txCodeRequired = preAuth?.txCode != null,
            branding =
                credentialConfigurationIds.map { id ->
                    val configuration = metadata?.credentialConfigurationsSupported?.get(id)
                    val display = configuration?.credentialMetadata?.display?.firstOrNull() ?: configuration?.display?.firstOrNull()
                    val info =
                        configuration?.credentialMetadata?.claims.orEmpty().mapNotNull { claim ->
                            val path = claim.path.mapNotNull { element -> element.toString().trim('"').takeIf(String::isNotBlank) }
                            val name = claim.display?.firstOrNull()?.name ?: path.lastOrNull()
                            name?.let {
                                WalletCredentialOfferInfoDescriptor(
                                    path = path,
                                    displayName = it,
                                    localizedDisplayNames = localizedClaimNames(claim.display),
                                )
                            }
                        }.ifEmpty {
                            configuration?.claims.orEmpty().mapNotNull { claim ->
                                val name = claim.display?.firstOrNull()?.name ?: claim.path.lastOrNull()
                                name?.let {
                                    WalletCredentialOfferInfoDescriptor(
                                        path = claim.path,
                                        displayName = it,
                                        localizedDisplayNames = localizedClaimNames(claim.display),
                                    )
                                }
                            }
                        }
                    WalletCredentialBranding(
                        credentialConfigurationId = id,
                        name = display?.name ?: id,
                        locale = display?.locale,
                        description = display?.description,
                        logoUri = display?.logo?.uri,
                        backgroundImageUri = display?.backgroundImage?.uri,
                        backgroundColor = display?.backgroundColor,
                        textColor = display?.textColor,
                        info = info,
                    )
                },
        )
    }

    private fun fallbackOffer(entryPoint: WalletEntryPoint): CredentialOffer =
        CredentialOffer(
            credentialIssuer = entryPoint.raw?.substringAfter("credential_issuer=", missingDelimiterValue = "unknown-issuer")?.substringBefore("&") ?: "unknown-issuer",
            credentialConfigurationIds = listOf("credential"),
            grants = null,
        )

    companion object {
        private const val CREDENTIAL_OFFER_SCHEME: String = "openid-credential-offer://"
        const val ADAPTER_ID: String = "oid4vci"
        const val SECURITY_OPERATION_BINDING_PRIVATE_KEY: String = "security_operation_binding"

        /** Whether the listed approval being asked for is the Interactive Authorization presentation's. */
        internal const val NESTED_PRESENTATION_APPROVAL_PRIVATE_KEY: String = "iae_presentation_approval"
        internal const val NESTED_PRESENTATION_APPROVAL_PENDING: String = "pending"
        internal const val NESTED_PRESENTATION_APPROVAL_DONE: String = "approved"
        internal const val NESTED_PRESENTATION_OPERATIONS_PRIVATE_KEY: String = "iae_presentation_operations"
        const val DIGITAL_CREDENTIAL_PROTOCOL: String = "openid4vci-v1"

        /**
         * `WalletEntryPointKind.PARSED_OBJECT` type for normal wallet-initiated issuance:
         * `parsed = {"credentialIssuer":"...","credentialConfigurationIds":["..."]}`.
         */
        const val ISSUE_PARSED_TYPE: String = "com.sphereon.wallet.credential.issue"

        /**
         * `WalletEntryPointKind.PARSED_OBJECT` type claimed for a wallet-initiated credential
         * refresh entry point: `parsed = {"credentialRecordId": "..."}`.
         */
        const val REFRESH_PARSED_TYPE: String = "com.sphereon.wallet.credential.refresh"
    }
}

private suspend fun WalletInteractionContext.resolveIssuerAuthentication(
    counterparty: WalletCounterpartySummary,
    trustAuthentication: WalletIssuerAuthenticationResult?,
): WalletIssuerAuthenticationResult? {
    val policyResult = issuerAuthenticationResolver.resolve(
        WalletIssuerAuthenticationRequest(
            counterparty = counterparty,
            protocol = WalletProtocol.OID4VCI,
        ),
    )
    val policyAuthentication = policyResult?.admitForIssuer(counterparty.identifier)
    val admittedTrust = trustAuthentication?.admitForIssuer(counterparty.identifier)

    return when {
        trustAuthentication != null && admittedTrust == null -> null
        trustAuthentication != null && policyResult != null && policyAuthentication == null -> null
        admittedTrust != null && policyAuthentication != null ->
            admittedTrust.takeIf {
                it.issuer == policyAuthentication.issuer &&
                    it.credentialIssuer == policyAuthentication.credentialIssuer &&
                    it.trustedJwks == policyAuthentication.trustedJwks &&
                    it.credentialIssuerPublicKeys?.map { key -> generateJwkThumbprint(key.toPublicKey()) }?.toSet() ==
                    policyAuthentication.credentialIssuerPublicKeys?.map { key -> generateJwkThumbprint(key.toPublicKey()) }?.toSet()
            }
        admittedTrust != null -> admittedTrust
        else -> policyAuthentication
    }
}

private fun JsonElement?.walletInitiatedCredentialOfferOrNull(): CredentialOffer? {
    val input = this as? JsonObject ?: return null
    val credentialIssuer =
        (input["credentialIssuer"] as? JsonPrimitive)
            ?.contentOrNull
            ?.takeIf(String::isNotBlank)
            ?: return null
    val credentialConfigurationIds =
        (input["credentialConfigurationIds"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank) }
            ?.distinct()
            ?.takeIf(List<String>::isNotEmpty)
            ?: return null
    val authorizationServer =
        (input["authorizationServer"] as? JsonPrimitive)
            ?.contentOrNull
            ?.takeIf(String::isNotBlank)
    return CredentialOffer(
        credentialIssuer = credentialIssuer,
        credentialConfigurationIds = credentialConfigurationIds,
        grants =
            CredentialOfferGrants(
                authorizationCode = AuthorizationCodeOfferGrant(authorizationServer = authorizationServer),
            ),
    )
}

private fun WalletInteractionContext.securityAttribute(key: String): String? = attributes[key]?.takeIf { it.isNotBlank() }

private fun JsonElement?.refreshCredentialRecordIdOrNull(): String? =
    (this as? JsonObject)
        ?.get("credentialRecordId")
        ?.let { (it as? JsonPrimitive)?.contentOrNull }
        ?.takeIf { it.isNotBlank() }

private fun JsonElement?.refreshCredentialInstanceIdOrNull(): String? =
    (this as? JsonObject)
        ?.get("credentialInstanceId")
        ?.let { (it as? JsonPrimitive)?.contentOrNull }
        ?.takeIf { it.isNotBlank() }
