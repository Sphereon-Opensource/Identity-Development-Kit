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

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.events.EventTypes
import com.sphereon.core.api.service.ServiceCommandRegistry
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.core.events.SessionEventService
import com.sphereon.data.store.credential.design.CredentialDesignService
import com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.signing.CapturedAsServerConfig
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.common.model.CredentialResponse
import com.sphereon.openid.oid4vci.common.model.CredentialResponseItem
import com.sphereon.openid.oid4vci.common.model.Oid4vciErrors
import com.sphereon.openid.oid4vci.issuer.Oid4vciIssuerSessionEventTypes
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributionWaiter
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationSelectionRequest
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationServerDeployment
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationServerSelection
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciCredentialAuthorizationSelection
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciIssuerAuthorizationPolicyProvider
import com.sphereon.openid.oid4vci.issuer.bridge.Oid4vciAuthorizationServerBridge
import com.sphereon.openid.oid4vci.issuer.bridge.TokenClientIdentification
import com.sphereon.openid.oid4vci.issuer.bridge.ValidateAccessTokenArgs
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedWalletInstanceAttestationEvidence
import com.sphereon.openid.oid4vci.issuer.bridge.authorizationServerTarget
import com.sphereon.openid.oid4vci.issuer.command.HandleCredentialRequestArgs
import com.sphereon.openid.oid4vci.issuer.command.HandleCredentialRequestCommand
import com.sphereon.openid.oid4vci.issuer.command.MintDeferralScopedTokenArgs
import com.sphereon.openid.oid4vci.issuer.command.MintDeferralScopedTokenCommand
import com.sphereon.openid.oid4vci.issuer.config.MissingRequiredClaimsPolicy
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerInstanceIdProvider
import com.sphereon.openid.oid4vci.issuer.config.ResolveWalletProviderTrustArgs
import com.sphereon.openid.oid4vci.issuer.config.requireCanonicalOid4vciIssuerInstanceId
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.hook.PostIssuanceHookArgs
import com.sphereon.openid.oid4vci.issuer.impl.encryption.CredentialResponseEncryptor
import com.sphereon.openid.oid4vci.issuer.impl.event.emitOid4vciSessionHistoryEvent
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaimsSource
import com.sphereon.openid.oid4vci.issuer.impl.nonce.NonceManager
import com.sphereon.openid.oid4vci.issuer.impl.proof.ProofVerifier
import com.sphereon.openid.oid4vci.issuer.impl.proof.expectedProofIssuer
import com.sphereon.openid.oid4vci.issuer.lifecycle.DeferredIssuanceSignal
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleResult
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciWalletInitiatedLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciFailureEndpoint
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceFailure
import com.sphereon.openid.oid4vci.issuer.lifecycle.reportIssuanceFailure
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedKeyAttestation
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedProof
import com.sphereon.openid.oid4vci.issuer.spi.IssuerFederationEntityResolver
import com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver
import com.sphereon.openid.oid4vci.issuer.store.CredentialIssuanceSessionStore
import com.sphereon.openid.oid4vci.issuer.store.CredentialRequestIdentity
import com.sphereon.openid.oid4vci.issuer.store.CredentialRequestIdentityStore
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.openid.oid4vci.issuer.store.NotificationStateStore
import com.sphereon.openid.oid4vci.issuer.store.Oid4vciSessionIdentity
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlin.uuid.Uuid

/**
 * Orchestrates credential issuance per OID4VCI 1.0 Section 8.
 *
 * Immediate issuance flow (Phase 4a):
 * 1. Validate access token via AS bridge
 * 2. Parse + validate credential request
 * 3. Resolve credential configuration
 * 4. Verify proof of possession → extract holder binding key, consume nonce
 * 5. Call CredentialAttributeContributor → additional attributes
 * 6. Merge attributes: preSeeded → accumulatedAttributes → oauthClaims → contributed
 * 7. Dispatch to CredentialFormatHandler
 * 8. Issue fresh nonce for next request
 * 9. Return CredentialResponse
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<HandleCredentialRequestCommand>())
@ExposeImplBinding
class HandleCredentialRequestCommandImpl(
    execution: SessionExecution,
    private val asBridge: Oid4vciAuthorizationServerBridge,
    private val proofVerifiers: Set<ProofVerifier>,
    private val nonceManager: NonceManager,
    private val formatHandlers: Set<CredentialFormatHandler>,
    private val attributeContributor: CredentialAttributeContributor,
    private val sessionStore: CredentialIssuanceSessionStore,
    private val credentialRequestIdentityStore: CredentialRequestIdentityStore,
    private val deferredStore: DeferredCredentialStore,
    private val notificationStore: NotificationStateStore,
    private val encryptor: CredentialResponseEncryptor,
    private val issuerConfigProvider: Oid4vciIssuerConfigProvider,
    /**
     * Optional credential-design service. When present, design metadata is resolved
     * at issuance time to populate [IssuanceContext.sdPolicies] and
     * [IssuanceContext.mandatoryClaims]. Null-safe — deployments without the
     * credential-design module work unchanged.
     */
    private val credentialDesignService: CredentialDesignService? = null,
    private val eventService: SessionEventService? = null,
    private val instanceIdProvider: Oid4vciIssuerInstanceIdProvider,
    private val authorizationPolicyProvider: Oid4vciIssuerAuthorizationPolicyProvider,
    private val authorizationServerSelection: Oid4vciAuthorizationServerSelection,
    /**
     * Optional service-command registry for post-issuance hook dispatch. When
     * null (pure-IDK deployment that didn't wire the command-framework
     * registry) no hooks fire — the issuer is a zero-cost no-op at the
     * dispatch site. See [com.sphereon.openid.oid4vci.issuer.hook.PostIssuanceHookArgs].
     */
    private val serviceCommandRegistry: ServiceCommandRegistry? = null,
    private val sessionScopedCommandRegistry: SessionScopedCommandRegistry? = null,
    /**
     * Optional lifecycle hook. When present (EDK pipeline on the classpath) and the
     * resolved [IssuanceSession] carries a lifecycle correlation id, the §6.1
     * deferral decision tree runs
     * after the attribute contributor and before the format handler: incomplete bindings
     * are either deferred or rejected, and a binding still awaiting approval is deferred.
     * Null in pure-IDK deployments: the decision tree is skipped and issuance behaves
     * exactly as without a pipeline.
     */
    private val lifecycleHook: Oid4vciIssuanceLifecycleHook? = null,
    /**
     * Optional OAuth2 server config provider. When present the deferred-response helper
     * checks whether the issuing AS has `refresh_token` enabled — when it doesn't and a
     * [MintDeferralScopedTokenCommand] is on the classpath, a deferral-scoped access token
     * is minted and threaded onto the 202 response via [CredentialResponse.additionalParameters]
     * so the wallet has an auth credential that outlives its original access token. Pure-IDK
     * deployments leave this null and the common refresh-token path stays unchanged.
     */
    private val oauth2ConfigProvider: OAuth2ServersConfigProvider? = null,
    /**
     * Optional deferral-scoped token minter. Used by the deferred-response path when the AS
     * has refresh tokens disabled; ignored otherwise. Null in pure-IDK deployments without
     * the OAuth2-server-impl module on the classpath.
     */
    private val mintDeferralScopedTokenCommand: MintDeferralScopedTokenCommand? = null,
    /**
     * Optional signal that decides a session's pending deferred entries after an approval or external decision. When
     * bound, a completeness-driven deferral waits for it (the entry awaits a release, see
     * [DeferredCredentialEntry.awaitsRelease]), and it is used once after the entry is linked, to pick up a decision
     * that landed before the link. Null keeps every deferral on the ordinary poll.
     */
    private val deferredIssuanceSignal: DeferredIssuanceSignal? = null,
    /**
     * Optional callback coordinator for the §6.5.7 sync-wait fast-path. When the attribute
     * contributor reports a non-empty
     * [CredentialAttributeContribution.pendingAsyncCallbackSources] AND a coordinator is wired,
     * the request suspends up to
     * [CredentialAttributeContribution.syncWaitWindow] for those sources to land via the inbound
     * callback endpoint, then re-runs the contributor before deciding whether to defer. Pure-IDK
     * deployments leave this null and the wait block is a degenerate no-op (the NoOp contributor
     * never reports pending sources).
     */
    private val clock: Clock,
    private val contributionWaiter: CredentialAttributeContributionWaiter? = null,
    /**
     * Optional OpenID Federation membership of the issuer. When bound and the issuer is a
     * federation entity, its Entity Identifier is placed in every issued credential (DIIP v5
     * Appendix B). Null in deployments that do not host federation entities: credentials are
     * issued without federation content.
     */
    private val federationEntityResolver: IssuerFederationEntityResolver? = null,
    /**
     * Optional selection of the design version issuance uses. When bound (a design store that publishes versions) the
     * credential renders from that version whoever the holder is, and a configuration whose design has no such version
     * is refused. Null for an unversioned design store: the design bound to the configuration is used as stored.
     */
    private val issuanceDesignVersionSelector: IssuanceDesignVersionSelector? = null,
    private val governedContentValidatorFactory: com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory? = null,
    private val governedCredentialTransformerFactory: com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformerFactory? = null,
    private val issuerControllerDocumentUrlResolver: IssuerControllerDocumentUrlResolver,
    /**
     * Owner of the claims of configurations issued after an Interactive Authorization. Without one, no configuration
     * is governed and a token's Interactive Authorization grant is ignored.
     */
    private val iaeGrantIssuanceOwner: com.sphereon.openid.oid4vci.issuer.iae.IaeGrantIssuanceOwner? = null,
    /**
     * Decides, before anything is signed, that a session bound to an invitation yields one credential. A `Provider`
     * because Metro keys an optional binding apart from the non-null one a host contributes, so a plain nullable
     * parameter silently stays null. A session with a bound usage token and no reservation here is refused; a session
     * without one is not affected.
     */
    private val preSigningReservation: Provider<PreSigningReservation>? = null,
    /** Which claims of the authorization server identify the signed-in user on the principal a reservation receives. */
    private val recipientIdentifierClaims: RecipientIdentifierClaimsSource,
    /** Optional neutral attestation permit port enforcing verified-source claim receipts before signing. */
    private val finalClaimsAttestationPermitPort: Provider<com.sphereon.openid.oid4vci.issuer.port.FinalClaimsAttestationPermitPort>? = null,
) : TypedServiceCommandAdapter<HandleCredentialRequestArgs, CredentialResponse, IdkError>(
        commandId = HandleCredentialRequestCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<HandleCredentialRequestArgs>(),
        outputTypeToken = typeToken<CredentialResponse>(),
    ),
    HandleCredentialRequestCommand {
    override val commandId: String get() = HandleCredentialRequestCommand.COMMAND_ID

    /** Session-aware resolver with principal → tenant → app fallback. */
    private val propertyResolver = execution.conf.conf(ConfigLevel.PRINCIPAL)

    override suspend fun supports(args: Any): Boolean = args is HandleCredentialRequestArgs

    /**
     * Session correlation context captured during [doExecuteInternal]. Set
     * only when an [IssuanceSession] was resolved for the request; stays
     * null for sessionless flows. Read by [dispatchHooksForDeliveredCredential] to
     * populate [PostIssuanceHookArgs.boundUsageToken] / `preAuthCode` /
     * `subject` from the offer-side source of truth without re-resolving.
     *
     * Instance state is safe here: the command is session-scoped and a
     * single HTTP request is processed sequentially within its session.
     */
    private var pendingHookContext: HookContext? = null
    private var pendingHistorySession: IssuanceSession? = null
    private var pendingHistoryProtocolSessionId: String? = null
    private var pendingHistoryInstanceId: String? = null
    private var pendingHistoryOldState: String? = null
    private var pendingHistoryCredentialConfigurationId: String? = null

    /**
     * The lifecycle correlation and protocol session of the issuance this request belongs to, once its access token was
     * validated. A request that ends without a credential records the FAILED phase for it; one refused before its token
     * was validated names no issuance and records nothing.
     */
    private var pendingFailureLifecycle: Pair<String, String>? = null

    /**
     * The signing step the deferred poll shares, so a credential is signed the same way whether it is issued now or after
     * a deferral.
     */
    private val issuanceStep =
        CredentialIssuanceStep(
            issuerConfigProvider = issuerConfigProvider,
            formatHandlers = formatHandlers,
            credentialDesignService = credentialDesignService,
            issuanceDesignVersionSelector = issuanceDesignVersionSelector,
            federationEntityResolver = federationEntityResolver,
            lifecycleHook = lifecycleHook,
            preSigningReservation = preSigningReservation,
            recipientIdentifierClaims = recipientIdentifierClaims,
            tenantIdProvider = { execution.sessionContext.context.tenant.tenantId },
            businessModeProvider = { execution.conf.app.getPropertyAsString("oid4vci.business-authorization.mode") },
            governedContentValidatorFactory = governedContentValidatorFactory,
            governedCredentialTransformerFactory = governedCredentialTransformerFactory,
            issuerControllerDocumentUrlResolver = issuerControllerDocumentUrlResolver,
            finalClaimsAttestationPermitPort = finalClaimsAttestationPermitPort,
        )

    private data class HookContext(
        val boundUsageToken: String?,
        val preAuthCode: String?,
        val subject: String?,
        val hookAllowList: List<String>?,
        val keyAttestations: List<VerifiedKeyAttestation> = emptyList(),
        val walletInstanceAttestation: ValidatedWalletInstanceAttestationEvidence? = null,
        val reservationId: String? = null,
    )

    override suspend fun doExecute(
        args: HandleCredentialRequestArgs,
        applyDuring: (HandleCredentialRequestArgs) -> HandleCredentialRequestArgs,
    ): IdkResult<CredentialResponse, IdkError> {
        pendingHookContext = null
        pendingHistorySession = null
        pendingHistoryProtocolSessionId = null
        pendingHistoryInstanceId = null
        pendingHistoryOldState = null
        pendingHistoryCredentialConfigurationId = null
        pendingFailureLifecycle = null
        val claim = SigningClaim()
        val result =
            try {
                doExecuteInternal(args, applyDuring, claim)
            } finally {
                // A returned error, an exception and a cancelled request all end without a credential for the wallet, so
                // the claim is given back, even when the coroutine is already cancelled.
                withContext(NonCancellable) { releaseSigningClaimUnlessDelivered(claim) }
            }
        emitOutcome(result)
        if (result.isErr) reportCredentialRequestFailure(result.error)
        // OID4VCI 1.0 §8.3.4: a 202 deferral envelope (transactionId set, credentials null) is NOT
        // an issuance — no credential exists yet, so notification/webhook hooks must NOT fire. The
        // eventual issuance fires post-issuance hooks from the /deferred_credential poll command
        // when the credential is finally minted. Mirror the predicate used by [emitOutcome] for
        // OID4VCI_CREDENTIAL_ISSUED so the two outcome paths stay in lockstep.
        if (result.isOk && result.value.credentials != null && result.value.transactionId == null) {
            dispatchHooksForDeliveredCredential(args, result.value)
        }
        pendingHookContext = null
        pendingHistorySession = null
        pendingHistoryProtocolSessionId = null
        pendingHistoryInstanceId = null
        pendingHistoryOldState = null
        pendingHistoryCredentialConfigurationId = null
        pendingFailureLifecycle = null
        return result
    }

    /**
     * Records the FAILED phase for a credential request that ended without a credential, after the Wallet's answer was
     * decided; it never changes that answer (see [reportIssuanceFailure]).
     */
    private suspend fun reportCredentialRequestFailure(refusal: IdkError) {
        val hook = lifecycleHook ?: return
        val (correlationId, protocolSessionId) = pendingFailureLifecycle ?: return
        // A run-once stage refuses a holder other than the one it ran for with FORBIDDEN; the issuance itself goes on.
        if (refusal.code == FORBIDDEN_CODE) return
        hook.reportIssuanceFailure(
            correlationId = correlationId,
            protocolSessionId = protocolSessionId,
            failure = Oid4vciIssuanceFailure(Oid4vciFailureEndpoint.CREDENTIAL, error = refusal.code, errorDescription = refusal.message.defaultMessage),
            credentialConfigurationId = pendingHistoryCredentialConfigurationId,
        )
    }

    /**
     * Gives the signing claim back when the request ends without a credential for the wallet, including by an exception,
     * so a retry can sign. Once the session is marked issued it is never given back.
     */
    private suspend fun releaseSigningClaimUnlessDelivered(claim: SigningClaim) =
        releaseSigningClaimUnlessIssued(claim, preSigningReservation?.invoke())

    /** Fires the post-issuance hooks for a credential that was just delivered; see [dispatchPostIssuanceHooks]. */
    private suspend fun dispatchHooksForDeliveredCredential(
        args: HandleCredentialRequestArgs,
        response: CredentialResponse,
    ) {
        if (serviceCommandRegistry == null || sessionScopedCommandRegistry == null) return
        val tenantId = runCatching { execution.sessionContext.context.tenant.tenantId }.getOrNull() ?: return
        val correlation = pendingHookContext

        val hookArgs =
            PostIssuanceHookArgs(
                credentialResponse = response,
                credentialConfigurationId = args.credentialRequest.credentialConfigurationId,
                tenantId = tenantId,
                issuedAt = clock.now(),
                boundUsageToken = correlation?.boundUsageToken,
                preAuthCode = correlation?.preAuthCode,
                keyAttestations = correlation?.keyAttestations.orEmpty(),
                walletInstanceAttestation = correlation?.walletInstanceAttestation,
                subject = correlation?.subject,
                reservationId = correlation?.reservationId,
            )

        dispatchPostIssuanceHooks(
            args = hookArgs,
            discovery = serviceCommandRegistry,
            sessionCommands = sessionScopedCommandRegistry,
            propertyResolver = propertyResolver,
            hookAllowList = correlation?.hookAllowList,
        )
    }

    private suspend fun emitOutcome(result: IdkResult<CredentialResponse, IdkError>,) {
        // OID4VCI 1.0 §8.3.4: an Ok with `transaction_id` and no `credentials` is the deferred
        // envelope, not a real issuance. Map it to OID4VCI_CREDENTIAL_DEFERRED so dashboards and
        // SIEM rules that filter on OID4VCI_CREDENTIAL_ISSUED don't count deferrals as issuances.
        // The eventual issuance event is OID4VCI_CREDENTIAL_DEFERRED_ISSUED, emitted by
        // HandleDeferredCredentialRequestCommandImpl when a poll returns the actual credential.
        val deferred = result.isOk && result.value.credentials == null && result.value.transactionId != null
        val type =
            when {
                deferred -> EventTypes.OID4VCI_CREDENTIAL_DEFERRED
                result.isOk -> EventTypes.OID4VCI_CREDENTIAL_ISSUED
                else -> EventTypes.OID4VCI_CREDENTIAL_FAILED
            }
        val es = eventService ?: return
        val session = pendingHistorySession
        val protocolSessionId =
            pendingHistoryProtocolSessionId
                ?: run {
                    check(!result.isOk) { "Successful credential request has no protocolSessionId for history" }
                    return
                }
        val instanceId =
            pendingHistoryInstanceId
                ?: run {
                    check(!result.isOk) { "Successful credential request has no instanceId for history" }
                    return
                }
        val newState =
            when {
                deferred -> IssuanceSessionStatus.DEFERRED.name
                result.isOk -> IssuanceSessionStatus.CREDENTIAL_ISSUED.name
                else -> IssuanceSessionStatus.FAILED.name
            }
        es.emitOid4vciSessionHistoryEvent(
            type = type,
            origin = HandleCredentialRequestCommand.COMMAND_ID,
            instanceId = instanceId,
            protocolSessionId = protocolSessionId,
            correlationId = session?.lifecycleCorrelationId,
            oldState = pendingHistoryOldState,
            newState = newState,
            stage = "CREDENTIAL_REQUEST",
            outcome =
                if (result.isOk) {
                    if (deferred) {
                        "DEFERRED"
                    } else {
                        "SUCCEEDED"
                    }
                } else {
                    "FAILED"
                },
            credentialConfigurationId = pendingHistoryCredentialConfigurationId,
        )
    }

    private suspend fun doExecuteInternal(
        args: HandleCredentialRequestArgs,
        applyDuring: (HandleCredentialRequestArgs) -> HandleCredentialRequestArgs,
        signingClaim: SigningClaim,
    ): IdkResult<CredentialResponse, IdkError> {
        val applied = applyDuring(args)
        val request = applied.credentialRequest
        issuerConfigProvider.prepare()
        val credentialConfigurations = issuerConfigProvider.credentialConfigurations

        // A signed token's issuer_state is used only as an opaque lookup key here. No claim is
        // trusted until the token is verified against the immutable target recovered from the
        // session snapshot below.
        val unverifiedIssuerState =
            unverifiedIssuerState(
                accessToken = applied.accessToken,
                credentialIdentifier = request.credentialIdentifier,
            )
        val pinnedSession =
            unverifiedIssuerState?.let { state ->
                sessionStore.getByIssuerState(state).getOrElse { return Err(it) }
            }
        val validationSnapshot =
            pinnedSession?.authorizationPolicySnapshot ?: run {
                val explicitConfigId =
                    request.credentialConfigurationId
                        ?: return Err(IdkError.fromString(code = "invalid_token", message = "Cannot resolve an immutable authorization-server target before token validation"))
                val policyProvider = authorizationPolicyProvider
                val selector = authorizationServerSelection
                val instanceId =
                    instanceIdProvider.currentInstanceId()
                        ?: return Err(IdkError.INVALID_STATE(message = "OID4VCI issuer instance is required"))
                val tenantId = execution.sessionContext.context.tenant.tenantId
                val policy =
                    runCatching { policyProvider.resolve(tenantId, instanceId) }.getOrElse {
                        return Err(IdkError.INVALID_STATE(message = it.message ?: "Cannot resolve OID4VCI authorization policy"))
                    }
                runCatching {
                    selector.select(
                        policy,
                        Oid4vciAuthorizationSelectionRequest(
                            credentialSelections =
                                listOf(
                                    Oid4vciCredentialAuthorizationSelection(
                                        credentialConfigurationId = explicitConfigId,
                                        authorizationServerId = issuerConfigProvider.credentialAuthorizationServerId(explicitConfigId),
                                        allowedGrants = issuerConfigProvider.credentialAuthorizationServerAllowedGrants(explicitConfigId),
                                    ),
                                ),
                            requiredGrants = setOf(Oid4vciAuthorizationGrant.AUTHORIZATION_CODE),
                        ),
                    )
                }.getOrElse { return Err(IdkError.INVALID_STATE(message = it.message ?: "Cannot select OID4VCI authorization server")) }
            }

        // 1. Validate access token
        val tokenContext =
            asBridge
                .validateAccessToken(
                    ValidateAccessTokenArgs(
                        authorizationServer = validationSnapshot.authorizationServerTarget(),
                        expectedAudience = applied.issuerIdentifier ?: issuerConfigProvider.issuerIdentifier,
                        accessToken = applied.accessToken,
                        dpopProof = applied.dpopProof,
                        httpUrl = applied.httpUrl,
                        httpMethod = applied.httpMethod,
                    ),
                ).getOrElse { return Err(it) }

        // 2. Validate credential request basics
        if (request.credentialConfigurationId == null && request.credentialIdentifier == null && request.format == null) {
            return Err(IdkError.fromString(code = INVALID_CREDENTIAL_REQUEST, message = "credential_configuration_id, credential_identifier, or format is required"))
        }
        // OID4VCI Section 8.2: credential_configuration_id and credential_identifier are mutually exclusive
        if (request.credentialConfigurationId != null && request.credentialIdentifier != null) {
            return Err(IdkError.fromString(code = INVALID_CREDENTIAL_REQUEST, message = "credential_configuration_id and credential_identifier are mutually exclusive"))
        }
        // Validate an explicit configuration id before applying credential-identifier correlation
        // rules. A request that names an unknown configuration has one precise §8.3.1 error even
        // when the access token also carries identifiers for a different authorized credential.
        val explicitConfigId = request.credentialConfigurationId
        if (explicitConfigId != null && !credentialConfigurations.containsKey(explicitConfigId)) {
            return Err(
                IdkError.fromString(
                    code = "unknown_credential_configuration",
                    message = "Unknown credential_configuration_id: '$explicitConfigId'",
                ),
            )
        }
        // 2b. Validate credential_identifier against token authorization_details (OID4VCI 1.0 §8.2):
        // a credential_identifier MUST appear in the token's authorization_details. When the token
        // carries no `credential_identifiers` (deployment doesn't use the §5.3 RAR shape) any
        // request-supplied credential_identifier is by definition unknown — reject with the
        // dedicated `unknown_credential_identifier` error rather than letting the request fall
        // through to a generic configuration-resolution error.
        val correlation =
            resolveCredentialRequestCorrelation(
                requestedIdentifier = request.credentialIdentifier,
                tokenIdentifiers = tokenContext.credentialIdentifiers,
                tokenIssuerState = tokenContext.issuerState,
                tokenId = tokenContext.tokenId,
                sessionStore = sessionStore,
            ).getOrElse { return Err(it) }
        val session = correlation.issuanceSession
        validateAuthorizationServerSnapshot(
            session?.authorizationPolicySnapshot ?: validationSnapshot,
            tokenContext,
        ).getOrElse { return Err(it) }

        // 3. Resolve credential configuration
        val configId =
            resolveCredentialConfigurationId(
                requestedConfigurationId = request.credentialConfigurationId,
                requestedIdentifier = request.credentialIdentifier,
                identifierMappings = tokenContext.credentialIdentifierMappings,
                tokenConfigurationIds = tokenContext.credentialConfigurationIds,
            )
                ?: return Err(IdkError.fromString(code = "unknown_credential_configuration", message = "Cannot resolve credential configuration"))
        pendingHistoryCredentialConfigurationId = configId

        val configuration =
            credentialConfigurations[configId]
                ?: return Err(IdkError.fromString(code = "unknown_credential_configuration", message = "Unknown credential configuration"))
        if (request.credentialConfigurationId != null) {
            if (
                !tokenAuthorizesCredentialConfiguration(
                    requestedConfigurationId = configId,
                    tokenConfigurationIds = tokenContext.credentialConfigurationIds,
                    tokenScope = tokenContext.scope,
                    credentialScope = configuration.scope,
                )
            ) {
                return Err(IdkError.fromString(code = "invalid_token", message = "The access token does not authorize this credential configuration"))
            }
        }

        // 4. Offer-linked flows resolve the exact issuance session above. Wallet-initiated
        // configuration-id flows deliberately remain sessionless and use token jti correlation.
        if (session != null && configId !in session.credentialConfigurationIds) {
            return Err(
                IdkError.fromString(
                    code = "unknown_credential_configuration",
                    message = "Credential configuration is not authorized for the correlated issuance session",
                ),
            )
        }
        if (session != null) {
            validateIssuanceAuthorizationSnapshot(session, configId, request).getOrElse { return Err(it) }
            // Before the first phase is recorded: a refused redeemer must leave no trace in the shared issuance session.
            admitBeforeRecording(
                boundUsageToken = session.boundUsageToken,
                sessionId = session.sessionId,
                principal = { credentialRequestPrincipal(tokenContext, session.authorizationPolicySnapshot, issuanceGrantOf(session), recipientIdentifierClaims.designated()) },
                reservation = preSigningReservation?.invoke(),
            ).getOrElse { error -> return Err(error) }
        }
        val protocolSessionId =
            try {
                Oid4vciSessionIdentity.normalize("protocolSessionId", correlation.protocolSessionId)
            } catch (e: IllegalArgumentException) {
                return Err(IdkError.INVALID_STATE(message = e.message ?: "Invalid protocolSessionId"))
            }
        val walletIdentity =
            if (session == null) {
                credentialRequestIdentityStore.get(protocolSessionId).getOrElse { return Err(it) }
            } else {
                null
            }
        val selectedInstanceId =
            walletIdentity?.instanceId
                ?: resolveCredentialRequestIssuerInstanceId(session, instanceIdProvider).getOrElse { return Err(it) }
        val instanceId =
            if (session != null) {
                selectedInstanceId
            } else {
                val immutableIdentity =
                    walletIdentity ?: run {
                        val policyProvider = authorizationPolicyProvider
                        val selector = authorizationServerSelection
                        val tenantId = execution.sessionContext.context.tenant.tenantId
                        val policy =
                            runCatching { policyProvider.resolve(tenantId, selectedInstanceId) }.getOrElse {
                                return Err(IdkError.INVALID_STATE(message = it.message ?: "Cannot resolve OID4VCI authorization policy"))
                            }
                        val snapshot =
                            runCatching {
                                selector.select(
                                    policy,
                                    Oid4vciAuthorizationSelectionRequest(
                                        credentialSelections =
                                            listOf(
                                                Oid4vciCredentialAuthorizationSelection(
                                                    credentialConfigurationId = configId,
                                                    authorizationServerId = issuerConfigProvider.credentialAuthorizationServerId(configId),
                                                    allowedGrants = issuerConfigProvider.credentialAuthorizationServerAllowedGrants(configId),
                                                ),
                                            ),
                                        requiredGrants = setOf(Oid4vciAuthorizationGrant.AUTHORIZATION_CODE),
                                    ),
                                )
                            }.getOrElse {
                                return Err(IdkError.INVALID_STATE(message = it.message ?: "Cannot select OID4VCI authorization server"))
                            }
                        val nowEpochSeconds = clock.now().epochSeconds
                        val ttlSeconds =
                            ((tokenContext.expiresAtEpochSeconds ?: (nowEpochSeconds + WALLET_INITIATED_SESSION_TTL_SECONDS)) - nowEpochSeconds)
                                .coerceAtLeast(1L)
                        credentialRequestIdentityStore
                            .resolveOrCreate(
                                protocolSessionId = protocolSessionId,
                                instanceId = selectedInstanceId,
                                authorizationPolicySnapshot = snapshot,
                                ttlSeconds = ttlSeconds,
                            ).getOrElse { return Err(it) }
                    }
                validateWalletInitiatedAuthorizationSnapshot(immutableIdentity, configId, request).getOrElse { return Err(it) }
                immutableIdentity.instanceId
            }
        pendingHistoryProtocolSessionId = protocolSessionId
        pendingHistoryInstanceId = instanceId

        // A wallet-initiated request has no issuance session. The lifecycle may give it a correlation of its own, keyed by
        // the token's protocol session and the configuration, so the stages from TOKEN on run for it; the offer stages
        // never happen.
        val walletInitiated =
            if (session == null) {
                lifecycleHook
                    ?.initializeWalletInitiated(
                        Oid4vciWalletInitiatedLifecycleArgs(
                            issuerInstanceId = instanceId,
                            protocolSessionId = protocolSessionId,
                            subject = tokenContext.subject,
                            credentialConfigurationId = configId,
                        ),
                    )?.getOrElse { return Err(it) }
                    ?.correlationId
                    ?.let { WalletInitiatedLifecycle(it, protocolSessionId) }
            } else {
                null
            }
        // The session as last written; a deferral extends this copy, so it must not carry the pre-request status.
        var currentSession = session
        if (session != null) {
            val es = eventService
            es?.emitOid4vciSessionHistoryEvent(
                type = Oid4vciIssuerSessionEventTypes.TOKEN_VALIDATED,
                origin = HandleCredentialRequestCommand.COMMAND_ID,
                instanceId = instanceId,
                protocolSessionId = session.sessionId,
                correlationId = session.lifecycleCorrelationId,
                oldState = session.status.name,
                newState = session.status.name,
                stage = "TOKEN",
                outcome = "SUCCEEDED",
                credentialConfigurationId = configId,
            )
            val requestSession =
                if (session.status.ordinal < IssuanceSessionStatus.CREDENTIAL_REQUESTED.ordinal) {
                    session.copy(status = IssuanceSessionStatus.CREDENTIAL_REQUESTED).also {
                        sessionStore.update(it).getOrElse { error -> return Err(error) }
                    }
                } else {
                    session
                }
            currentSession = requestSession
            pendingHistorySession = requestSession
            pendingHistoryOldState = requestSession.status.name
            es?.emitOid4vciSessionHistoryEvent(
                type = Oid4vciIssuerSessionEventTypes.CREDENTIAL_REQUESTED,
                origin = HandleCredentialRequestCommand.COMMAND_ID,
                instanceId = instanceId,
                protocolSessionId = session.sessionId,
                correlationId = session.lifecycleCorrelationId,
                oldState = session.status.name,
                newState = requestSession.status.name,
                stage = "CREDENTIAL_REQUEST",
                outcome = "ACCEPTED",
                credentialConfigurationId = configId,
            )
        } else {
            val es = eventService
            es?.emitOid4vciSessionHistoryEvent(
                type = Oid4vciIssuerSessionEventTypes.TOKEN_VALIDATED,
                origin = HandleCredentialRequestCommand.COMMAND_ID,
                instanceId = instanceId,
                protocolSessionId = protocolSessionId,
                oldState = null,
                newState = "TOKEN_VALIDATED",
                stage = "TOKEN",
                outcome = "SUCCEEDED",
                credentialConfigurationId = configId,
            )
            es?.emitOid4vciSessionHistoryEvent(
                type = Oid4vciIssuerSessionEventTypes.CREDENTIAL_REQUESTED,
                origin = HandleCredentialRequestCommand.COMMAND_ID,
                instanceId = instanceId,
                protocolSessionId = protocolSessionId,
                oldState = "TOKEN_VALIDATED",
                newState = IssuanceSessionStatus.CREDENTIAL_REQUESTED.name,
                stage = "CREDENTIAL_REQUEST",
                outcome = "ACCEPTED",
                credentialConfigurationId = configId,
            )
            pendingHistoryOldState = IssuanceSessionStatus.CREDENTIAL_REQUESTED.name
        }

        // Capture the session-side correlation fields for post-issuance hooks.
        // `subject` falls back to the token context's subject when the session
        // doesn't carry one explicitly.
        if (session != null) {
            pendingHookContext =
                HookContext(
                    boundUsageToken = session.boundUsageToken,
                    preAuthCode = session.preAuthCode,
                    subject = session.subject ?: tokenContext.subject,
                    hookAllowList = session.postIssuanceHookAllowList,
                    walletInstanceAttestation = tokenContext.walletInstanceAttestation,
                )
        } else {
            pendingHookContext =
                HookContext(
                    boundUsageToken = null,
                    preAuthCode = null,
                    subject = tokenContext.subject,
                    hookAllowList = null,
                    walletInstanceAttestation = tokenContext.walletInstanceAttestation,
                )
        }

        // From here the request is the issuance's own: it was admitted for this holder, so a refusal from now on ends the
        // issuance and records the FAILED phase. A refusal before this point (another holder, a token that does not
        // validate) says nothing about the issuance and records nothing.
        pendingFailureLifecycle =
            session?.let { offered -> offered.lifecycleCorrelationId?.let { it to offered.sessionId } }
                ?: walletInitiated?.let { it.correlationId to protocolSessionId }

        contributeOid4vciPhase(
            session = session,
            phase = Oid4vciIssuancePhase.TOKEN,
            fields = tokenContext.toTokenPhaseFields(configId),
            validatedTokenContext = tokenContext,
            walletInitiated = walletInitiated,
        ).getOrElse { return Err(it) }

        // 5. Verify proof of possession
        val expectedAudience = applied.issuerIdentifier ?: issuerConfigProvider.issuerIdentifier

        val proofs = request.proofs
        // Before any proof is verified, so a refused request does not spend the wallet's nonce.
        proofs?.let {
            proofCountRefusal(
                proofCount = it.proofValues.size,
                batchSize = issuerConfigProvider.batchCredentialIssuance?.batchSize,
                boundUsageToken = session?.boundUsageToken,
            )
        }?.let { return Err(it) }

        // OID4VCI 1.0 §8.2.1.2: when `proof_types_supported` is non-empty on the credential
        // configuration, the credential request MUST include a proof of possession. Reject
        // missing proofs here so wallet flows get a precise `invalid_proof` instead of
        // silently issuing an unbound credential.
        if (proofs == null && !configuration.proofTypesSupported.isNullOrEmpty()) {
            return Err(
                IdkError.fromString(
                    code = "invalid_proof",
                    message =
                        "Credential request is missing the `proofs` parameter, but the credential " +
                            "configuration '$configId' declares proof_types_supported " +
                            "(${configuration.proofTypesSupported?.keys?.joinToString()}); " +
                            "proof of possession is REQUIRED (OID4VCI 1.0 §8.2.1.2).",
                ),
            )
        }

        val batchVerifiedProofs =
            if (proofs != null) {
                // §F.1 alg-allowlist + §11.2.3 key-attestation policy both live on the
                // proof_types_supported.<type> block — pass it whole rather than fanning fields out.
                val proofTypeSupported = configuration.proofTypesSupported?.get(proofs.proofType)
                verifyCredentialRequestProofs(
                    proofType = proofs.proofType,
                    proofValues = proofs.proofValues,
                    audience = expectedAudience,
                    expectedClientId = expectedProofIssuer(tokenContext),
                    credentialConfigId = configId,
                    session = session,
                    proofTypeSupported = proofTypeSupported,
                ).getOrElse { return Err(it) }.let { verified ->
                    // A claimed, unauthenticated client id only checks the proof `iss`; it never names the holder.
                    if (tokenContext.clientIdentification == TokenClientIdentification.ANONYMOUS) {
                        verified.map { it.copy(holderIdentifier = null) }
                    } else {
                        verified
                    }
                }
            } else {
                null
            }
        pendingHookContext =
            pendingHookContext?.copy(
                keyAttestations = batchVerifiedProofs?.mapNotNull { it.keyAttestation }.orEmpty(),
            )
        val walletInitiatedClaims =
            contributeOid4vciPhase(
                session = session,
                phase = Oid4vciIssuancePhase.CREDENTIAL_REQUEST,
                fields = request.toCredentialRequestPhaseFields(configId, batchVerifiedProofs.orEmpty()),
                walletInitiated = walletInitiated,
                credentialConfigurationId = configId,
            ).getOrElse { return Err(it) }
        val initialContribution =
            if (session != null) {
                attributeContributor
                    .contribute(session, tokenContext, configId)
                    .getOrElse { return Err(it) }
            } else {
                // The claims the lifecycle mapped for this credential from the wallet-initiated request's stages.
                CredentialAttributeContribution(attributes = if (walletInitiated != null) walletInitiatedClaims else emptyMap())
            }

        // 5b. §6.5.7 sync-wait window. If the contributor reports sources still pending an
        // async callback AND a CallbackCoordinator is wired, hold the response open for up to
        // the contributor-reported `syncWaitWindow` for ALL of them to land. On success, re-run
        // the contributor so the freshly-contributed attributes flow into the merge. On timeout
        // (TimeoutCancellationException) fall through to the §6.1 deferral decision.
        val contributionRefreshed =
            awaitPendingCredentialContributions(
                waiter = contributionWaiter,
                correlationId = session?.lifecycleCorrelationId,
                contribution = initialContribution,
            )
        val effectiveContribution =
            if (contributionRefreshed) {
                attributeContributor
                    .contribute(requireNotNull(session), tokenContext, configId)
                    .getOrElse { return Err(it) }
            } else {
                initialContribution
            }
        // A prepared credential is the complete, already assembled content: the offer data fed
        // the step that prepared it. Pre-seeded, accumulated, claim-source and contributed
        // attributes are therefore not merged into it, and no separate subjects or VCDM
        // properties accompany it.
        val contributedPreparedCredential = effectiveContribution.preparedCredential
        // Holder binding applies to a prepared credential only; the format handler resolves the
        // holder DID from the proof of each credential request.
        val contributedBindHolder = effectiveContribution.bindHolderToCredentialSubject
        if (contributedBindHolder && contributedPreparedCredential == null) {
            return Err(
                com.sphereon.openid.oid4vci.issuer.impl.format.invalidPreparedCredential(
                    "bindHolderToCredentialSubject requires a prepared credential",
                ),
            )
        }
        val contributedVcdmProperties =
            if (contributedPreparedCredential != null) JsonObject(emptyMap()) else effectiveContribution.vcdmProperties
        val contributedCredentialId = effectiveContribution.credentialId
        val contributedCredentialSubjects =
            if (contributedPreparedCredential != null) emptyList() else effectiveContribution.credentialSubjects

        // 6. Merge attributes (priority: wallet-initiated config → claim sources → preSeeded →
        // accumulated → contributed)
        val mergedAttributes =
            resolveMergedCredentialAttributes(
                session = session,
                tokenContext = tokenContext,
                configId = configId,
                issuerConfigProvider = issuerConfigProvider,
                propertyResolver = propertyResolver,
                issuerInstanceId = instanceIdProvider.currentInstanceId(),
                contributed = effectiveContribution.attributes,
            ).getOrElse { return Err(it) }
                .toMutableMap()

        // Freeze the design selection before any path can create deferred work.
        val tenantId = execution.sessionContext.context.tenant.tenantId

        // A configuration governed by the Interactive Authorization owner is issued only for a completed
        // Interactive Authorization, with the owner's claims; the owner's claims always win.
        // Owner configuration is keyed by the issuer instance, so an issuer without one governs nothing.
        val iaeIssuerInstanceId = instanceIdProvider.currentInstanceId()?.takeIf(String::isNotBlank)
        if (iaeGrantIssuanceOwner != null && iaeIssuerInstanceId != null) {
            val owner = iaeGrantIssuanceOwner
            val issuerInstanceId = iaeIssuerInstanceId
            val governed = owner.governs(tenantId, issuerInstanceId, configId).getOrElse { return Err(it) }
            if (governed) {
                val ownerClaims =
                    iaeGrantClaims(owner, tenantId, issuerInstanceId, configId, tokenContext, mergedAttributes)
                        .getOrElse { refusal ->
                            failRefusedIaeIssuance(sessionStore, session?.sessionId, refusal)
                            return Err(refusal)
                        }
                mergedAttributes.putAll(ownerClaims)
            }
        }
        val designSelection =
            if (session != null) {
                session.designSelections?.get(configId) ?: return Err(
                    IdkError.fromString(
                        code = "issuance_design_rebind_required",
                        message = "Issuance session has no immutable design selection; create a new offer",
                    ),
                )
            } else {
                selectIssuanceDesign(credentialDesignService, issuanceDesignVersionSelector, tenantId, configId, configuration.format, governedContentValidatorFactory)
                    .getOrElse { return Err(it) }
            }
        // A pinned design that cannot be resolved, or whose governed origin cannot be verified, refuses the request
        // before any deferred work is created. The signing step resolves it again for the credential it signs.
        resolveSelectedIssuanceDesign(credentialDesignService, designSelection, tenantId, configuration.format, governedContentValidatorFactory)
            .getOrElse { return Err(it) }
        prepareGovernedTransformer(credentialDesignService, designSelection, tenantId, configuration.format, governedCredentialTransformerFactory)
            .getOrElse { return Err(it) }

        // The DID proven by the (first) credential-request proof is kept on a deferred transaction so that
        // re-execution can bind a prepared credential to the holder, next to the verified proofs themselves.
        val deferralHolderDid =
            batchVerifiedProofs?.firstOrNull()?.let {
                com.sphereon.openid.oid4vci.issuer.impl.format.holderDidFromProofOrNull(it.verifiedHolderDid, it.keyId, it.holderBindingKey)
            }

        // 6a. §6.1 completeness-driven deferral decision tree.
        val completenessResult =
            runCompletenessDeferral(
                currentSession,
                configId,
                tokenContext,
                batchVerifiedProofs.orEmpty(),
                designSelection,
                deferralHolderDid,
            ).getOrElse { return Err(it) }
        if (completenessResult != null) return Ok(completenessResult)

        // 6b-8. Design, signing configuration, authorization, PRE_ISSUE, reservation and one signature per proof run in
        // the step the deferred poll shares.
        val outcome =
            issuanceStep
                .issue(
                    CredentialIssuanceInput(
                        request = request,
                        configId = configId,
                        configuration = configuration,
                        expectedAudience = expectedAudience,
                        tokenContext = tokenContext,
                        session = session,
                        attributes = mergedAttributes,
                        vcdmProperties = contributedVcdmProperties,
                        credentialId = contributedCredentialId,
                        credentialSubjects = contributedCredentialSubjects,
                        verifiedProofs = batchVerifiedProofs.orEmpty(),
                        preIssueFields =
                            preIssuePhaseFields(
                                configId = configId,
                                expectedAudience = expectedAudience,
                                tokenContext = tokenContext,
                            ),
                        issuerInstanceId = instanceId,
                        designSelection = designSelection,
                        preparedCredential = contributedPreparedCredential,
                        bindHolderToCredentialSubject = contributedBindHolder,
                        lifecycleCorrelationId = walletInitiated?.correlationId,
                        protocolSessionId = walletInitiated?.protocolSessionId,
                    ),
                    signingClaim,
                ).getOrElse { refusal ->
                    failOfferEndedBy(sessionStore, session?.sessionId, refusal)
                    return Err(refusal)
                }
        val issued =
            when (outcome) {
                CredentialIssuanceOutcome.Deferred ->
                    return Ok(
                        createDeferredResponse(
                            currentSession,
                            configId,
                            tokenContext.cnfJkt,
                            batchVerifiedProofs.orEmpty(),
                            HANDLER_DEFERRAL_LIFETIME,
                            designSelection = designSelection,
                            holderDid = deferralHolderDid,
                        ).getOrElse { return Err(it) },
                    )

                is CredentialIssuanceOutcome.Issued -> outcome

                // Poll-mode outcomes: the immediate path never produces them, and one that appears is not signed for.
                CredentialIssuanceOutcome.SigningBusy,
                CredentialIssuanceOutcome.SigningRefused,
                is CredentialIssuanceOutcome.Unissuable,
                -> return Err(IdkError.fromString(code = PRE_SIGNING_REFUSED_CODE, message = "The credential cannot be issued for this invitation"))
            }
        pendingHookContext = pendingHookContext?.copy(reservationId = issued.reservationId)
        val response =
            CredentialResponse(
                credentials = issued.envelopes.map { CredentialResponseItem(credential = it.credential) },
                // The metadata always advertises the notification endpoint, and a wallet can use it only with a
                // notification_id (OID4VCI 1.0 Section 11), so every credential response carries one. The wallet may
                // report or not; nothing waits for it.
                notificationId = issued.envelopes.firstNotNullOfOrNull { it.notificationId } ?: newNotificationId(),
            )

        // Register the exact protocol correlation before returning a response that exposes the
        // notification identifier. Offer sessions use their own lifetime; sessionless flows use
        // token expiry when available and otherwise retain the mapping for the established 24h
        // notification-state window.
        response.notificationId?.let { notificationId ->
            val now = Clock.System.now()
            val ttlSeconds =
                session?.let { (it.expiresAt - now.epochSeconds).coerceAtLeast(1L) }
                    ?: tokenContext.expiresAtEpochSeconds?.let { (it - now.epochSeconds).coerceAtLeast(1L) }
                    ?: DEFAULT_NOTIFICATION_TTL_SECONDS
            notificationStore
                .registerNotification(notificationId, protocolSessionId, instanceId, ttlSeconds)
                .getOrElse { return Err(it) }
        }

        // 9. Update session status to issued
        session?.let {
            sessionStore
                .update(
                    it.copy(
                        status = IssuanceSessionStatus.CREDENTIAL_ISSUED,
                        credentialIssuedAt = Clock.System.now().toEpochMilliseconds(),
                        walletNotificationRequested = response.notificationId != null,
                    ),
                )
                .getOrElse { return Err(it) }
        }
        signingClaim.spent = true

        contributeOid4vciPhase(
            session = session,
            phase = Oid4vciIssuancePhase.POST_ISSUANCE,
            fields = response.toPostIssuancePhaseFields(configId),
            walletInitiated = walletInitiated,
        ).getOrElse { return Err(it) }

        signingClaim.delivered = true
        return Ok(response)
    }

    /**
     * Records [phase] for the issuance session, or for the lifecycle correlation a wallet-initiated request was given
     * ([walletInitiated]), and returns the phase's attributes: for a phase with a [credentialConfigurationId], the
     * claims of that credential.
     */
    private suspend fun contributeOid4vciPhase(
        session: IssuanceSession?,
        phase: Oid4vciIssuancePhase,
        fields: Map<String, JsonElement>,
        validatedTokenContext: ValidatedTokenContext? = null,
        walletInitiated: WalletInitiatedLifecycle? = null,
        credentialConfigurationId: String? = null,
    ): IdkResult<Map<String, JsonElement>, IdkError> {
        val correlationId = session?.lifecycleCorrelationId ?: walletInitiated?.correlationId ?: return Ok(emptyMap())
        val protocolSessionId = session?.sessionId ?: walletInitiated?.protocolSessionId ?: return Ok(emptyMap())
        val hook = lifecycleHook ?: return Ok(emptyMap())
        val args =
            Oid4vciPhaseLifecycleArgs(
                correlationId = correlationId,
                protocolSessionId = protocolSessionId,
                phase = phase,
                credentialConfigurationId = credentialConfigurationId,
                fields = fields,
            )
        val result =
            if (validatedTokenContext != null &&
                hook is
                    com.sphereon.openid.oid4vci.issuer.lifecycle.ValidatedTokenOid4vciIssuanceLifecycleHook
            ) {
                hook.recordValidatedTokenPhase(args, validatedTokenContext)
            } else {
                // Existing hook implementations retain their original behavior and ABI.
                hook.recordPhase(args)
            }
        return Ok(result.getOrElse { return Err(it) }.attributes)
    }

    /** The lifecycle correlation of a wallet-initiated request, which has no issuance session. */
    private data class WalletInitiatedLifecycle(val correlationId: String, val protocolSessionId: String)

    private fun ValidatedTokenContext.toTokenPhaseFields(configId: String): Map<String, JsonElement> =
        buildMap {
            put("oid4vci.credentialConfigurationId", JsonPrimitive(configId))
            put("oid4vci.subject", JsonPrimitive(subject))
            put("oid4vci.clientId", JsonPrimitive(clientId))
            scope?.let { put("oid4vci.scope", JsonPrimitive(it)) }
            cnfJkt?.let { put("oid4vci.cnfJkt", JsonPrimitive(it)) }
            put(
                "oid4vci.authorizedCredentialConfigurationIds",
                buildJsonArray { credentialConfigurationIds.forEach { add(it) } },
            )
            credentialIdentifiers?.let { identifiers ->
                put(
                    "oid4vci.credentialIdentifiers",
                    buildJsonArray { identifiers.forEach { add(it) } },
                )
            }
            walletInstanceAttestation?.walletInstanceId?.let {
                put("oid4vci.walletInstanceId", JsonPrimitive(it))
            }
            acr?.let { put("oid4vci.acr", JsonPrimitive(it)) }
            authTime?.let { put("oid4vci.authTime", JsonPrimitive(it.toString())) }
            upstreamSubject?.let { put("oid4vci.upstreamSubject", JsonPrimitive(it)) }
            upstreamIssuer?.let { put("oid4vci.upstreamIssuer", JsonPrimitive(it)) }
            userinfoClaims?.takeIf { it.isNotEmpty() }?.let { claims ->
                put("oid4vci.userinfoClaims", Json.encodeToJsonElement(claims))
                claims.forEach { (name, value) ->
                    put("oid4vci.userinfoClaims.$name", value)
                }
            }
        }

    private fun com.sphereon.openid.oid4vci.common.model.CredentialRequest.toCredentialRequestPhaseFields(
        configId: String,
        proofs: List<VerifiedProof>,
    ): Map<String, JsonElement> =
        buildMap {
            put("oid4vci.credentialConfigurationId", JsonPrimitive(configId))
            credentialIdentifier?.let { put("oid4vci.credentialIdentifier", JsonPrimitive(it)) }
            format?.let { put("oid4vci.credentialFormat", JsonPrimitive(it)) }
            put("oid4vci.proofCount", JsonPrimitive(proofs.size))
            put("oid4vci.keyAttestationCount", JsonPrimitive(proofs.count { it.keyAttestation != null }))
            put("oid4vci.holderBindingKeyPresent", JsonPrimitive(proofs.isNotEmpty()))
        }

    private fun preIssuePhaseFields(
        configId: String,
        expectedAudience: String,
        tokenContext: ValidatedTokenContext,
    ): Map<String, JsonElement> =
        buildMap {
            put("oid4vci.credentialConfigurationId", JsonPrimitive(configId))
            put("oid4vci.expectedAudience", JsonPrimitive(expectedAudience))
            put("oid4vci.subject", JsonPrimitive(tokenContext.subject))
            tokenContext.clientId?.let { put("oid4vci.clientId", JsonPrimitive(it)) }
        }

    private fun CredentialResponse.toPostIssuancePhaseFields(configId: String): Map<String, JsonElement> =
        buildMap {
            put("oid4vci.credentialConfigurationId", JsonPrimitive(configId))
            put("oid4vci.credentialResponse", Json.encodeToJsonElement(this@toPostIssuancePhaseFields))
            put("oid4vci.credentialCount", JsonPrimitive(credentials?.size ?: 0))
            notificationId?.let { put("oid4vci.notificationId", JsonPrimitive(it)) }
            transactionId?.let { put("oid4vci.transactionId", JsonPrimitive(it)) }
        }

    /**
     * §6.1 completeness-driven deferral decision tree.
     *
     * Runs only when an EDK pipeline is bound to this issuance (the session carries a
     * lifecycle correlation id) and the lifecycle hook is on the classpath. The attribute
     * contributor has already run the pipeline's CREDENTIAL_REQUEST phase, so the attribute bag
     * the verdicts are computed against is fully populated at this point.
     *
     * Returns:
     * - [Ok] with `null` when the gate does not fire (no lifecycle correlation id, lifecycle hook not
     *   injected, or all attributes complete with no approval pending): the caller falls through
     *   to the format handler.
     * - [Ok] with a deferred [CredentialResponse] when every deferral candidate is either
     *   incomplete-but-deferrable or awaiting approval, OR when a required claim is missing but
     *   the issuer instance's [MissingRequiredClaimsPolicy] is `DEFER`. The session status is
     *   updated to [IssuanceSessionStatus.DEFERRED].
     * - [Err] when at least one required claim is missing and the issuer instance's
     *   [MissingRequiredClaimsPolicy] is `REJECT` (the default), or when an approver rejected the
     *   issuance (`credential_request_denied`, checked before anything is reserved or written).
     */
    private suspend fun runCompletenessDeferral(
        session: IssuanceSession?,
        configId: String,
        tokenContext: ValidatedTokenContext,
        verifiedProofs: List<VerifiedProof>,
        designSelection: com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection,
        holderDid: String? = null,
    ): IdkResult<CredentialResponse?, IdkError> {
        val nonNullSession = session?.takeIf { it.lifecycleCorrelationId != null }
        val hook = lifecycleHook
        if (nonNullSession == null || hook == null) return Ok(null)
        val decision = evaluateCompleteness(nonNullSession, hook).getOrElse { error -> return Err(error) }
        if (!decision.defer) return Ok(null)
        // Before anything is written: a bound session reserves its usage token now, so no other wallet can take it
        // while this one waits. The signing claim is taken when the poll signs. A refusal writes no entry.
        reserveForDeferral(
            boundUsageToken = nonNullSession.boundUsageToken,
            sessionId = nonNullSession.sessionId,
            holderKeys = verifiedProofs.map { it.holderBindingKey },
            principal = { credentialRequestPrincipal(tokenContext, nonNullSession.authorizationPolicySnapshot, issuanceGrantOf(nonNullSession), recipientIdentifierClaims.designated()) },
            reservation = preSigningReservation?.invoke(),
        ).getOrElse { return Err(it) }
        // One session write carries both the DEFERRED status and the extended lifetime, so neither undoes the other.
        // This deferral waits for an approval or an external decision about the pipeline session; when a signal is
        // bound to deliver that decision, the entry waits for its release instead of re-running the pipeline per poll.
        val deferred =
            createDeferredResponse(
                nonNullSession,
                configId,
                tokenContext.cnfJkt,
                verifiedProofs,
                decision.lifetime,
                sessionStatus = IssuanceSessionStatus.DEFERRED,
                designSelection = designSelection,
                holderDid = holderDid,
                awaitsRelease = deferredIssuanceSignal != null,
            ).getOrElse { return Err(it) }
        return Ok(deferred)
    }

    /**
     * Evaluates whether issuance should be deferred based on attribute completeness verdicts from
     * the pipeline. Delegates the actual decision to [resolveCompletenessOutcome] once the
     * lifecycle hook's verdict is in hand; see that function for the full outcome matrix.
     */
    private suspend fun evaluateCompleteness(
        session: IssuanceSession,
        hook: Oid4vciIssuanceLifecycleHook,
    ): IdkResult<CompletenessDecision, IdkError> {
        val result =
            hook
                .evaluateCompleteness(Oid4vciCompletenessLifecycleArgs(session.lifecycleCorrelationId!!))
                .getOrElse { return Err(it) }
        val defer = resolveCompletenessOutcome(result, issuerConfigProvider.missingRequiredClaims).getOrElse { return Err(it) }
        // The deferral policy sets how long the entry waits; without one the entry keeps the default lifetime.
        val lifetime = result.maxDeferralSeconds?.takeIf { it > 0 }?.seconds ?: HANDLER_DEFERRAL_LIFETIME
        return Ok(CompletenessDecision(defer, lifetime))
    }

    /** Whether to defer, and how long the deferred entry lives when it does. */
    private data class CompletenessDecision(
        val defer: Boolean,
        val lifetime: Duration,
    )

    /**
     * Build the deferred-credential response: persist a PENDING [DeferredCredentialEntry] keyed by
     * a fresh transaction id and return the OID4VCI 1.0 §8.3.4 deferred response carrying that
     * `transaction_id` and the poll `interval`. The wallet's [verifiedProofs] are kept on the entry so a
     * later poll can bind the credential to the same holder keys.
     *
     * Shared by every deferral trigger in this command: a format handler returning a deferred
     * envelope (single and batch) and the §6.1 completeness / approval-gate decision.
     *
     * The entry lives for [lifetime]. A session is extended to outlive its entry, never shortened, so a poll made
     * after the offer would have expired still finds the session. That write also sets [sessionStatus] when given, so
     * a caller never follows it with a second write that restores the old expiry.
     *
     * §6.5 wallet-auth invariant: when the AS has refresh tokens disabled, the wallet's original
     * access token may expire before the deferral resolves. If a [mintDeferralScopedTokenCommand]
     * is wired and the configured AS does NOT advertise `refresh_token` in `grantTypesEnabled`,
     * a deferral-scoped token is minted here and threaded onto the response via
     * [CredentialResponse.additionalParameters]. The common refresh-token-enabled path adds
     * nothing and the response stays byte-identical to the prior 202 shape.
     */
    private suspend fun createDeferredResponse(
        session: IssuanceSession?,
        configId: String,
        cnfJkt: String?,
        verifiedProofs: List<VerifiedProof>,
        lifetime: Duration,
        sessionStatus: IssuanceSessionStatus? = null,
        designSelection: com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection,
        holderDid: String? = null,
        awaitsRelease: Boolean = false,
    ): IdkResult<CredentialResponse, IdkError> {
        if (session == null) return Err(IdkError.SERVICE_UNAVAILABLE_ERROR(
            message = "Deferred issuance without a durable issuance session is unavailable"))
        val transactionId = Uuid.random().toString()
        val now = Clock.System.now()
        val entry =
            DeferredCredentialEntry(
                transactionId = transactionId,
                issuanceSessionId = session.sessionId,
                instanceId = session.instanceId,
                credentialConfigurationId = configId,
                status = DeferredCredentialStatus.PENDING,
                designSelection = designSelection,
                holderDid = holderDid,
                retryAfterSeconds = 5,
                verifiedProofs = verifiedProofs,
                createdAt = now.toEpochMilliseconds(),
                expiresAt = now.plus(lifetime).toEpochMilliseconds(),
                // Only a deferral with a correlation can ever be released, because the signal knows only the correlation.
                awaitsRelease = awaitsRelease && session.lifecycleCorrelationId != null,
            )
        deferredStore.create(entry).getOrElse { return Err(it) }
        session.lifecycleCorrelationId?.takeIf { entry.awaitsRelease }?.let { correlationId ->
            deferredStore.linkToCorrelation(correlationId, transactionId, entry.expiresAt).getOrElse { return Err(it) }
            // The decision may have landed before the entry was linked, and then no signal will come again.
            recheckSignal(correlationId, transactionId)
        }
        // Session expiry is epoch seconds and entry expiry is epoch milliseconds; round up so the session never ends first.
        val entryExpiresAtSeconds = (entry.expiresAt + 999L) / 1000L
        val extendedExpiresAt = maxOf(session.expiresAt, entryExpiresAtSeconds)
        if (sessionStatus != null || extendedExpiresAt != session.expiresAt) {
            sessionStore
                .update(session.copy(status = sessionStatus ?: session.status, expiresAt = extendedExpiresAt))
                .getOrElse { return Err(it) }
        }
        val additional = buildDeferralAccessTokenAdditionals(session, transactionId, cnfJkt, lifetime)
        return Ok(
            CredentialResponse(
                transactionId = transactionId,
                interval = entry.retryAfterSeconds,
                additionalParameters = additional,
            ),
        )
    }

    /**
     * Reads the completeness verdict once after an entry that awaits a release is linked. An approval or rejection
     * decided before the link has already sent its signal to an empty index, so it is replayed here: ready releases the
     * entry, rejected marks it FAILED. This never changes the wallet's 202; a failure is logged by id and reason code
     * only, and the entry stays PENDING awaiting its release.
     */
    private suspend fun recheckSignal(
        correlationId: String,
        transactionId: String,
    ) {
        val hook = lifecycleHook ?: return
        val signal = deferredIssuanceSignal ?: return
        val verdict =
            hook.evaluateCompleteness(Oid4vciCompletenessLifecycleArgs(correlationId)).getOrElse {
                log.warn("Deferred re-check of $transactionId failed: ${it.code}")
                return
            }
        val outcome =
            when {
                verdict.approvalRejected -> signal.credentialDenied(correlationId)
                verdict.readyToSign() -> signal.credentialReady(correlationId)
                else -> return
            }
        if (outcome.isErr) log.warn("Deferred signal for $transactionId failed: ${outcome.error.code}")
    }

    /**
     * Returns the additional response parameters to merge onto the deferred 202 — empty when
     * refresh tokens are enabled (or when no mint command is wired), populated with
     * `deferral_access_token` / `deferral_access_token_expires_in` when the fallback fires.
     *
     * Failure to mint is logged-and-swallowed via the falling-back-to-empty-map path: a deferral
     * response without the fallback token is still better than failing the whole credential
     * request — the wallet may still obtain the credential within its original token lifetime.
     */
    private suspend fun buildDeferralAccessTokenAdditionals(
        session: IssuanceSession?,
        transactionId: String,
        cnfJkt: String?,
        lifetime: Duration,
    ): Map<String, JsonElement> {
        val request = prepareDeferralTokenMintRequest(session, transactionId, cnfJkt, lifetime) ?: return emptyMap()
        val minted =
            request.mint
                .execute(
                    MintDeferralScopedTokenArgs(
                        correlationId = request.correlationId,
                        transactionId = transactionId,
                        ttlSeconds = request.ttlSeconds,
                        cnfJkt = cnfJkt,
                    ),
                ).getOrElse { return emptyMap() }
        return mapOf(
            DEFERRAL_ACCESS_TOKEN to JsonPrimitive(minted.accessToken),
            DEFERRAL_ACCESS_TOKEN_EXPIRES_IN to JsonPrimitive(minted.expiresInSeconds),
        )
    }

    /**
     * Resolves the inputs needed to mint a deferral-scoped access token, or returns null when any
     * precondition fails (no mint command wired, no AS config provider wired, refresh tokens are
     * already enabled on the AS, or the deferred session lacks both a pipeline correlation id and
     * a session id). Centralising the bail-outs keeps the mint call site free of `return`s.
     */
    private suspend fun prepareDeferralTokenMintRequest(
        session: IssuanceSession?,
        transactionId: String,
        @Suppress("UnusedParameter") cnfJkt: String?,
        lifetime: Duration,
    ): DeferralTokenMintRequest? {
        val mint = mintDeferralScopedTokenCommand ?: return null
        val provider = oauth2ConfigProvider ?: return null
        val deferred = deferredStore.get(transactionId).getOrElse { return null } ?: return null
        val persistedSession = session ?: sessionStore.get(deferred.issuanceSessionId).getOrElse { return null }
        val identity = if (persistedSession == null) {
            credentialRequestIdentityStore.get(deferred.issuanceSessionId).getOrElse { return null }
        } else {
            null
        }
        val snapshot = persistedSession?.authorizationPolicySnapshot ?: identity?.authorizationPolicySnapshot ?: return null
        val issuerInstanceId = persistedSession?.instanceId ?: identity?.instanceId ?: return null
        if (deferred.instanceId != issuerInstanceId || snapshot.issuerId.toString() != issuerInstanceId ||
            snapshot.authorizationServerDeployment != Oid4vciAuthorizationServerDeployment.HOSTED
        ) return null
        val exactKey = snapshot.authorizationServerRuntimeKey ?: return null
        if (snapshot.authorizationServerIssuer.isBlank()) return null
        val captured = try {
            CapturedAsServerConfig.select(provider.getConfig(), exactKey)
        } catch (error: IllegalArgumentException) {
            return null
        } catch (error: IllegalStateException) {
            return null
        }
        val selectedServer = captured.server ?: return null
        if (selectedServer.issuer?.let { it != snapshot.authorizationServerIssuer } == true) return null
        if (REFRESH_TOKEN_GRANT in selectedServer.grantTypesEnabled) return null
        val correlationId = persistedSession?.lifecycleCorrelationId
            ?: persistedSession?.sessionId
            ?: identity?.protocolSessionId
            ?: return null
        return DeferralTokenMintRequest(
            mint = mint,
            correlationId = correlationId,
            ttlSeconds = maxOf(resolveDeferralTokenTtlSeconds(), lifetime.inWholeSeconds),
        )
    }

    private data class DeferralTokenMintRequest(
        val mint: MintDeferralScopedTokenCommand,
        val correlationId: String,
        val ttlSeconds: Long,
    )

    /**
     * Returns the TTL the deferral-scoped token should carry. Reads the operator-configured
     * value at [CONFIG_KEY_DEFERRAL_SCOPED_TOKEN_TTL_SECONDS]; when unset, defaults to
     * [DEFAULT_DEFERRAL_SCOPED_TOKEN_TTL_SECONDS] (matches `CredentialDeferralPolicy.maxDeferralSeconds`'s
     * 7-day default). The token must outlive the deferred entry so wallets polling near the end of the
     * deferral window still authenticate; the caller therefore never mints for less than the entry's lifetime.
     */
    private fun resolveDeferralTokenTtlSeconds(): Long =
        propertyResolver
            ?.getProperty(CONFIG_KEY_DEFERRAL_SCOPED_TOKEN_TTL_SECONDS, Long::class)
            ?: DEFAULT_DEFERRAL_SCOPED_TOKEN_TTL_SECONDS

    /**
     * Dispatch proof verification to the appropriate [ProofVerifier] based on proof type.
     *
     * [proofValue] is a [JsonElement] — for JWT/CWT/attestation this is a [JsonPrimitive] string,
     * for di_vp it is a [JsonObject].
     */
    private suspend fun verifyCredentialRequestProofs(
        proofType: String,
        proofValues: List<JsonElement>,
        audience: String,
        expectedClientId: String?,
        credentialConfigId: String,
        session: IssuanceSession?,
        proofTypeSupported: com.sphereon.openid.oid4vci.common.model.ProofTypeSupported? = null,
    ): IdkResult<List<VerifiedProof>, IdkError> {
        val walletProviderTrustArgs =
            session?.issuanceTemplateResourceId?.let { templateId ->
                ResolveWalletProviderTrustArgs(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    issuerInstanceId = session.instanceId,
                    issuanceTemplateResourceId = templateId,
                    credentialConfigurationId = credentialConfigId,
                )
            }
        return CredentialRequestProofBatchVerifier(proofVerifiers, nonceManager)
            .verify(
                proofType = proofType,
                proofValues = proofValues,
                audience = audience,
                expectedClientId = expectedClientId,
                credentialConfigId = credentialConfigId,
                walletProviderTrustArgs = walletProviderTrustArgs,
                proofTypeSupported = proofTypeSupported,
            )
    }

    private companion object {
        const val INVALID_CREDENTIAL_REQUEST = "invalid_credential_request"
        const val DEFAULT_NOTIFICATION_TTL_SECONDS = 24L * 60L * 60L

        /** The code of a refusal for a holder other than the one the issuance's run-once stage ran for. */
        val FORBIDDEN_CODE: String = IdkError.FORBIDDEN_ERROR().code

        /** How long a deferred entry lives when no deferral policy sets it, as for a format handler that defers. */
        val HANDLER_DEFERRAL_LIFETIME: Duration = 1.hours
        const val WALLET_INITIATED_SESSION_TTL_SECONDS = 24L * 60L * 60L

        // §6.5 wallet-auth invariant — additional-parameter keys returned on the 202 when a
        // deferral-scoped access token is minted as a fallback for refresh-token-disabled AS.
        const val DEFERRAL_ACCESS_TOKEN = "deferral_access_token"
        const val DEFERRAL_ACCESS_TOKEN_EXPIRES_IN = "deferral_access_token_expires_in"
        const val REFRESH_TOKEN_GRANT = "refresh_token"

        // §6.5 wallet-auth invariant — operator-configured TTL for the minted deferral-scoped
        // access token. It is a floor: the minted token lasts at least as long as the deferred entry it polls.
        const val CONFIG_KEY_DEFERRAL_SCOPED_TOKEN_TTL_SECONDS: String =
            "oid4vci.issuer.deferral-scoped-token.default-ttl-seconds"

        // 7 days — matches `CredentialDeferralPolicy.maxDeferralSeconds`'s default so an out-of-the-box
        // deployment with the deferral-scoped-token fallback enabled covers the full deferral
        // window without further tuning.
        const val DEFAULT_DEFERRAL_SCOPED_TOKEN_TTL_SECONDS: Long = 7L * 24 * 3600
        const val OID4VCI_PROTOCOL_SOURCE_ID: String = "oid4vci-protocol"
    }
}

/**
 * Selects the issuer UUID for a credential request. Offer-linked requests are pinned to the
 * immutable issuance session and never consult ambient routing. Wallet-initiated requests require
 * the currently routed canonical issuer resource UUID and fail closed when it is absent or invalid.
 */
internal fun resolveCredentialRequestIssuerInstanceId(
    session: IssuanceSession?,
    instanceIdProvider: Oid4vciIssuerInstanceIdProvider,
): IdkResult<String, IdkError> =
    try {
        Ok(requireCanonicalOid4vciIssuerInstanceId(session?.instanceId ?: instanceIdProvider.currentInstanceId()))
    } catch (error: IllegalArgumentException) {
        Err(IdkError.INVALID_STATE(message = error.message ?: "Invalid issuer instanceId"))
    }

/** Decode-only correlation hint. The returned value is never authorized until JWT verification succeeds. */
internal fun unverifiedIssuerState(
    accessToken: String,
    credentialIdentifier: String? = null,
): String? {
    val jwtHint =
        runCatching {
            val payload =
                accessToken.split('.').takeIf { it.size == 3 }?.get(1)
                    ?: error("Access token is not a compact JWT")
            val objectValue =
                Json.parseToJsonElement(payload.decodeFromBase64Url().decodeToString()) as? JsonObject
                    ?: error("Access token payload is not a JSON object")
            (objectValue["oid4vci.internal.issuer_state"] as? JsonPrimitive)?.content
        }.getOrNull()
    if (jwtHint != null) return jwtHint

    val identifier = credentialIdentifier ?: return null
    val prefix = "urn:vdx:oid4vci:credential:"
    if (!identifier.startsWith(prefix)) return null
    val sessionId = identifier.removePrefix(prefix).substringBefore(':').takeIf(String::isNotBlank) ?: return null
    return runCatching { Uuid.parse(sessionId).toString() }.getOrNull()
}

/** Binds verified issuer/resource provenance to the immutable issuance selection. */
internal fun validateAuthorizationServerSnapshot(
    snapshot: Oid4vciAuthorizationPolicySnapshot,
    tokenContext: ValidatedTokenContext,
): IdkResult<Unit, IdkError> {
    if (tokenContext.authorizationServerId != snapshot.authorizationServerId.toString()) {
        return Err(IdkError.fromString(code = "invalid_token", message = "Access token was verified by a different authorization-server resource"))
    }
    if (tokenContext.authorizationServerIssuer != snapshot.authorizationServerIssuer) {
        return Err(IdkError.fromString(code = "invalid_token", message = "Access token issuer does not match the immutable authorization-server snapshot"))
    }
    return Ok(Unit)
}

/** The grant the issuance [session] used; a request without a session is a wallet-initiated authorization-code request. */
internal fun issuanceGrantOf(session: IssuanceSession?): Oid4vciAuthorizationGrant =
    if (session?.preAuthCode != null) {
        Oid4vciAuthorizationGrant.PRE_AUTHORIZED_CODE
    } else {
        Oid4vciAuthorizationGrant.AUTHORIZATION_CODE
    }

/**
 * Enforces the immutable authorization-server/profile decision at the credential endpoint.
 * Offer-linked authorization-code and pre-authorized-code requests must never re-resolve mutable
 * issuer configuration, and a session without the decision is invalid greenfield state.
 */
internal fun validateIssuanceAuthorizationSnapshot(
    session: IssuanceSession,
    credentialConfigurationId: String,
    request: CredentialRequest,
): IdkResult<Oid4vciAuthorizationPolicySnapshot, IdkError> {
    val snapshot =
        session.authorizationPolicySnapshot
            ?: return Err(IdkError.INVALID_STATE(message = "Issuance session has no immutable authorization-server/profile snapshot"))
    val issuerId =
        runCatching { Uuid.parse(session.instanceId) }.getOrElse {
            return Err(IdkError.INVALID_STATE(message = "Issuance session instanceId must be the issuer resource UUID"))
        }
    if (snapshot.issuerId != issuerId) {
        return Err(IdkError.INVALID_STATE(message = "Issuance session authorization snapshot belongs to another issuer"))
    }
    if (credentialConfigurationId !in session.credentialConfigurationIds) {
        return Err(IdkError.INVALID_STATE(message = "Credential configuration is outside the immutable issuance snapshot"))
    }
    val requiredGrant = issuanceGrantOf(session)
    if (requiredGrant !in snapshot.applicableGrants) {
        return Err(IdkError.INVALID_STATE(message = "Immutable authorization snapshot does not permit the issuance grant"))
    }
    val encryption = request.credentialResponseEncryption
    if (encryption != null) {
        if (snapshot.profile.credentialResponseEncryptionAlgorithmRequired && encryption.alg.isNullOrBlank()) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "${snapshot.profile.name} requires credential_response_encryption.alg"))
        }
        if (!snapshot.profile.credentialResponseEncryptionCompressionAllowed && encryption.zip != null) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "${snapshot.profile.name} does not define credential_response_encryption.zip"))
        }
    }
    return Ok(snapshot)
}

/** Validates the immutable first-use decision for a sessionless wallet-initiated request. */
internal fun validateWalletInitiatedAuthorizationSnapshot(
    identity: CredentialRequestIdentity,
    credentialConfigurationId: String,
    request: CredentialRequest,
): IdkResult<Oid4vciAuthorizationPolicySnapshot, IdkError> {
    val snapshot = identity.authorizationPolicySnapshot
    if (snapshot.issuerId.toString() != identity.instanceId) {
        return Err(IdkError.INVALID_STATE(message = "Credential-request authorization snapshot belongs to another issuer"))
    }
    if (Oid4vciAuthorizationGrant.AUTHORIZATION_CODE !in snapshot.applicableGrants) {
        return Err(IdkError.INVALID_STATE(message = "Immutable authorization snapshot does not permit authorization_code"))
    }
    if (credentialConfigurationId.isBlank()) {
        return Err(IdkError.INVALID_STATE(message = "Credential configuration is missing from wallet-initiated authorization snapshot"))
    }
    val encryption = request.credentialResponseEncryption
    if (encryption != null) {
        if (snapshot.profile.credentialResponseEncryptionAlgorithmRequired && encryption.alg.isNullOrBlank()) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "${snapshot.profile.name} requires credential_response_encryption.alg"))
        }
        if (!snapshot.profile.credentialResponseEncryptionCompressionAllowed && encryption.zip != null) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "${snapshot.profile.name} does not define credential_response_encryption.zip"))
        }
    }
    return Ok(snapshot)
}

/*
 * §6.5.7 sync-wait fast-path. Returns true when every pending async-callback source resolved
 * via [CredentialAttributeContributionWaiter.awaitContribution] within the contribution's
 * [CredentialAttributeContribution.syncWaitWindow]. Returns false when any precondition was
 * missing (no [waiter] wired, no [correlationId] join key, empty pending set, zero or
 * negative window) OR when [withTimeout] fires before all awaits resolve.
 *
 * A `false` return signals the caller to keep the original contribution and fall through to the
 * §6.1 deferral decision (the natural 202 path). A `true` return signals the caller to re-run
 * the contributor so the freshly-arrived attributes flow into the merge before format dispatch.
 *
 * Hard-cap of [CredentialAttributeContribution.syncWaitWindow] against the LB / HTTP
 * request-timeout is a follow-up: the plan §7.5 calls for clamping at config-load to
 * `min(httpRequestTimeout, lbTimeout) - margin`, but those values are not currently surfaced to
 * the issuer command. TODO(phase-3-followup): wire those bounds in once the issuer config
 * provider exposes them.
 */
internal suspend fun awaitPendingCredentialContributions(
    waiter: CredentialAttributeContributionWaiter?,
    correlationId: String?,
    contribution: CredentialAttributeContribution,
): Boolean {
    if (
        waiter == null ||
        correlationId.isNullOrBlank() ||
        contribution.pendingAsyncCallbackSources.isEmpty() ||
        contribution.syncWaitWindow <= kotlin.time.Duration.ZERO
    ) {
        return false
    }

    return withTimeoutOrNull(contribution.syncWaitWindow) {
        coroutineScope {
            contribution.pendingAsyncCallbackSources
                .sorted()
                .map { contributorId ->
                    async {
                        waiter.awaitContribution(
                            correlationId = correlationId,
                            contributorId = contributorId,
                        )
                    }
                }.awaitAll()
        }
        true
    } ?: false
}

/**
 * Pure decision function for the OID4VCI §6.1 completeness gate at the credential endpoint.
 * Extracted from [HandleCredentialRequestCommandImpl] so the outcome matrix is unit-testable
 * without constructing the full command.
 *
 * Given the lifecycle hook's completeness verdict and the issuer instance's
 * [MissingRequiredClaimsPolicy]:
 * - When [Oid4vciCompletenessLifecycleResult.approvalRejected] is set, the result is [Err] with
 *   `credential_request_denied`, whatever else the verdict says.
 * - When [Oid4vciCompletenessLifecycleResult.missingRequiredClaims] is non-empty (at least one
 *   incomplete binding has no deferral policy of its own recommending deferral), the missing-
 *   required-claims policy decides the outcome: [MissingRequiredClaimsPolicy.DEFER] returns
 *   [Ok]`(true)` (the same deferred/`transaction_id` response path used for a deferrable
 *   binding); [MissingRequiredClaimsPolicy.REJECT] (the default) returns [Err] with
 *   `invalid_credential_request` — a credential is never issued with a required claim absent.
 *   This check runs before the shouldDefer/awaitingApproval check below so a missing required
 *   claim is never silently swallowed by an unrelated awaiting-approval binding.
 * - Otherwise, [Ok]`(false)` when no binding is incomplete or awaiting approval (issuance
 *   proceeds normally), else [Ok]`(true)` (every incomplete binding is deferrable per its own
 *   policy, or a binding is awaiting approval).
 */
internal fun resolveCompletenessOutcome(
    result: Oid4vciCompletenessLifecycleResult,
    missingRequiredClaimsPolicy: MissingRequiredClaimsPolicy,
): IdkResult<Boolean, IdkError> {
    // A rejected approval is final, so it is refused before any claim policy or deferral applies and before anything is
    // reserved or written.
    if (result.approvalRejected) return Err(credentialRequestDenied())
    if (result.missingRequiredClaims.isNotEmpty()) {
        return when (missingRequiredClaimsPolicy) {
            MissingRequiredClaimsPolicy.DEFER -> {
                Ok(true)
            }

            MissingRequiredClaimsPolicy.REJECT -> {
                Err(
                    IdkError.fromString(
                        code = Oid4vciErrors.INVALID_CREDENTIAL_REQUEST,
                        message = "missing mandatory claims: ${result.missingRequiredClaims.joinToString()}",
                    ),
                )
            }
        }
    }
    if (!result.shouldDefer && !result.awaitingApproval) return Ok(false)
    return Ok(true)
}
