/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.lifecycle

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlin.time.Duration

@JsExportCompat
@Serializable
enum class Oid4vciIssuancePhase {
    START,
    AUTHORIZATION,
    PRE_AUTHORIZED,

    /**
     * The Credential Offer and its URI exist and are about to be handed out. The phase fields carry the offer as the
     * Wallet receives it, its URI and, for a Pre-Authorized Code offer with one, the Transaction Code (see
     * [Oid4vciLifecycleFieldKeys]). A refusal at this phase refuses the offer.
     */
    OFFER_CREATED,
    TOKEN,
    CREDENTIAL_REQUEST,
    DEFERRED,
    PRE_ISSUE,
    POST_ISSUANCE,
    NOTIFICATION_RECEIPT,

    /**
     * The issuance ended without a Credential. The phase fields carry why ([Oid4vciLifecycleFieldKeys.FAILURE]). It is
     * recorded best effort through [reportIssuanceFailure]: its outcome never changes what the Wallet is answered.
     */
    FAILED,
}

@JsExportCompat
@Serializable
data class Oid4vciOfferLifecycleArgs(
    val issuerId: String,
    val credentialConfigurationIds: List<String>,
    val preAuthorizedCodeGrant: Boolean,
    val authorizationCodeGrant: Boolean,
    val txCodeRequired: Boolean,
    @JsExportIgnoreCompat
    val initialFields: Map<String, JsonElement> = emptyMap(),
    /** Server-set context; never derived from caller-supplied data. */
    @JsExportIgnoreCompat
    val trustedContext: OfferTrustedContext = OfferTrustedContext.EMPTY,
    val boundUsageToken: String? = null,
)

@JsExportCompat
@Serializable
data class Oid4vciOfferLifecycleResult(
    /**
     * Opaque correlation handle owned by the lifecycle implementation. EDK uses this as the
     * connector-pipeline session correlation id; IDK treats it only as an extension handle.
     */
    val correlationId: String? = null,
)

/**
 * A credential request the wallet started without an offer: there is no issuance session, so the lifecycle may create
 * its own correlation for it. [protocolSessionId] is the request's protocol session, derived from the access token
 * and so bound to the authenticated [subject]; with [credentialConfigurationId] it identifies the issuance.
 */
@JsExportCompat
@Serializable
data class Oid4vciWalletInitiatedLifecycleArgs(
    val issuerInstanceId: String,
    val protocolSessionId: String,
    val subject: String,
    val credentialConfigurationId: String,
)

@JsExportCompat
@Serializable
data class Oid4vciPhaseLifecycleArgs(
    val correlationId: String?,
    val protocolSessionId: String,
    val phase: Oid4vciIssuancePhase,
    val credentialConfigurationId: String? = null,
    @JsExportIgnoreCompat
    val fields: Map<String, JsonElement> = emptyMap(),
)

@JsExportCompat
@Serializable
data class Oid4vciPhaseLifecycleResult(
    @JsExportIgnoreCompat
    val attributes: Map<String, JsonElement> = emptyMap(),
    @JsExportIgnoreCompat
    val pendingAsyncCallbackContributors: Set<String> = emptySet(),
    val syncWaitWindow: Duration = Duration.ZERO,
)

@JsExportCompat
@Serializable
data class Oid4vciCompletenessLifecycleArgs(
    val correlationId: String,
)

@JsExportCompat
@Serializable
data class Oid4vciCompletenessLifecycleResult(
    val shouldDefer: Boolean = false,
    val awaitingApproval: Boolean = false,
    /** True when an approver rejected the issuance: the credential can never be issued and nothing may be deferred. */
    val approvalRejected: Boolean = false,
    /**
     * The shortest deferral lifetime, in seconds, among the bindings that are incomplete or awaiting approval, or null
     * when none is. A deferred entry lives this long; without a value the issuer keeps its own default.
     */
    val maxDeferralSeconds: Long? = null,
    @JsExportIgnoreCompat
    val missingRequiredClaims: List<String> = emptyList(),
)

/**
 * IDK-owned OID4VCI lifecycle extension seam.
 *
 * The simple issuer calls this seam at protocol lifecycle points. EDK binds a connector-backed
 * implementation. VDX may make that implementation durable and registrable, but those concerns do
 * not enter IDK.
 */
@JsExportCompat
interface Oid4vciIssuanceLifecycleHook {
    /** Required business offerings invoke this independently of optional pipeline correlation. */
    @JsExportIgnoreCompat
    suspend fun authorizeBusinessIssuance(args: Oid4vciBusinessAuthorizationArgs): IdkResult<Unit, IdkError> =
        com.sphereon.core.api
            .Err(IdkError.FORBIDDEN_ERROR(message = "issuer_business_authorization_unavailable"))

    @JsExportIgnoreCompat
    suspend fun initializeOffer(args: Oid4vciOfferLifecycleArgs): IdkResult<Oid4vciOfferLifecycleResult, IdkError> = Ok(Oid4vciOfferLifecycleResult())

    /**
     * Called for a wallet-initiated credential request before its phases are recorded. A returned correlation id
     * is used for the request's phases from `TOKEN` on (the offer phases never happen); null records none. Calling it
     * again for the same request returns the same correlation.
     */
    @JsExportIgnoreCompat
    suspend fun initializeWalletInitiated(args: Oid4vciWalletInitiatedLifecycleArgs): IdkResult<Oid4vciOfferLifecycleResult, IdkError> =
        Ok(Oid4vciOfferLifecycleResult())

    @JsExportIgnoreCompat
    suspend fun recordPhase(args: Oid4vciPhaseLifecycleArgs): IdkResult<Oid4vciPhaseLifecycleResult, IdkError> = Ok(Oid4vciPhaseLifecycleResult())

    @JsExportIgnoreCompat
    suspend fun evaluateCompleteness(args: Oid4vciCompletenessLifecycleArgs): IdkResult<Oid4vciCompletenessLifecycleResult, IdkError> = Ok(Oid4vciCompletenessLifecycleResult())
}

@Serializable
data class Oid4vciBusinessAuthorizationArgs(
    val issuerInstanceId: String,
    val protocolSessionId: String?,
    val lifecycleCorrelationId: String?,
    val credentialConfigurationId: String,
)

/** The required flag is server policy, never offer/request metadata. */
suspend fun authorizeIssuerBusinessAction(
    required: Boolean,
    args: Oid4vciBusinessAuthorizationArgs,
    hook: Oid4vciIssuanceLifecycleHook?,
): IdkResult<Unit, IdkError> {
    if (!required) return Ok(Unit)
    if (args.protocolSessionId.isNullOrBlank() || args.lifecycleCorrelationId.isNullOrBlank() || hook == null) {
        return com.sphereon.core.api
            .Err(IdkError.FORBIDDEN_ERROR(message = "issuer_business_binding_required"))
    }
    return hook.authorizeBusinessIssuance(args)
}

@ContributesTo(SessionScope::class)
interface Oid4vciIssuanceLifecycleHookOptionalProvider {
    @OptionalBinding
    val optionalOid4vciIssuanceLifecycleHook: Oid4vciIssuanceLifecycleHook? get() = null
}

/** Local validated-token capability. Never represented by serialized phase fields. */
interface ValidatedTokenOid4vciIssuanceLifecycleHook : Oid4vciIssuanceLifecycleHook {
    suspend fun recordValidatedTokenPhase(
        args: Oid4vciPhaseLifecycleArgs,
        tokenContext: com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext,
    ): IdkResult<Oid4vciPhaseLifecycleResult, IdkError>
}
