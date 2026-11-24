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
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.common.model.CredentialResponse
import com.sphereon.openid.oid4vci.common.model.CredentialResponseItem
import com.sphereon.openid.oid4vci.common.model.Oid4vciErrors
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.hook.PostIssuanceHookArgs
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.store.CredentialIssuanceSessionStore
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import dev.zacsweers.metro.Provider
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Clock

/** The refusal of a deferred transaction that can never be issued; it carries no detail about why. */
internal fun credentialRequestDenied(): IdkError =
    IdkError.fromString(
        code = Oid4vciErrors.CREDENTIAL_REQUEST_DENIED,
        message = "The credential request was denied",
    )

/** What one poll of a pending deferred credential came to. */
internal sealed interface DeferredReExecution {
    /** The credential was signed and stored as READY; [response] carries it, and the caller delivers the stored entry. */
    data class Issued(val response: CredentialResponse) : DeferredReExecution

    /** Nothing was issued and the transaction stays pending, so the next poll retries. */
    data object StillPending : DeferredReExecution

    /** The transaction is refused with [error]. */
    data class Denied(val error: IdkError) : DeferredReExecution
}

/**
 * File-private helper that owns the pipeline re-execution flow on
 * `/deferred_credential`. Pulled out of [HandleDeferredCredentialRequestCommandImpl] so the
 * command class stays at a single concern (status routing + access-token validation + entry
 * lifecycle) while the multi-step re-execution machinery sits in its own testable unit.
 *
 * Signing runs in the [CredentialIssuanceStep] the credential endpoint uses, with the proofs stored when the request
 * deferred, so a polled credential is bound to the wallet's keys like an immediate one. Immediately before the format
 * handler runs, the entry is moved to ISSUING with a compare-and-append on the versioned store: a poll that loses that
 * race stays pending, and an ISSUING entry whose signing was interrupted is indeterminate and never retried.
 *
 * Instantiated only when an OID4VCI lifecycle hook is wired in; EDK binds the connector-backed
 * implementation while pure-IDK sessions without a lifecycle correlation id fall through.
 */
internal class DeferredPipelineReExecutor(
    private val deferredStore: DeferredCredentialStore,
    private val sessionStore: CredentialIssuanceSessionStore,
    private val attributeContributor: CredentialAttributeContributor,
    private val lifecycleHook: Oid4vciIssuanceLifecycleHook,
    private val issuerConfigProvider: Oid4vciIssuerConfigProvider,
    private val issuanceStep: CredentialIssuanceStep,
    private val preSigningReservation: Provider<PreSigningReservation>?,
    private val hookRegistries: PostIssuanceHookRegistries,
    private val tenantIdProvider: () -> String?,
    private val clock: Clock,
) {
    /**
     * Run the DEFERRED pipeline phase, re-check completeness, and if every binding is complete
     * and not awaiting approval sign the credential. Returns:
     * - [DeferredReExecution.Issued] carrying the credential when re-execution succeeds
     * - [DeferredReExecution.StillPending] when the session has no pipeline binding, or any pipeline step, signing
     *   step or format-handler step short-circuits, or the signing claim of a bound session is held by another poll or
     *   cannot be decided; the caller falls back to the 202 response
     * - [DeferredReExecution.Denied] when the signing claim of a bound session is refused and no other poll issued the
     *   credential: the transaction can never be signed
     *
     * Re-execution failures (ContributeAttributesCommand returning Err, format handler erroring,
     * the format handler signalling `deferred = true` again) are intentionally swallowed so a
     * transient source-side issue keeps the deferred poll alive.
     */
    suspend fun attempt(
        entry: DeferredCredentialEntry,
        tokenContext: ValidatedTokenContext,
    ): DeferredReExecution {
        val session = sessionStore.get(entry.issuanceSessionId).getOrElse { null }
        val correlationId = session?.lifecycleCorrelationId
        if (session == null || correlationId == null) return DeferredReExecution.StillPending
        return when (runDeferredPhaseAndCheckReadiness(correlationId, session.sessionId)) {
            PipelineReadiness.NOT_READY -> DeferredReExecution.StillPending

            // A rejected approval is final: no later poll can sign. The DEFERRED phase has already run and may have added
            // to the pipeline's attributes, but no credential attributes are resolved and nothing is signed.
            PipelineReadiness.APPROVAL_REJECTED -> resolveUnissuableEntry(entry)

            PipelineReadiness.READY -> issueCredential(entry, tokenContext, session)
        }
    }

    private enum class PipelineReadiness { READY, NOT_READY, APPROVAL_REJECTED }

    private suspend fun runDeferredPhaseAndCheckReadiness(
        correlationId: String,
        protocolSessionId: String,
    ): PipelineReadiness {
        val contributeResult =
            lifecycleHook.recordPhase(
                Oid4vciPhaseLifecycleArgs(
                    correlationId = correlationId,
                    protocolSessionId = protocolSessionId,
                    phase = Oid4vciIssuancePhase.DEFERRED,
                ),
            )
        if (contributeResult.isErr) {
            return PipelineReadiness.NOT_READY
        }
        val verdictsResult =
            lifecycleHook.evaluateCompleteness(
                Oid4vciCompletenessLifecycleArgs(correlationId = correlationId),
            )
        if (verdictsResult.isErr) {
            return PipelineReadiness.NOT_READY
        }
        val verdict = verdictsResult.value
        // The rejection wins over deferral and approval: a rejected session is also awaiting approval.
        if (verdict.approvalRejected) return PipelineReadiness.APPROVAL_REJECTED
        val ready = verdict.readyToSign()
        return if (ready) PipelineReadiness.READY else PipelineReadiness.NOT_READY
    }

    private suspend fun issueCredential(
        entry: DeferredCredentialEntry,
        tokenContext: ValidatedTokenContext,
        session: IssuanceSession,
    ): DeferredReExecution {
        val correlationId = session.lifecycleCorrelationId ?: return DeferredReExecution.StillPending
        issuerConfigProvider.prepare()
        val configId = entry.credentialConfigurationId
        // The entry is signed only with the design pinned when it deferred, and only while the session still pins it.
        val designSelection = entry.designSelection
        if (designSelection == null || session.designSelections?.get(configId) != designSelection) {
            return markUnissuable(entry, DeferredCredentialFailureCode.ISSUANCE_DESIGN_REBIND_REQUIRED)
        }
        val configuration = issuerConfigProvider.credentialConfigurations[configId] ?: return DeferredReExecution.StillPending
        val contribution =
            attributeContributor
                .contribute(session, tokenContext, configId)
                .getOrElse { return DeferredReExecution.StillPending }
        // A prepared credential is the complete content (the offer data fed the step that prepared it), so no other
        // attributes, subjects or VCDM properties are merged into it.
        val prepared = contribution.preparedCredential
        val attributes =
            if (prepared != null) {
                emptyMap()
            } else {
                resolveMergedCredentialAttributes(
                    session = session,
                    tokenContext = tokenContext,
                    configId = configId,
                    issuerConfigProvider = issuerConfigProvider,
                    propertyResolver = null,
                    issuerInstanceId = null,
                    contributed = contribution.attributes,
                ).getOrElse { return DeferredReExecution.StillPending }
            }
        // Once the signing boundary is claimed the entry is ISSUING; later writes start from that version.
        var current = entry
        // The claim is given back on every exit before the credential is stored, so a later poll can sign.
        val claim = SigningClaim()
        try {
            val outcome =
                issuanceStep
                    .issue(
                        CredentialIssuanceInput(
                            request = CredentialRequest(credentialConfigurationId = configId, format = configuration.format),
                            configId = configId,
                            configuration = configuration,
                            expectedAudience = issuerConfigProvider.issuerIdentifier,
                            tokenContext = tokenContext,
                            session = session,
                            attributes = attributes,
                            vcdmProperties = if (prepared != null) JsonObject(emptyMap()) else contribution.vcdmProperties,
                            credentialId = contribution.credentialId,
                            credentialSubjects = if (prepared != null) emptyList() else contribution.credentialSubjects,
                            verifiedProofs = entry.verifiedProofs,
                            preIssueFields = preIssuePhaseFields(configId, configuration, tokenContext, entry.transactionId),
                            issuerInstanceId = session.instanceId,
                            designSelection = designSelection,
                            preparedCredential = prepared,
                            bindHolderToCredentialSubject = contribution.bindHolderToCredentialSubject,
                            holderDid = entry.holderDid,
                            mode = IssuanceMode.DEFERRED_POLL,
                            beforeSigning = {
                                claimIssuing(entry).also { claimed ->
                                    if (claimed.getOrElse { false }) current = entry.copy(status = DeferredCredentialStatus.ISSUING)
                                }
                            },
                        ),
                        claim,
                    ).getOrElse { return DeferredReExecution.StillPending }
            val issued =
                when (outcome) {
                    CredentialIssuanceOutcome.Deferred, CredentialIssuanceOutcome.SigningBusy -> return DeferredReExecution.StillPending
                    CredentialIssuanceOutcome.SigningRefused -> return resolveUnissuableEntry(entry)
                    is CredentialIssuanceOutcome.Unissuable -> return markUnissuable(current, outcome.failureCode)
                    is CredentialIssuanceOutcome.Issued -> outcome
                }
            val response = persistReady(current, issued) ?: return DeferredReExecution.StillPending
            // The credential is stored: from here the claim is never given back, whatever else fails.
            claim.spent = true
            fireHooks(session, tokenContext, entry, issued, response, configId)
            val postIssuanceRan =
                lifecycleHook
                    .recordPhase(
                        Oid4vciPhaseLifecycleArgs(
                            correlationId = correlationId,
                            protocolSessionId = session.sessionId,
                            phase = Oid4vciIssuancePhase.POST_ISSUANCE,
                            fields = response.toPostIssuancePhaseFields(configId),
                        ),
                    ).isOk
            return if (postIssuanceRan) DeferredReExecution.Issued(response) else DeferredReExecution.StillPending
        } finally {
            // Also when the poll is cancelled or throws.
            withContext(NonCancellable) { releaseSigningClaimUnlessIssued(claim, preSigningReservation?.invoke()) }
        }
    }

    /**
     * Claims the non-retryable signing boundary: PENDING -> ISSUING on the versioned store. False when another poll won
     * the claim, so this poll stays pending without signing.
     */
    private suspend fun claimIssuing(entry: DeferredCredentialEntry): IdkResult<Boolean, IdkError> {
        deferredStore.update(entry.copy(status = DeferredCredentialStatus.ISSUING)).getOrElse { error ->
            return if (error.code == DEFERRED_STATE_CONFLICT) Ok(false) else Err(error)
        }
        return Ok(true)
    }

    /** The pinned design or the prepared credential can never be issued: the entry is FAILED with [code] and the poll denied. */
    private suspend fun markUnissuable(
        entry: DeferredCredentialEntry,
        code: DeferredCredentialFailureCode,
    ): DeferredReExecution {
        val failed = entry.copy(status = DeferredCredentialStatus.FAILED, failureCode = code)
        deferredStore.update(failed).getOrElse { error ->
            // Another poll moved the entry first; the caller re-reads what it wrote.
            return if (error.code == DEFERRED_STATE_CONFLICT) DeferredReExecution.StillPending else DeferredReExecution.Denied(error)
        }
        return DeferredReExecution.Denied(deferredFailureError(failed) ?: credentialRequestDenied())
    }

    /**
     * Nothing can ever be signed for this transaction: its signing claim was refused or its approval was rejected.
     * Another poll may have issued the credential in the meantime, and then the stored credential is delivered and the
     * entry is left as that poll wrote it. Otherwise a PENDING entry is marked FAILED and the poll is denied. A FAILED
     * entry is denied without a write, and a DELIVERED, EXPIRED or vanished one is answered like any later poll of it, also
     * without a write. When the entry cannot be read the decision is left to the next poll.
     */
    private suspend fun resolveUnissuableEntry(entry: DeferredCredentialEntry): DeferredReExecution {
        val current = deferredStore.get(entry.transactionId).getOrElse { return DeferredReExecution.StillPending }
        if (current != null && current.status == DeferredCredentialStatus.READY) {
            return storedResponse(current)?.let { DeferredReExecution.Issued(it) } ?: DeferredReExecution.StillPending
        }
        return when (current?.status) {
            // A delivered, expired or vanished transaction is answered like any later poll of it, and is not written.
            null, DeferredCredentialStatus.DELIVERED, DeferredCredentialStatus.EXPIRED ->
                DeferredReExecution.Denied(IdkError.NOT_FOUND_ERROR(message = "invalid_transaction_id"))

            DeferredCredentialStatus.PENDING -> {
                // The versioned store accepts FAILED only with a reason; the poll is denied either way.
                current?.let {
                    deferredStore.update(
                        it.copy(status = DeferredCredentialStatus.FAILED, failureCode = DeferredCredentialFailureCode.CREDENTIAL_REQUEST_DENIED),
                    )
                }
                DeferredReExecution.Denied(credentialRequestDenied())
            }

            else -> DeferredReExecution.Denied(credentialRequestDenied())
        }
    }

    private fun storedResponse(entry: DeferredCredentialEntry): CredentialResponse? {
        val credentials = entry.credentialResponses?.takeIf { it.isNotEmpty() } ?: listOfNotNull(entry.credentialResponse)
        if (credentials.isEmpty()) return null
        return CredentialResponse(
            credentials = credentials.map { CredentialResponseItem(credential = it) },
            notificationId = entry.notificationId,
        )
    }

    private suspend fun fireHooks(
        session: IssuanceSession,
        tokenContext: ValidatedTokenContext,
        entry: DeferredCredentialEntry,
        issued: CredentialIssuanceOutcome.Issued,
        response: CredentialResponse,
        configId: String,
    ) {
        val tenantId = tenantIdProvider() ?: return
        dispatchPostIssuanceHooks(
            args =
                PostIssuanceHookArgs(
                    credentialResponse = response,
                    credentialConfigurationId = configId,
                    tenantId = tenantId,
                    issuedAt = clock.now(),
                    boundUsageToken = session.boundUsageToken,
                    preAuthCode = session.preAuthCode,
                    keyAttestations = entry.verifiedProofs.mapNotNull { it.keyAttestation },
                    walletInstanceAttestation = tokenContext.walletInstanceAttestation,
                    subject = session.subject ?: tokenContext.subject,
                    reservationId = issued.reservationId,
                ),
            discovery = hookRegistries.discovery,
            sessionCommands = hookRegistries.sessionCommands,
            propertyResolver = hookRegistries.propertyResolver,
            hookAllowList = session.postIssuanceHookAllowList,
        )
    }

    /**
     * Persist the produced credentials onto the entry as READY and return the credential response, or null when the
     * entry cannot be stored.
     *
     * The credentials are persisted as READY, not DELIVERED: this response already carries them to the caller, but
     * marking DELIVERED here would bypass the single canonical READY -> DELIVERED transition that fires when the wallet
     * polls again. A batch is stored in `credentialResponses`, which the READY delivery returns in full.
     */
    private suspend fun persistReady(
        entry: DeferredCredentialEntry,
        issued: CredentialIssuanceOutcome.Issued,
    ): CredentialResponse? {
        val credentials = issued.envelopes.map { it.credential }
        // As on the immediate path, the response that delivers the credentials carries a notification_id.
        val notificationId = issued.envelopes.firstNotNullOfOrNull { it.notificationId } ?: entry.notificationId ?: newNotificationId()
        val persisted =
            deferredStore.update(
                entry.copy(
                    status = DeferredCredentialStatus.READY,
                    credentialResponse = credentials.first(),
                    credentialResponses = credentials.takeIf { it.size > 1 },
                    notificationId = notificationId,
                ),
            )
        if (persisted.isErr) return null
        return CredentialResponse(
            credentials = credentials.map { CredentialResponseItem(credential = it) },
            notificationId = notificationId,
        )
    }

    private fun preIssuePhaseFields(
        configId: String,
        configuration: CredentialConfigurationSupported,
        tokenContext: ValidatedTokenContext,
        deferredTransactionId: String,
    ): Map<String, JsonElement> =
        listOfNotNull(
            "oid4vci.credentialConfigurationId" to JsonPrimitive(configId),
            "oid4vci.credentialFormat" to JsonPrimitive(configuration.format.toString()),
            "oid4vci.subject" to JsonPrimitive(tokenContext.subject),
            tokenContext.clientId?.let { "oid4vci.clientId" to JsonPrimitive(it) },
            "oid4vci.issuerIdentifier" to JsonPrimitive(issuerConfigProvider.issuerIdentifier),
            "oid4vci.deferredTransactionId" to JsonPrimitive(deferredTransactionId),
        ).toMap()

    private fun CredentialResponse.toPostIssuancePhaseFields(configId: String): Map<String, JsonElement> =
        buildMap {
            put("oid4vci.credentialConfigurationId", JsonPrimitive(configId))
            put("oid4vci.credentialCount", JsonPrimitive(credentials?.size ?: 0))
            notificationId?.let { put("oid4vci.notificationId", JsonPrimitive(it)) }
            transactionId?.let { put("oid4vci.transactionId", JsonPrimitive(it)) }
        }
}

/** The versioned deferred store's code for a lost compare-and-append or a refused transition. */
internal const val DEFERRED_STATE_CONFLICT = "DEFERRED_STATE_CONFLICT"

/** Persist the permanent result before returning it so later polls see the same diagnosis. */
internal suspend fun persistDeferredDesignFailure(
    store: DeferredCredentialStore,
    entry: DeferredCredentialEntry,
    code: DeferredCredentialFailureCode,
): IdkResult<CredentialResponse, IdkError> {
    val failed = entry.copy(status = DeferredCredentialStatus.FAILED, failureCode = code)
    store.update(failed).getOrElse { return Err(it) }
    return Err(requireNotNull(deferredFailureError(failed)))
}
