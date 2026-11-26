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
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.api.service.ServiceCommandRegistry
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.openid.oid4vci.common.model.Oid4vciErrors
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.config.CredentialClaimSource
import com.sphereon.openid.oid4vci.issuer.config.CredentialClaimSourceKind
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.hook.PostIssuanceHookArgs
import com.sphereon.openid.oid4vci.issuer.hook.PostIssuanceHookResult
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.hook.SigningClaimOutcome
import com.sphereon.openid.oid4vci.issuer.command.MintDeferralScopedTokenCommand
import com.sphereon.openid.oid4vci.issuer.command.MintDeferralScopedTokenArgs
import com.sphereon.openid.oid4vci.issuer.command.MintDeferralScopedTokenResult
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleResult
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciLifecycleFieldKeys
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedKeyAttestation
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedProof
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus
import com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.statuslist.StatusListBinding
import com.sphereon.statuslist.StatusListSpec
import dev.zacsweers.metro.Provider
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

class DeferredIssuanceHolderBindingTest {
    private val configId = HandleCredentialRequestHarness.CONFIG_ID

    private fun holderKey(name: String): JsonElement =
        JsonObject(mapOf("kty" to JsonPrimitive("EC"), "crv" to JsonPrimitive("P-256"), "x" to JsonPrimitive(name), "y" to JsonPrimitive("y-coordinate")))

    private fun proof(name: String) =
        VerifiedProof(
            holderBindingKey = holderKey(name),
            holderIdentifier = "did:example:$name",
            keyId = "kid-$name",
            keyAttestation = VerifiedKeyAttestation(evidenceId = "evidence-$name"),
        )

    private fun entry(harness: HandleCredentialRequestHarness, proofs: List<VerifiedProof>) =
        DeferredCredentialEntry(
            transactionId = "tx-1",
            issuanceSessionId = harness.sessionId,
            instanceId = harness.session.instanceId,
            credentialConfigurationId = configId,
            status = DeferredCredentialStatus.PENDING,
            verifiedProofs = proofs,
            designSelection = IssuanceDesignSelection.NoDesign,
            createdAt = 1,
            expiresAt = Long.MAX_VALUE / 4,
        )

    private fun token(harness: HandleCredentialRequestHarness, upstreamIssuer: String? = null) =
        ValidatedTokenContext(
            subject = "holder-subject",
            clientId = "wallet",
            scope = "credential",
            credentialConfigurationIds = listOf(configId),
            authorizationServerId = "as",
            authorizationServerIssuer = "https://as.example",
            issuerState = harness.sessionId,
            upstreamIssuer = upstreamIssuer,
            upstreamSubject = upstreamIssuer?.let { "upstream-subject" },
        )

    /** An unbound session with a pipeline, so the poll reaches the signing step. */
    private suspend fun unboundHarness(): HandleCredentialRequestHarness = harnessFor(bound = false)

    /** A session bound to a usage token, with a pipeline. */
    private suspend fun boundHarness(): HandleCredentialRequestHarness = harnessFor(bound = true)

    private suspend fun harnessFor(bound: Boolean): HandleCredentialRequestHarness {
        val harness = HandleCredentialRequestHarness(lifecycleHook = ScriptedLifecycleHook(), bound = bound)
        harness.start()
        return harness
    }

    private suspend fun harnessWith(
        completeness: Oid4vciCompletenessLifecycleResult,
        sessionExpiresAt: Long = Long.MAX_VALUE / 4,
        sessionStatus: IssuanceSessionStatus = IssuanceSessionStatus.TOKEN_REQUESTED,
        mint: MintDeferralScopedTokenCommand? = null,
    ): HandleCredentialRequestHarness {
        val harness =
            HandleCredentialRequestHarness(
                lifecycleHook = ScriptedLifecycleHook(completeness = completeness),
                sessionStatus = sessionStatus,
                sessionExpiresAt = sessionExpiresAt,
                mint = mint,
            )
        harness.start()
        return harness
    }

    private fun executor(
        harness: HandleCredentialRequestHarness,
        config: Oid4vciIssuerConfigProvider = harness.config,
        registries: PostIssuanceHookRegistries = PostIssuanceHookRegistries(null, null, null),
    ): DeferredPipelineReExecutor {
        val hook = requireNotNull(harness.lifecycleHook)
        val reservation = Provider<PreSigningReservation> { harness.reservation }
        return DeferredPipelineReExecutor(
            deferredStore = harness.deferred,
            sessionStore = harness.sessions,
            attributeContributor = harness.noContribution,
            lifecycleHook = hook,
            issuerConfigProvider = config,
            issuanceStep =
                CredentialIssuanceStep(
                    issuerConfigProvider = config,
                    formatHandlers = setOf(harness.handler),
                    credentialDesignService = null,
                    issuanceDesignVersionSelector = null,
                    federationEntityResolver = null,
                    lifecycleHook = hook,
                    preSigningReservation = reservation,
                    recipientIdentifierClaims = harness.recipientIdentifierClaims,
                    tenantIdProvider = { "tenant-1" },
                    businessModeProvider = { "ordinary" },
                ),
            preSigningReservation = reservation,
            hookRegistries = registries,
            tenantIdProvider = { "tenant-1" },
            clock = Clock.System,
        )
    }

    private class CapturingMint : MintDeferralScopedTokenCommand {
        val received = mutableListOf<MintDeferralScopedTokenArgs>()
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<MintDeferralScopedTokenArgs> = typeToken()
        override val outputTypeToken: TypeToken<MintDeferralScopedTokenResult> = typeToken()

        override suspend fun supports(args: Any): Boolean = args is MintDeferralScopedTokenArgs

        override suspend fun execute(args: MintDeferralScopedTokenArgs): IdkResult<MintDeferralScopedTokenResult, IdkError> {
            received += args
            return Ok(MintDeferralScopedTokenResult(accessToken = "minted", expiresInSeconds = args.ttlSeconds))
        }
    }

    private class CapturingHook : ServiceCommand<PostIssuanceHookArgs, PostIssuanceHookResult, IdkError> {
        val received = mutableListOf<PostIssuanceHookArgs>()
        override val commandId: String = "hook.post-issuance.capture"
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<PostIssuanceHookArgs> = typeToken()
        override val outputTypeToken: TypeToken<PostIssuanceHookResult> = typeToken()

        override suspend fun supports(args: Any): Boolean = args is PostIssuanceHookArgs

        override suspend fun execute(args: PostIssuanceHookArgs): IdkResult<PostIssuanceHookResult, IdkError> {
            received += args
            return Ok(PostIssuanceHookResult(handled = true))
        }
    }

    private fun registriesFor(hook: CapturingHook) =
        PostIssuanceHookRegistries(
            discovery =
                object : ServiceCommandRegistry {
                    override fun has(commandId: String): Boolean = commandId == hook.commandId

                    override fun listCommandIds(): List<String> = listOf(hook.commandId)
                },
            sessionCommands =
                object : SessionScopedCommandRegistry {
                    override fun get(commandId: String): ServiceCommand<*, *, *>? = hook.takeIf { it.commandId == commandId }

                    override fun listCommandIds(): List<String> = listOf(hook.commandId)
                },
            propertyResolver = null,
        )

    @Test
    fun aPolledCredentialIsSignedForTheKeyOfTheFirstRequest() = runTest {
        val harness = unboundHarness()
        val stored = proof("first")

        val result = executor(harness).attempt(entry(harness, listOf(stored)), token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        val context = harness.handler.contexts.single()
        assertEquals(stored.holderBindingKey, context.holderBindingKey)
        assertEquals(stored.holderIdentifier, context.holderIdentifier)
        assertEquals(stored.keyId, context.holderKeyId)
        assertEquals(stored.keyAttestation, context.keyAttestation)
    }

    @Test
    fun aPolledBatchIssuesOneCredentialPerStoredProof() = runTest {
        val harness = unboundHarness()
        val proofs = listOf(proof("one"), proof("two"))

        val result = executor(harness).attempt(entry(harness, proofs), token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        assertEquals(proofs.map { it.holderBindingKey }.toSet(), harness.handler.contexts.map { it.holderBindingKey }.toSet())
        assertEquals(2, harness.handler.contexts.size)
        assertEquals(2, result.response.credentials?.size)
        // The signing boundary is claimed before the handler runs, then the credentials are stored.
        assertEquals(
            listOf(DeferredCredentialStatus.ISSUING, DeferredCredentialStatus.READY),
            harness.deferred.updated.map { it.status },
        )
        val stored = harness.deferred.updated.last()
        assertEquals(2, stored.credentialResponses?.size)
    }

    @Test
    fun aPolledCredentialCarriesTheStatusListBinding() = runTest {
        val harness = unboundHarness()
        val binding = StatusListBinding(statusListCorrelationId = "list-1", spec = StatusListSpec.TOKEN_STATUS_LIST)
        val config =
            object : Oid4vciIssuerConfigProvider by harness.config {
                override suspend fun statusListBindingForIssuance(credentialConfigId: String): IdkResult<StatusListBinding?, IdkError> = Ok(binding)
            }

        val result = executor(harness, config).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        assertEquals(binding, harness.handler.contexts.single().statusListBinding)
    }

    @Test
    fun aPolledCredentialWithoutAnExpiryIsIssued() = runTest {
        val harness = unboundHarness()

        val result = executor(harness).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertIs<DeferredReExecution.Issued>(result, "a configuration without expiration-in-days is not a reason to stay pending")
        assertNull(harness.handler.contexts.single().expirationInDays)
    }

    @Test
    fun aPolledCredentialIncludesConfiguredClaimSources() = runTest {
        val harness = unboundHarness()
        val config =
            object : Oid4vciIssuerConfigProvider by harness.config {
                override fun credentialClaimSources(credentialConfigurationId: String): IdkResult<Map<String, CredentialClaimSource>, IdkError> =
                    Ok(mapOf("login_issuer" to CredentialClaimSource(CredentialClaimSourceKind.FEDERATION_ISSUER)))
            }

        val result = executor(harness, config).attempt(entry(harness, listOf(proof("first"))), token(harness, upstreamIssuer = "https://idp.example"))

        assertIs<DeferredReExecution.Issued>(result)
        assertEquals(JsonPrimitive("https://idp.example"), harness.handler.contexts.single().attributes["login_issuer"])
    }

    @Test
    fun aDeferredConfigurationWithoutProofsSignsUnbound() = runTest {
        val harness = unboundHarness()

        val result = executor(harness).attempt(entry(harness, emptyList()), token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        val context = harness.handler.contexts.single()
        assertNull(context.holderBindingKey)
        assertNull(context.holderKeyId)
    }

    @Test
    fun aSigningFailureOnPollStaysPending() = runTest {
        val harness = unboundHarness()
        harness.handler.answers = listOf { Err(IdkError.INVALID_STATE(message = "signer unavailable")) }

        val result = executor(harness).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertEquals(DeferredReExecution.StillPending, result)
        // The signing boundary was claimed, so the outcome is indeterminate: the entry stays ISSUING and is not retried.
        assertEquals(listOf(DeferredCredentialStatus.ISSUING), harness.deferred.updated.map { it.status })
    }

    @Test
    fun aPollOnABoundSessionClaimsSignsForTheStoredKeyAndReports() = runTest {
        val harness = boundHarness()
        val stored = proof("first")
        val hook = CapturingHook()
        // The identity the first request reserved under, computed the way that request computes it.
        val firstRequestId =
            claimBeforeSigning(harness.boundToken, harness.sessionId, listOf(stored.holderBindingKey), { harness.principal }, ScriptedPreSigningReservation()).getOrElse { error(it) }

        val result = executor(harness, registries = registriesFor(hook)).attempt(entry(harness, listOf(stored)), token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        assertEquals(listOf(harness.boundToken to firstRequestId), harness.reservation.claimCalls, "the poll claims the identity of the first request")
        assertTrue(harness.reservation.reserveCalls.isEmpty(), "the reservation exists; the claim is the only call")
        assertTrue(harness.reservation.releaseCalls.isEmpty(), "a stored credential keeps its claim")
        assertEquals(stored.holderBindingKey, harness.handler.contexts.single().holderBindingKey)
        val reported = hook.received.single()
        assertEquals(harness.boundToken, reported.boundUsageToken)
        assertEquals(firstRequestId, reported.reservationId)
        assertEquals(listOf(stored.keyAttestation), reported.keyAttestations)
    }

    @Test
    fun aPollOnAnUnboundSessionFiresPostIssuanceHooks() = runTest {
        val harness = unboundHarness()
        val hook = CapturingHook()

        val result = executor(harness, registries = registriesFor(hook)).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        val reported = hook.received.single()
        assertNull(reported.boundUsageToken)
        assertNull(reported.reservationId)
        assertEquals("tenant-1", reported.tenantId)
        assertTrue(harness.reservation.claimCalls.isEmpty(), "an unbound session has no claim")
    }

    @Test
    fun aRefusedClaimAtPollDeniesTheTransaction() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.REFUSED
        val pending = entry(harness, listOf(proof("first"))).also { harness.deferred.seed(it) }

        val result = executor(harness).attempt(pending, token(harness))

        assertIs<DeferredReExecution.Denied>(result)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, result.error.code)
        assertEquals(0, harness.handler.issueCalls, "nothing is signed")
        assertEquals(DeferredCredentialStatus.FAILED, harness.deferred.updated.single().status)
        assertTrue(harness.boundToken !in result.error.toString(), "the refusal must not echo the usage token")
    }

    @Test
    fun aClaimInProgressAtPollStaysPending() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.IN_PROGRESS

        val result = executor(harness).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertEquals(DeferredReExecution.StillPending, result)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun anUnavailableClaimAtPollStaysPending() = runTest {
        val harness = boundHarness()
        harness.reservation.claimError = IdkError.INVALID_STATE(message = "reservation service unavailable")

        val result = executor(harness).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertEquals(DeferredReExecution.StillPending, result, "an undecided claim is retried, never denied")
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aSigningFailureAtPollGivesTheClaimBack() = runTest {
        val harness = boundHarness()
        harness.handler.answers = listOf { Err(IdkError.INVALID_STATE(message = "signer unavailable")) }

        val result = executor(harness).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertEquals(DeferredReExecution.StillPending, result)
        assertEquals(1, harness.reservation.claimCalls.size)
        assertEquals(1, harness.reservation.releaseCalls.size, "nothing was stored, so the next poll may sign")
    }

    @Test
    fun aRefusedClaimAfterAnotherPollIssuedDeliversTheStoredCredential() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.REFUSED
        val stale = entry(harness, listOf(proof("first")))
        harness.deferred.seed(stale.copy(status = DeferredCredentialStatus.READY, credentialResponse = JsonPrimitive("stored-credential")))

        val result = executor(harness).attempt(stale, token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        assertEquals(JsonPrimitive("stored-credential"), result.response.credentials?.single()?.credential)
        assertTrue(harness.deferred.updated.isEmpty(), "the entry the other poll wrote is not overwritten")
        assertEquals(0, harness.handler.issueCalls)
    }

    @Test
    fun aFailedEntryIsDeniedAndAnExpiredOneIsAnInvalidTransaction() = runTest {
        val harness = boundHarness()
        val failed = entry(harness, listOf(proof("first"))).copy(status = DeferredCredentialStatus.FAILED)
        harness.deferred.seed(failed)

        val denied = harness.poll(failed.transactionId)

        assertTrue(denied.isErr)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, denied.error.code)

        harness.deferred.seed(failed.copy(status = DeferredCredentialStatus.EXPIRED))
        val expired = harness.poll(failed.transactionId)

        assertTrue(expired.isErr)
        assertEquals("invalid_transaction_id", expired.error.message.defaultMessage)
    }

    @Test
    fun aPendingEntryPastItsExpiryIsAnInvalidTransaction() = runTest {
        val harness = boundHarness()
        val pending = entry(harness, listOf(proof("first"))).copy(expiresAt = 2)
        harness.deferred.seed(pending)

        val result = harness.poll(pending.transactionId)

        assertTrue(result.isErr)
        assertEquals("invalid_transaction_id", result.error.message.defaultMessage)
        // The versioned store expires the entry by its TTL; nothing is appended after the deadline.
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aStoreFailureWhenPersistingTheCredentialGivesTheClaimBack() = runTest {
        val harness = boundHarness()
        harness.deferred.failUpdates = true

        val result = executor(harness).attempt(entry(harness, listOf(proof("first"))), token(harness))

        assertEquals(DeferredReExecution.StillPending, result)
        assertEquals(1, harness.reservation.releaseCalls.size, "no credential was stored, so the next poll may sign")
    }

    @Test
    fun aCancelledPollGivesTheClaimBackEvenWhenReleaseSuspends() = runTest {
        val harness = boundHarness()
        harness.reservation.yieldOnRelease = true
        val signing = CompletableDeferred<Unit>()
        harness.handler.onIssue = {
            signing.complete(Unit)
            awaitCancellation()
        }
        val polling = executor(harness)

        val job = launch { polling.attempt(entry(harness, listOf(proof("first"))), token(harness)) }
        signing.await()
        job.cancelAndJoin()

        assertEquals(1, harness.reservation.releaseCalls.size, "the wallet disconnected mid-signing, so the claim is given back")
    }

    @Test
    fun aRefusedClaimOnADeliveredEntryAnswersInvalidTransactionAndWritesNothing() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.REFUSED
        val stale = entry(harness, listOf(proof("first")))
        harness.deferred.seed(stale.copy(status = DeferredCredentialStatus.DELIVERED))

        val result = executor(harness).attempt(stale, token(harness))

        assertIs<DeferredReExecution.Denied>(result)
        assertEquals("invalid_transaction_id", result.error.message.defaultMessage)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aRefusedClaimOnAnExpiredEntryAnswersInvalidTransactionAndWritesNothing() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.REFUSED
        val stale = entry(harness, listOf(proof("first")))
        harness.deferred.seed(stale.copy(status = DeferredCredentialStatus.EXPIRED))

        val result = executor(harness).attempt(stale, token(harness))

        assertIs<DeferredReExecution.Denied>(result)
        assertEquals("invalid_transaction_id", result.error.message.defaultMessage)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aNotificationLivesUntilTheSessionExpiresOnAnImmediateRequest() = runTest {
        val harness =
            HandleCredentialRequestHarness(
                lifecycleHook = ScriptedLifecycleHook(),
                bound = false,
                sessionExpiresAt = Clock.System.now().epochSeconds + 1.hours.inWholeSeconds,
            )
        harness.start()
        harness.handler.answers =
            listOf { Ok(CredentialEnvelope(credential = JsonPrimitive("issued"), format = "dc+sd-jwt", notificationId = "notification-1")) }

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is issued: ${result.errorOrNull()?.code}")
        val ttl = harness.notificationTtls.single()
        assertTrue(ttl in 3_590L..3_600L, "one hour remains on the session, got $ttl seconds")
    }

    /**
     * OID4VCI 1.0 Section 11: the advertised notification endpoint is usable only with a notification_id from the
     * credential response, so a response delivers one even when the format handler supplies none.
     */
    @Test
    fun aCredentialResponseCarriesANotificationIdTheFormatHandlerDidNotSupply() = runTest {
        val harness =
            HandleCredentialRequestHarness(
                lifecycleHook = ScriptedLifecycleHook(),
                bound = false,
                sessionExpiresAt = Clock.System.now().epochSeconds + 1.hours.inWholeSeconds,
            )
        harness.start()
        harness.handler.answers = listOf { Ok(CredentialEnvelope(credential = JsonPrimitive("issued"), format = "dc+sd-jwt")) }

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is issued: ${result.errorOrNull()?.code}")
        assertTrue(!result.value.notificationId.isNullOrBlank(), "the response carries a notification_id")
        assertEquals(1, harness.notificationTtls.size, "the notification_id is registered before the response leaves")
    }

    @Test
    fun aNotificationLivesUntilTheSessionExpiresOnAPoll() = runTest {
        val harness =
            HandleCredentialRequestHarness(
                lifecycleHook = ScriptedLifecycleHook(),
                sessionExpiresAt = Clock.System.now().epochSeconds + 1.hours.inWholeSeconds,
            )
        harness.start()
        val ready =
            entry(harness, listOf(proof("first"))).copy(
                status = DeferredCredentialStatus.READY,
                credentialResponse = JsonPrimitive("stored-credential"),
                notificationId = "notification-1",
            )
        harness.deferred.seed(ready)

        val result = harness.poll(ready.transactionId)

        assertTrue(result.isOk, "the stored credential is delivered: ${result.errorOrNull()?.code}")
        val ttl = harness.notificationTtls.single()
        assertTrue(ttl in 3_590L..3_600L, "one hour remains on the session, got $ttl seconds")
    }

    @Test
    fun aRefusedClaimOnAVanishedEntryAnswersInvalidTransactionAndWritesNothing() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.REFUSED
        val stale = entry(harness, listOf(proof("first")))

        val result = executor(harness).attempt(stale, token(harness))

        assertIs<DeferredReExecution.Denied>(result)
        assertEquals("invalid_transaction_id", result.error.message.defaultMessage)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aRefusedClaimOnAFailedEntryIsDeniedAndWritesNothing() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.REFUSED
        val stale = entry(harness, listOf(proof("first")))
        harness.deferred.seed(stale.copy(status = DeferredCredentialStatus.FAILED))

        val result = executor(harness).attempt(stale, token(harness))

        assertIs<DeferredReExecution.Denied>(result)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, result.error.code)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aRejectedApprovalAtTheRequestIsDenied() = runTest {
        // The session is already past the credential-request step, so the only possible writes are the gate's own.
        val harness =
            harnessWith(
                Oid4vciCompletenessLifecycleResult(shouldDefer = true, awaitingApproval = true, approvalRejected = true),
                sessionStatus = IssuanceSessionStatus.CREDENTIAL_REQUESTED,
            )

        val result = harness.request("holder-a")

        assertTrue(result.isErr)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, result.error.code)
        assertTrue(harness.reservation.reserveCalls.isEmpty(), "a rejected request does not use up the invitation")
        assertTrue(harness.reservation.claimCalls.isEmpty())
        assertTrue(harness.deferred.created.isEmpty(), "no transaction is created")
        assertTrue(harness.sessions.updated.isEmpty(), "nothing is written")
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.boundToken !in result.error.toString(), "the refusal must not echo the usage token")
    }

    @Test
    fun aRejectedApprovalAtPollDeniesTheTransaction() = runTest {
        // A rejected session also reports that it awaits approval and should defer; the rejection decides.
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true, awaitingApproval = true, approvalRejected = true))
        val pending = entry(harness, listOf(proof("first"))).also { harness.deferred.seed(it) }

        val result = executor(harness).attempt(pending, token(harness))

        assertIs<DeferredReExecution.Denied>(result)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, result.error.code)
        assertEquals(0, harness.handler.issueCalls, "nothing is signed")
        assertTrue(harness.reservation.claimCalls.isEmpty())
        assertEquals(DeferredCredentialStatus.FAILED, harness.deferred.updated.single().status)
    }

    @Test
    fun aRejectedApprovalAtPollStillDeliversACredentialAnotherPollStored() = runTest {
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(approvalRejected = true))
        val stale = entry(harness, listOf(proof("first")))
        harness.deferred.seed(stale.copy(status = DeferredCredentialStatus.READY, credentialResponse = JsonPrimitive("stored-credential")))

        val result = executor(harness).attempt(stale, token(harness))

        assertIs<DeferredReExecution.Issued>(result)
        assertEquals(JsonPrimitive("stored-credential"), result.response.credentials?.single()?.credential)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun theEntryLivesAsLongAsTheDeferralPolicy() = runTest {
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true, maxDeferralSeconds = 7.days.inWholeSeconds))

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        val created = harness.deferred.created.single()
        assertEquals(7.days.inWholeMilliseconds, created.expiresAt - created.createdAt)
    }

    @Test
    fun withoutAPolicyTheEntryKeepsOneHour() = runTest {
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true))

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        val created = harness.deferred.created.single()
        assertEquals(1.hours.inWholeMilliseconds, created.expiresAt - created.createdAt)
    }

    @Test
    fun theSessionOutlivesTheDeferral() = runTest {
        val offerExpiresAt = Clock.System.now().epochSeconds + 10.minutes.inWholeSeconds
        val harness =
            harnessWith(
                Oid4vciCompletenessLifecycleResult(shouldDefer = true, maxDeferralSeconds = 7.days.inWholeSeconds),
                sessionExpiresAt = offerExpiresAt,
            )

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        val entryExpiresAtSeconds = harness.deferred.created.single().expiresAt / 1000
        val last = harness.sessions.updated.last()
        assertEquals(IssuanceSessionStatus.DEFERRED, last.status, "the last session write keeps the status")
        assertTrue(last.expiresAt >= entryExpiresAtSeconds, "the session lasts at least as long as the entry")
        assertTrue(last.expiresAt > offerExpiresAt)
    }

    @Test
    fun aSessionIsNeverShortenedByADeferral() = runTest {
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true, maxDeferralSeconds = 60))

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        assertEquals(harness.session.expiresAt, harness.sessions.updated.last().expiresAt)
        val created = harness.deferred.created.single()
        assertEquals(60_000L, created.expiresAt - created.createdAt)
    }

    @Test
    fun aHandlerDeferralOnAShortSessionKeepsTheRequestStatus() = runTest {
        val offerExpiresAt = Clock.System.now().epochSeconds + 10.minutes.inWholeSeconds
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(), sessionExpiresAt = offerExpiresAt)
        harness.handler.answers = listOf { Ok(CredentialEnvelope(credential = JsonPrimitive("pending"), format = "dc+sd-jwt", deferred = true)) }

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the handler deferred: ${result.errorOrNull()?.code}")
        val entry = harness.deferred.created.single()
        assertEquals(1.hours.inWholeMilliseconds, entry.expiresAt - entry.createdAt)
        val last = harness.sessions.updated.last()
        assertEquals(IssuanceSessionStatus.CREDENTIAL_REQUESTED, last.status, "the extension must not write the earlier status back")
        assertTrue(last.expiresAt >= entry.expiresAt / 1000)
    }

    @Test
    fun theDeferralTokenOutlivesTheEntry() = runTest {
        val mint = CapturingMint()
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true, maxDeferralSeconds = 30.days.inWholeSeconds), mint = mint)

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        assertEquals(30.days.inWholeSeconds, mint.received.single().ttlSeconds, "a longer entry lifetime raises the configured floor")
        assertEquals(JsonPrimitive("minted"), result.value.additionalParameters.get("deferral_access_token"))
    }

    @Test
    fun theDeferralTokenKeepsTheConfiguredLifetimeWhenTheEntryIsShorter() = runTest {
        val mint = CapturingMint()
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true, maxDeferralSeconds = 1.hours.inWholeSeconds), mint = mint)

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        assertEquals(7.days.inWholeSeconds, mint.received.single().ttlSeconds)
    }

    @Test
    fun aCompletenessDeferralAwaitsReleaseAndLinksTheCorrelation() = runTest {
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true))

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the request is deferred: ${result.errorOrNull()?.code}")
        val created = harness.deferred.created.single()
        assertTrue(created.awaitsRelease, "a deferral that waits for an approval or signal awaits its release")
        assertNull(created.releasedAt)
        assertEquals(listOf("correlation-1" to created.transactionId), harness.deferred.links.map { it.first to it.second })
        assertEquals(created.expiresAt, harness.deferred.links.single().third)
        assertEquals(listOf(created.transactionId), harness.deferred.transactionIdsFor("correlation-1").getOrThrow())
    }

    @Test
    fun aHandlerDeferralKeepsThePollAndLinksNothing() = runTest {
        val harness = HandleCredentialRequestHarness(lifecycleHook = ScriptedLifecycleHook())
        harness.start()
        harness.handler.answers = listOf { Ok(CredentialEnvelope(credential = JsonPrimitive("pending"), format = "dc+sd-jwt", deferred = true)) }

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the handler deferred: ${result.errorOrNull()?.code}")
        assertEquals(false, harness.deferred.created.single().awaitsRelease, "no signal decides a handler deferral")
        assertTrue(harness.deferred.links.isEmpty())
    }

    @Test
    fun aDeferralWithoutACorrelationIdLinksNothing() = runTest {
        val harness = HandleCredentialRequestHarness()
        harness.start()
        harness.handler.answers = listOf { Ok(CredentialEnvelope(credential = JsonPrimitive("pending"), format = "dc+sd-jwt", deferred = true)) }

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the handler deferred: ${result.errorOrNull()?.code}")
        assertTrue(harness.deferred.links.isEmpty(), "a session without a correlation links nothing")
    }

    @Test
    fun aFailedLinkFailsTheDeferral() = runTest {
        val harness = harnessWith(Oid4vciCompletenessLifecycleResult(shouldDefer = true))
        harness.deferred.failLinks = true

        val result = harness.request("holder-a")

        assertTrue(result.isErr, "an unlinked entry could never be released, so the deferral fails")
    }

    private fun hookOf(harness: HandleCredentialRequestHarness): ScriptedLifecycleHook = harness.lifecycleHook as ScriptedLifecycleHook

    /** A stored entry that awaits its release, linked so a signal finds it; [releasedAt] set means the signal came. */
    private fun awaiting(
        harness: HandleCredentialRequestHarness,
        releasedAt: Long? = null,
        proofs: List<VerifiedProof> = listOf(proof("first")),
    ) = harness.defer(entry(harness, proofs).copy(awaitsRelease = true, releasedAt = releasedAt))

    @Test
    fun aWalletCallOnAnUnreleasedEntryNeverSignsOrRunsThePipeline() = runTest {
        val harness = boundHarness()
        val pending = awaiting(harness)

        val result = harness.poll(pending.transactionId)

        assertTrue(result.isOk, "a pending entry answers with the transaction: ${result.errorOrNull()?.code}")
        assertEquals(pending.transactionId, result.value.transactionId)
        assertEquals(pending.retryAfterSeconds, result.value.interval)
        assertTrue(hookOf(harness).phases.isEmpty(), "no pipeline phase runs for an unreleased entry")
        assertEquals(0, hookOf(harness).completenessReads)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.reservation.claimCalls.isEmpty())
        assertTrue(harness.deferred.updated.isEmpty(), "nothing is written")
    }

    @Test
    fun aPollOfAnEntryThatDoesNotAwaitReleaseRunsThePipelineAndSigns() = runTest {
        val harness = unboundHarness()
        val pending = harness.defer(entry(harness, listOf(proof("first"))))

        val result = harness.poll(pending.transactionId)

        assertTrue(result.isOk, "the poll signs: ${result.errorOrNull()?.code}")
        assertEquals(1, result.value.credentials?.size)
        assertEquals(1, harness.handler.issueCalls)
    }

    @Test
    fun aWalletCallAfterTheReadySignalSignsForTheStoredKey() = runTest {
        val harness = unboundHarness()
        val stored = proof("first")
        val pending = awaiting(harness, proofs = listOf(stored))

        assertTrue(harness.signal.credentialReady(HandleCredentialRequestHarness.CORRELATION_ID).isOk)
        val released = harness.deferred.updated.single()
        assertEquals(DeferredCredentialStatus.PENDING, released.status, "a release keeps the entry PENDING")
        assertTrue(released.releasedAt != null, "the signal sets the release time")
        assertNull(released.credentialResponse, "the signal signs nothing")
        assertEquals(0, harness.handler.issueCalls)

        val result = harness.poll(pending.transactionId)

        assertTrue(result.isOk, "the wallet call signs: ${result.errorOrNull()?.code}")
        assertEquals(1, result.value.credentials?.size)
        val context = harness.handler.contexts.single()
        assertEquals(stored.holderBindingKey, context.holderBindingKey)
        assertEquals(harness.tokenContext.subject, context.subject)
        assertEquals(
            listOf(
                DeferredCredentialStatus.PENDING,
                DeferredCredentialStatus.ISSUING,
                DeferredCredentialStatus.READY,
                DeferredCredentialStatus.DELIVERED,
            ),
            harness.deferred.updated.map { it.status },
        )
        assertEquals(JsonPrimitive("signed"), harness.deferred.updated.first { it.status == DeferredCredentialStatus.READY }.credentialResponse)
    }

    @Test
    fun aReadySignalLeavesAnEntryThatDoesNotAwaitReleaseAlone() = runTest {
        val harness = unboundHarness()
        harness.defer(entry(harness, listOf(proof("first"))))

        assertTrue(harness.signal.credentialReady(HandleCredentialRequestHarness.CORRELATION_ID).isOk)

        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aDenialSignalFailsAnUnreleasedEntryAndThePollIsDenied() = runTest {
        val harness = unboundHarness()
        val pending = awaiting(harness)

        assertTrue(harness.signal.credentialDenied(HandleCredentialRequestHarness.CORRELATION_ID).isOk)
        assertEquals(DeferredCredentialStatus.FAILED, harness.deferred.updated.single().status)

        val result = harness.poll(pending.transactionId)

        assertTrue(result.isErr)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, result.error.code)
        assertEquals(0, harness.handler.issueCalls)
        val failed = hookOf(harness).phaseArgs.single { it.phase == Oid4vciIssuancePhase.FAILED }
        val failure = assertIs<JsonObject>(failed.fields[Oid4vciLifecycleFieldKeys.FAILURE])
        assertEquals(JsonPrimitive("deferred"), failure["endpoint"])
        assertEquals(JsonPrimitive(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED), failure["error"])
        assertEquals(harness.sessionId, failed.protocolSessionId)
        assertEquals(configId, failed.credentialConfigurationId)
    }

    @Test
    fun aReleasedEntryTheVerdictHoldsBackAnswersDeferredAndSignsNothing() = runTest {
        val harness = unboundHarness()
        hookOf(harness).completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true, awaitingApproval = true)
        val released = awaiting(harness, releasedAt = 1)

        val result = harness.poll(released.transactionId)

        assertTrue(result.isOk)
        assertEquals(released.transactionId, result.value.transactionId)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun anUnreleasedEntryPastItsExpiryIsAnInvalidTransaction() = runTest {
        val harness = unboundHarness()
        val pending = harness.defer(entry(harness, listOf(proof("first"))).copy(awaitsRelease = true, expiresAt = 2))

        val result = harness.poll(pending.transactionId)

        assertTrue(result.isErr)
        assertEquals("invalid_transaction_id", result.error.message.defaultMessage)
        assertTrue(harness.deferred.updated.isEmpty(), "the store expires the entry by its TTL")
        assertEquals(0, harness.handler.issueCalls)
    }

    @Test
    fun aSigningFailureOnAReleasedEntryLeavesItIssuingAndIsNeverRetried() = runTest {
        val harness = unboundHarness()
        harness.handler.answers =
            listOf(
                { Err(IdkError.INVALID_STATE(message = "signer unavailable")) },
                { Ok(CredentialEnvelope(credential = JsonPrimitive("signed"), format = "dc+sd-jwt")) },
            )
        val released = awaiting(harness, releasedAt = 1)

        val first = harness.poll(released.transactionId)

        assertTrue(first.isOk)
        assertEquals(released.transactionId, first.value.transactionId, "the wallet gets the deferred response")
        assertNull(first.value.credentials)
        assertEquals(listOf(DeferredCredentialStatus.ISSUING), harness.deferred.updated.map { it.status })

        val second = harness.poll(released.transactionId)

        assertTrue(second.isOk)
        assertNull(second.value.credentials, "an indeterminate signing is not repeated")
        assertEquals(1, harness.handler.issueCalls)
    }

    @Test
    fun aReadyEntryWithAStoredCredentialDeliversWithoutSigning() = runTest {
        val harness = unboundHarness()
        val ready =
            entry(harness, listOf(proof("first"))).copy(
                status = DeferredCredentialStatus.READY,
                credentialResponse = JsonPrimitive("stored-credential"),
                awaitsRelease = true,
                releasedAt = 1,
            )
        harness.defer(ready)

        val result = harness.poll(ready.transactionId)

        assertTrue(result.isOk)
        assertEquals(JsonPrimitive("stored-credential"), result.value.credentials?.single()?.credential)
        assertEquals(0, harness.handler.issueCalls)
        assertTrue(hookOf(harness).phases.isEmpty(), "delivery runs no pipeline phase")
        assertEquals(DeferredCredentialStatus.DELIVERED, harness.deferred.updated.single().status)
    }

    @Test
    fun aRefusedClaimOnAReleasedEntryIsDenied() = runTest {
        val harness = boundHarness()
        harness.reservation.forcedOutcome = SigningClaimOutcome.REFUSED
        val released = awaiting(harness, releasedAt = 1)

        val result = harness.poll(released.transactionId)

        assertTrue(result.isErr)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, result.error.code)
        assertEquals(0, harness.handler.issueCalls)
        assertEquals(DeferredCredentialStatus.FAILED, harness.deferred.updated.single().status)
    }

    @Test
    fun aRejectedVerdictOnAReleasedEntryIsDenied() = runTest {
        val harness = unboundHarness()
        hookOf(harness).completeness = Oid4vciCompletenessLifecycleResult(shouldDefer = true, awaitingApproval = true, approvalRejected = true)
        val released = awaiting(harness, releasedAt = 1)

        val result = harness.poll(released.transactionId)

        assertTrue(result.isErr)
        assertEquals(Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, result.error.code)
        assertEquals(0, harness.handler.issueCalls)
        assertEquals(DeferredCredentialStatus.FAILED, harness.deferred.updated.single().status)
    }

    /** A harness whose first request defers on completeness, and whose re-read after the link answers [recheck]. */
    private suspend fun deferredOnCompleteness(recheck: IdkResult<Oid4vciCompletenessLifecycleResult, IdkError>): HandleCredentialRequestHarness {
        val harness = HandleCredentialRequestHarness(lifecycleHook = ScriptedLifecycleHook())
        harness.start()
        hookOf(harness).completenessScript += Ok(Oid4vciCompletenessLifecycleResult(shouldDefer = true, awaitingApproval = true))
        hookOf(harness).completenessScript += recheck
        return harness
    }

    @Test
    fun aSignalThatBeatsTheEntryIsPickedUpByTheRecheck() = runTest {
        val harness = deferredOnCompleteness(Ok(Oid4vciCompletenessLifecycleResult()))

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the wallet still gets its 202: ${result.errorOrNull()?.code}")
        val created = harness.deferred.created.single()
        assertEquals(created.transactionId, result.value.transactionId)
        assertNull(result.value.credentials)
        val stored = harness.deferred.get(created.transactionId).getOrThrow()
        assertEquals(DeferredCredentialStatus.PENDING, stored?.status)
        assertTrue(stored?.releasedAt != null, "the replayed signal released the entry")
        assertNull(stored?.credentialResponse)
    }

    @Test
    fun aRejectionThatBeatsTheEntryMarksItFailed() = runTest {
        val harness = deferredOnCompleteness(Ok(Oid4vciCompletenessLifecycleResult(shouldDefer = true, awaitingApproval = true, approvalRejected = true)))

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "the wallet still gets its 202: ${result.errorOrNull()?.code}")
        val created = harness.deferred.created.single()
        assertEquals(created.transactionId, result.value.transactionId)
        assertEquals(DeferredCredentialStatus.FAILED, harness.deferred.get(created.transactionId).getOrThrow()?.status)
    }

    @Test
    fun aRecheckThatStillWaitsLeavesTheEntryUnreleased() = runTest {
        val harness = deferredOnCompleteness(Ok(Oid4vciCompletenessLifecycleResult(shouldDefer = true, awaitingApproval = true)))

        val result = harness.request("holder-a")

        assertTrue(result.isOk)
        val created = harness.deferred.created.single()
        val stored = harness.deferred.get(created.transactionId).getOrThrow()
        assertEquals(DeferredCredentialStatus.PENDING, stored?.status)
        assertNull(stored?.releasedAt)
        assertTrue(harness.deferred.updated.isEmpty())
    }

    @Test
    fun aFailedRecheckStillAnswersTheWalletWithTheTransaction() = runTest {
        val harness = deferredOnCompleteness(Err(IdkError.INVALID_STATE(message = "pipeline unavailable")))

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "a failed re-check never changes the 202: ${result.errorOrNull()?.code}")
        val created = harness.deferred.created.single()
        assertEquals(created.transactionId, result.value.transactionId)
        val stored = harness.deferred.get(created.transactionId).getOrThrow()
        assertEquals(DeferredCredentialStatus.PENDING, stored?.status)
        assertNull(stored?.releasedAt)
    }

    @Test
    fun aFailedSignalWriteStillAnswersTheWalletWithTheTransaction() = runTest {
        val harness = deferredOnCompleteness(Ok(Oid4vciCompletenessLifecycleResult()))
        harness.deferred.failUpdates = true

        val result = harness.request("holder-a")

        assertTrue(result.isOk, "a failed signal never changes the 202: ${result.errorOrNull()?.code}")
        assertEquals(harness.deferred.created.single().transactionId, result.value.transactionId)
    }
}
