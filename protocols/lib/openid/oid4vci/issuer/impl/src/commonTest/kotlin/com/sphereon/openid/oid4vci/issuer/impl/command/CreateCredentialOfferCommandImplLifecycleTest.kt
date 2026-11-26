/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.command.CreateCredentialOfferArgs
import com.sphereon.openid.oid4vci.issuer.command.nothingWritten
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.issuer.store.CredentialOfferStore
import com.sphereon.openid.oid4vci.issuer.config.CredentialIssuancePolicyConfig
import com.sphereon.openid.oid4vci.issuer.config.CredentialIssuancePolicyResolver
import com.sphereon.openid.oid4vci.issuer.impl.lifecycle.OfferLifecycleInitializer
import com.sphereon.openid.oid4vci.issuer.impl.testAuthorizationSnapshot
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.OfferTrustedContext
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciOfferLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciOfferLifecycleResult
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleResult
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionCallbackConfig
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciLifecycleFieldKeys
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

class CreateCredentialOfferCommandImplLifecycleTest {
    private val instanceId = "00000000-0000-4000-8000-000000000011"
    private val issuerId = "https://issuer.example.com/oid4vci"

    private class RecordingLifecycleHook(
        private val correlationId: String? = "corr-1",
        private val initializationError: IdkError? = null,
        private val failPhase: Oid4vciIssuancePhase? = null,
    ) : Oid4vciIssuanceLifecycleHook {
        var offerArgs: Oid4vciOfferLifecycleArgs? = null
        val phases = mutableListOf<Oid4vciPhaseLifecycleArgs>()

        override suspend fun initializeOffer(args: Oid4vciOfferLifecycleArgs): IdkResult<Oid4vciOfferLifecycleResult, IdkError> {
            offerArgs = args
            initializationError?.let { return Err(it) }
            return Ok(Oid4vciOfferLifecycleResult(correlationId = correlationId))
        }

        override suspend fun recordPhase(args: Oid4vciPhaseLifecycleArgs): IdkResult<Oid4vciPhaseLifecycleResult, IdkError> {
            phases += args
            if (args.phase == failPhase) return Err(IdkError.INVALID_STATE(message = "scripted ${args.phase} refusal"))
            return Ok(Oid4vciPhaseLifecycleResult())
        }
    }

    /** An offer store that keeps what it is given, so a test sees whether an offer is still there. */
    private class KeepingOfferStore : CredentialOfferStore by NoOpOfferStore() {
        val offers = mutableMapOf<String, CredentialOffer>()

        override suspend fun store(
            offerId: String,
            offer: CredentialOffer,
            ttlSeconds: Long,
            sessionId: String?,
        ): IdkResult<Unit, IdkError> {
            offers[offerId] = offer
            return Ok(Unit)
        }

        override suspend fun get(offerId: String): IdkResult<CredentialOffer?, IdkError> = Ok(offers[offerId])

        override suspend fun delete(offerId: String): IdkResult<Boolean, IdkError> = Ok(offers.remove(offerId) != null)
    }

    /** An authorization server that registers the pre-authorized code with a Transaction Code. */
    private class TxCodeAsBridge(
        private val delegate: NoOpAsBridge = NoOpAsBridge(),
    ) : com.sphereon.openid.oid4vci.issuer.bridge.Oid4vciAuthorizationServerBridge by delegate {
        override suspend fun registerPreAuthorizedCode(
            args: com.sphereon.openid.oid4vci.issuer.bridge.RegisterPreAuthCodeArgs,
        ): IdkResult<com.sphereon.openid.oid4vci.issuer.bridge.RegisteredPreAuthCode, IdkError> =
            Ok(com.sphereon.openid.oid4vci.issuer.bridge.RegisteredPreAuthCode(code = "pre-auth-code", txCode = "493536"))
    }

    @Test
    fun offerCreatedPhaseReceivesTheOfferAsTheWalletGetsItItsUriAndTheTxCode() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = "corr-1")
            val offers = KeepingOfferStore()
            val command = CreateCredentialOfferCommandImpl(
                execution = TestSessionExecution(),
                asBridge = TxCodeAsBridge(),
                offerStore = offers,
                sessionStore = RecordingSessionStore(),
                issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook),
            )

            val out = command.execute(sampleArgs().copy(txCodeRequired = true, txCodeLength = 6))

            assertTrue(out.isOk)
            assertEquals(
                listOf(Oid4vciIssuancePhase.START, Oid4vciIssuancePhase.PRE_AUTHORIZED, Oid4vciIssuancePhase.OFFER_CREATED),
                hook.phases.map { it.phase },
            )
            val fields = hook.phases.last().fields
            val offer = fields.getValue(Oid4vciLifecycleFieldKeys.OFFER).jsonObject
            assertEquals(JsonPrimitive(issuerId), offer["credential_issuer"])
            assertEquals("pre-auth-code", offer["grants"]?.jsonObject?.values?.single()?.jsonObject?.get("pre-authorized_code")?.jsonPrimitive?.content)
            assertEquals(JsonPrimitive(out.value.offerUri), fields[Oid4vciLifecycleFieldKeys.OFFER_URI])
            assertEquals(JsonPrimitive("493536"), fields[Oid4vciLifecycleFieldKeys.TX_CODE])
            // The scalar fields of the offer phases come along.
            assertEquals(JsonPrimitive(issuerId), fields["oid4vci.issuerId"])
            assertEquals("corr-1", hook.phases.last().correlationId)
            assertEquals(out.value.sessionId, hook.phases.last().protocolSessionId)
        }

    @Test
    fun anOfferWithoutTxCodeHandsNoTxCodeToTheOfferCreatedPhase() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = "corr-1")

            val out = commandWith(hook, RecordingSessionStore()).execute(sampleArgs())

            assertTrue(out.isOk)
            val fields = hook.phases.single { it.phase == Oid4vciIssuancePhase.OFFER_CREATED }.fields
            assertTrue(Oid4vciLifecycleFieldKeys.OFFER in fields)
            assertNull(fields[Oid4vciLifecycleFieldKeys.TX_CODE])
        }

    @Test
    fun aRefusedOfferCreatedPhaseRefusesTheOfferAndLeavesNoUsableOfferBehind() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = "corr-1", failPhase = Oid4vciIssuancePhase.OFFER_CREATED)
            val offers = KeepingOfferStore()
            val sessions = RecordingSessionStore()
            val command = CreateCredentialOfferCommandImpl(
                execution = TestSessionExecution(),
                asBridge = NoOpAsBridge(),
                offerStore = offers,
                sessionStore = sessions,
                issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook),
            )

            val out = command.execute(sampleArgs())

            assertTrue(out.isErr, "the stage refusal refuses the offer")
            assertEquals("scripted OFFER_CREATED refusal", out.error.message.defaultMessage)
            assertTrue(offers.offers.isEmpty(), "the stored offer is removed, so its URI resolves to nothing")
            assertEquals(IssuanceSessionStatus.FAILED, sessions.updated.last().status)
            val failed = hook.phases.single { it.phase == Oid4vciIssuancePhase.FAILED }
            assertEquals(JsonPrimitive("offer"), failed.fields.getValue(Oid4vciLifecycleFieldKeys.FAILURE).jsonObject["endpoint"])
        }

    @Test
    fun anOfferWithoutLifecycleCorrelationRecordsNoOfferCreatedPhase() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = null)

            val out = commandWith(hook, RecordingSessionStore()).execute(sampleArgs())

            assertTrue(out.isOk)
            assertTrue(hook.phases.isEmpty())
        }

    private class RecordingPolicyResolver : CredentialIssuancePolicyResolver {
        var resolveCalls = 0

        override suspend fun resolve(credentialConfigurationId: String): CredentialIssuancePolicyConfig {
            resolveCalls++
            return CredentialIssuancePolicyConfig()
        }
    }

    private fun sampleArgs() =
        CreateCredentialOfferArgs(
            instanceId = instanceId,
            issuerId = issuerId,
            credentialConfigurationIds = listOf("PID"),
            preAuthorizedCodeGrant = true,
            authorizationCodeGrant = false,
            preSeededAttributes = mapOf("given_name" to JsonPrimitive("Ada")),
            initialLifecycleFields = mapOf("employee_id" to JsonPrimitive("E1042")),
            callback = IssuanceSessionCallbackConfig(
                url = "https://operator.example/callback",
                statuses = listOf(IssuanceSessionStatus.DEFERRED, IssuanceSessionStatus.COMPLETED),
                includeIssuanceData = true,
            ),
            state = "opaque-workflow-state",
            authorizationPolicySnapshot = testAuthorizationSnapshot(instanceId),
        )

    @OptIn(kotlin.uuid.ExperimentalUuidApi::class)
    @Test
    fun staleExpectedDesignRefusesBeforeLifecycleOrSessionWrites() = runTest {
        val store = RecordingSessionStore()
        val hook = RecordingLifecycleHook()
        val id = kotlin.uuid.Uuid.random()
        val selector = com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector { _, _ ->
            Ok(com.sphereon.data.store.credential.design.IssuanceDesignVersion(id, 4))
        }
        val command = CreateCredentialOfferCommandImpl(execution = TestSessionExecution(), asBridge = NoOpAsBridge(),
            offerStore = NoOpOfferStore(), sessionStore = store, issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
            lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook), issuanceDesignVersionSelector = selector)
        val input = sampleArgs().copy(expectedDesignSelections = mapOf("PID" to com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(id.toString(), 3)))
        val result = command.execute(input)
        assertTrue(result.isErr)
        assertTrue(store.created.isEmpty())
        assertNull(hook.offerArgs)
    }

    @OptIn(kotlin.uuid.ExperimentalUuidApi::class)
    @Test
    fun expectedNoDesignRejectsNewPublicationBeforeAnyOfferWrites() = runTest {
        val store = RecordingSessionStore()
        val hook = RecordingLifecycleHook()
        val selector = com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector { _, _ ->
            Ok(com.sphereon.data.store.credential.design.IssuanceDesignVersion(kotlin.uuid.Uuid.random(), 1))
        }
        val command = CreateCredentialOfferCommandImpl(execution = TestSessionExecution(), asBridge = NoOpAsBridge(),
            offerStore = NoOpOfferStore(), sessionStore = store, issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
            lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook), issuanceDesignVersionSelector = selector)
        val input = sampleArgs().copy(expectedDesignSelections = mapOf("PID" to com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign))
        assertTrue(command.execute(input).isErr)
        assertTrue(store.created.isEmpty())
        assertNull(hook.offerArgs)
    }

    @Test
    fun matchingNoDesignIsPersistedExplicitlyInSession() = runTest {
        val store = RecordingSessionStore()
        val selector = com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector { _, _ -> Ok(null) }
        val command = CreateCredentialOfferCommandImpl(execution = TestSessionExecution(), asBridge = NoOpAsBridge(),
            offerStore = NoOpOfferStore(), sessionStore = store, issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
            lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = RecordingLifecycleHook()), issuanceDesignVersionSelector = selector)
        val selection = com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign
        assertTrue(command.execute(sampleArgs().copy(expectedDesignSelections = mapOf("PID" to selection))).isOk)
        assertEquals(selection, store.created.single().designSelections?.get("PID"))
    }

    @Test
    fun ordinaryOfferInitializationErrorPreventsSessionGrantAndOfferWrites() =
        runTest {
            val expectedError = IdkError.INVALID_STATE(message = "Configured ordinary pipeline could not initialize")
            val hook = RecordingLifecycleHook(initializationError = expectedError)
            val sessionStore = RecordingSessionStore()
            val asBridge = NoOpAsBridge()
            var offerWrites = 0
            val offerStore = object : CredentialOfferStore by NoOpOfferStore() {
                override suspend fun store(
                    offerId: String,
                    offer: CredentialOffer,
                    ttlSeconds: Long,
                    sessionId: String?,
                ): IdkResult<Unit, IdkError> {
                    offerWrites++
                    return Ok(Unit)
                }
            }
            val command = CreateCredentialOfferCommandImpl(
                execution = TestSessionExecution(),
                asBridge = asBridge,
                offerStore = offerStore,
                sessionStore = sessionStore,
                issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook),
            )

            val result = command.execute(sampleArgs())

            assertEquals(issuerId, hook.offerArgs?.issuerId)
            assertTrue(result.isErr, "An initialization Err must not become an offer without a pipeline")
            assertEquals(expectedError, result.error)
            assertTrue(sessionStore.created.isEmpty())
            assertNull(asBridge.lastRegisterPreAuthCodeArgs)
            assertEquals(0, offerWrites)
            assertTrue(hook.phases.isEmpty())
        }

    @Test
    fun offerCreationWithLifecycleHookStoresCorrelationAndSeedsInitialFields() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = "corr-1")
            val sessionStore = RecordingSessionStore()
            val asBridge = NoOpAsBridge()
            val cmd =
                CreateCredentialOfferCommandImpl(
                    execution = TestSessionExecution(),
                    asBridge = asBridge,
                    offerStore = NoOpOfferStore(),
                    sessionStore = sessionStore,
                    issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                    lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook),
                )

            val out = cmd.execute(sampleArgs())

            assertTrue(out.isOk)
            assertEquals(true, asBridge.lastRegisterPreAuthCodeArgs?.useCredentialIdentifiers)
            val storedSession = sessionStore.created.first()
            assertEquals(instanceId, storedSession.instanceId)
            assertEquals(storedSession.sessionId, storedSession.issuerState)
            val tokenCorrelation =
                resolveCredentialRequestCorrelation(
                    requestedIdentifier = null,
                    tokenIdentifiers = null,
                    tokenId = "pre-authorized-token-jti",
                    sessionStore = sessionStore,
                    tokenIssuerState = storedSession.sessionId,
                ).getOrThrow()
            assertEquals(storedSession.sessionId, tokenCorrelation.protocolSessionId)
            assertEquals(storedSession, tokenCorrelation.issuanceSession)
            assertEquals("corr-1", storedSession.lifecycleCorrelationId)
            assertEquals(JsonPrimitive("Ada"), hook.offerArgs?.initialFields?.get("given_name"))
            assertEquals(JsonPrimitive("E1042"), hook.offerArgs?.initialFields?.get("employee_id"))
            assertEquals(
                listOf(Oid4vciIssuancePhase.START, Oid4vciIssuancePhase.PRE_AUTHORIZED, Oid4vciIssuancePhase.OFFER_CREATED),
                hook.phases.map { it.phase },
            )
            assertTrue(hook.phases.all { it.correlationId == "corr-1" })
            assertEquals("https://operator.example/callback", sessionStore.created.first().callback?.url)
            assertEquals("opaque-workflow-state", sessionStore.created.first().state)
        }

    private fun commandWith(hook: RecordingLifecycleHook, sessionStore: RecordingSessionStore) =
        CreateCredentialOfferCommandImpl(
            execution = TestSessionExecution(),
            asBridge = NoOpAsBridge(),
            offerStore = NoOpOfferStore(),
            sessionStore = sessionStore,
            issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
            lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook),
        )

    @Test
    fun trustedContextReachesTheHookSeparatelyFromCallerFields() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = "corr-1")
            val trusted = OfferTrustedContext(mapOf("extension.scope" to JsonPrimitive("server")))

            val out = commandWith(hook, RecordingSessionStore()).execute(sampleArgs().copy(trustedContext = trusted))

            assertTrue(out.isOk)
            assertEquals(trusted, hook.offerArgs?.trustedContext)
            assertNull(hook.offerArgs?.initialFields?.get("extension.scope"))
        }

    @Test
    fun reservedKeysInCallerLifecycleFieldsAreRefusedBeforeAnyWrite() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = "corr-1")
            val sessionStore = RecordingSessionStore()
            val args = sampleArgs().copy(initialLifecycleFields = mapOf("__sphereon.connector.scope" to JsonPrimitive("forged")))

            val out = commandWith(hook, sessionStore).execute(args)

            assertTrue(out.isErr)
            assertTrue(out.error.nothingWritten)
            assertNull(hook.offerArgs)
            assertTrue(sessionStore.created.isEmpty())
        }

    @Test
    fun reservedKeysInPreSeededAttributesAreRefusedBeforeAnyWrite() =
        runTest {
            val hook = RecordingLifecycleHook(correlationId = "corr-1")
            val sessionStore = RecordingSessionStore()
            val args = sampleArgs().copy(preSeededAttributes = mapOf("__sphereon.deferral.override" to JsonPrimitive("forged")))

            val out = commandWith(hook, sessionStore).execute(args)

            assertTrue(out.isErr)
            assertNull(hook.offerArgs)
            assertTrue(sessionStore.created.isEmpty())
        }

    @Test
    fun offerCreationWithoutLifecycleHookStoresNullCorrelation() =
        runTest {
            val sessionStore = RecordingSessionStore()
            val cmd =
                CreateCredentialOfferCommandImpl(
                    execution = TestSessionExecution(),
                    asBridge = NoOpAsBridge(),
                    offerStore = NoOpOfferStore(),
                    sessionStore = sessionStore,
                    issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                    lifecycleInitializer = OfferLifecycleInitializer(),
                )

            val out = cmd.execute(sampleArgs())

            assertTrue(out.isOk)
            assertNull(sessionStore.created.first().lifecycleCorrelationId)
        }

    @Test
    fun offerTtlIsConvertedOnceToAbsoluteExpiryForPreAuthorizedRegistration() =
        runTest {
            val sessionStore = RecordingSessionStore()
            val asBridge = NoOpAsBridge()
            val fixedNow = Instant.parse("2030-01-01T00:00:00Z")
            val cmd =
                CreateCredentialOfferCommandImpl(
                    execution = TestSessionExecution(),
                    asBridge = asBridge,
                    offerStore = NoOpOfferStore(),
                    sessionStore = sessionStore,
                    issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                    lifecycleInitializer = OfferLifecycleInitializer(),
                    clock = object : Clock {
                        override fun now(): Instant = fixedNow
                    },
                )

            val out = cmd.execute(sampleArgs().copy(offerTtlSeconds = 37))

            assertTrue(out.isOk)
            assertEquals(fixedNow.epochSeconds + 37L, asBridge.lastRegisterPreAuthCodeArgs?.expiresAtEpochSeconds)
            assertEquals(fixedNow.epochSeconds + 37L, sessionStore.created.first().expiresAt)
        }

    @Test
    fun offerTtlOverflowIsRejectedBeforeSessionPersistence() =
        runTest {
            val sessionStore = RecordingSessionStore()
            val policyResolver = RecordingPolicyResolver()
            val cmd =
                CreateCredentialOfferCommandImpl(
                    execution = TestSessionExecution(),
                    asBridge = NoOpAsBridge(),
                    offerStore = NoOpOfferStore(),
                    sessionStore = sessionStore,
                    issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                    lifecycleInitializer = OfferLifecycleInitializer(policyResolver = policyResolver),
                    clock = object : Clock {
                        override fun now(): Instant = Instant.fromEpochSeconds(1L)
                    },
                )

            val result = cmd.execute(sampleArgs().copy(offerTtlSeconds = Long.MAX_VALUE))

            assertTrue(result.isErr)
            assertEquals("ILLEGAL_ARGUMENT_ERROR", result.error.code)
            assertEquals(0, policyResolver.resolveCalls)
            assertTrue(sessionStore.created.isEmpty())
        }

    @Test
    fun offerTtlWithUnrepresentableAbsoluteExpiryIsRejectedBeforeSessionPersistence() =
        runTest {
            val sessionStore = RecordingSessionStore()
            val cmd =
                CreateCredentialOfferCommandImpl(
                    execution = TestSessionExecution(),
                    asBridge = NoOpAsBridge(),
                    offerStore = NoOpOfferStore(),
                    sessionStore = sessionStore,
                    issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                    lifecycleInitializer = OfferLifecycleInitializer(),
                    clock = object : Clock {
                        override fun now(): Instant = Instant.fromEpochSeconds(0L)
                    },
                )

            val result = cmd.execute(sampleArgs().copy(offerTtlSeconds = Long.MAX_VALUE))

            assertTrue(result.isErr)
            assertEquals("ILLEGAL_ARGUMENT_ERROR", result.error.code)
            assertTrue(sessionStore.created.isEmpty())
        }

    @Test
    fun crossIssuerAuthorizationSnapshotIsRejectedBeforeLifecycleOrPersistenceSideEffects() =
        runTest {
            val hook = RecordingLifecycleHook()
            val sessionStore = RecordingSessionStore()
            val cmd = CreateCredentialOfferCommandImpl(
                execution = TestSessionExecution(),
                asBridge = NoOpAsBridge(),
                offerStore = NoOpOfferStore(),
                sessionStore = sessionStore,
                issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider("PID"),
                lifecycleInitializer = OfferLifecycleInitializer(lifecycleHook = hook),
            )

            val result = cmd.execute(
                sampleArgs().copy(
                    authorizationPolicySnapshot = testAuthorizationSnapshot("00000000-0000-4000-8000-000000000099"),
                ),
            )

            assertTrue(result.isErr)
            assertNull(hook.offerArgs)
            assertTrue(sessionStore.created.isEmpty())
        }
}
