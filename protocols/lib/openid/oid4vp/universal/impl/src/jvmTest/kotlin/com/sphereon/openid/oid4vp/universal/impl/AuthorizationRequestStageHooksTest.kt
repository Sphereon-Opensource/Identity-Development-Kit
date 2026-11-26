/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.openid.oid4vp.universal.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.di.context.PrincipalType
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreatedContext
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreationContext
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreationHook
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestCreationResult
import com.sphereon.openid.oid4vp.universal.CreateAuthRequestServiceCommand
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestInput
import com.sphereon.openid.oid4vp.universal.impl.command.invitationClaimInput
import com.sphereon.openid.oid4vp.verifier.hook.AuthorizationExchangeHook
import com.sphereon.openid.oid4vp.verifier.hook.PresentationFailureContext
import com.sphereon.openid.oid4vp.verifier.hook.PresentationFailureReason
import com.sphereon.openid.oid4vp.verifier.impl.Oid4VpVerifierServiceImpl
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionInvitationBinding
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Runs the creation extension points through the real Universal command, verifier and session store. */
class AuthorizationRequestStageHooksTest {
    @AfterTest
    fun reset() = StageHookProbe.reset()

    @Test
    fun aReferencedInvitationKeepsItsClaimAcrossAnUpgradeAndADifferentRemainingLifetime() {
        val original = input("legacy-claim").copy(correlationId = null, operationId = "invitation-claim", ttlSeconds = 600)
        val retry = original.copy(
            ttlSeconds = 587,
            invitationBinding = AuthorizationSessionInvitationBinding("bound-token", listOf("hook.redeem")),
            exchangeFields = mapOf("invitation" to JsonObject(mapOf("id" to JsonPrimitive("invite-1")))),
        )

        assertEquals(Json.encodeToString(original), Json.encodeToString(retry.invitationClaimInput(original.ttlSeconds)))
    }

    @Test
    fun theStagesRunInCatalogOrderWithTheCallersFieldsTheNonceAndTheCreatedRequest() = runTest {
        StageHookProbe.produced = mapOf(
            "beforeCreate" to mapOf("start.value" to JsonPrimitive("s")),
            "afterNonce" to mapOf("nonce.value" to JsonPrimitive("n")),
            "afterCreate" to mapOf("created.value" to JsonPrimitive("c")),
        )
        val invitation = JsonObject(mapOf("id" to JsonPrimitive("invitation-1")))
        val (command, store) = commandAndStore("stage-order")

        val original = input("stage-order").copy(
            exchangeFields = mapOf("invitation" to invitation),
            invitationBinding = AuthorizationSessionInvitationBinding("bound-token", listOf("hook.redeem")),
        )
        val transported = Json.decodeFromString<CreateAuthorizationRequestInput>(Json.encodeToString(original))
        val output = command.execute(transported).getOrThrow()

        assertEquals(listOf("beforeCreate", "afterNonce", "afterCreate"), StageHookProbe.calls)
        assertEquals(invitation, StageHookProbe.beforeCreate.single().fields["invitation"])
        val persisted = assertNotNull(store.getByCorrelationId(output.correlationId).getOrThrow())
        assertEquals("bound-token", persisted.boundInvitationToken)
        assertEquals(listOf("hook.redeem"), persisted.postPresentationHookAllowList)
        assertEquals(persisted.authorizationRequest.nonce, StageHookProbe.nonces.single())
        assertEquals(invitation, StageHookProbe.nonceFields.single()["invitation"])
        assertEquals(JsonPrimitive("s"), StageHookProbe.nonceFields.single()["start.value"])

        val created = StageHookProbe.created.single()
        assertEquals(persisted.sessionId, created.sessionId)
        assertEquals(persisted.authorizationRequest.nonce, created.requestParameters["nonce"]?.jsonPrimitive?.content)
        assertEquals(persisted.authorizationRequest.state, created.requestParameters["state"]?.jsonPrimitive?.content)
        assertEquals("https://verifier.example/response", created.requestParameters["response_uri"]?.jsonPrimitive?.content)
        assertNotNull(created.requestParameters["dcql_query"])
        assertNotNull(created.requestParameters["client_id"])
        assertTrue(created.requestParameters["request_uri"] == null, "the request object never references itself")
        assertEquals("https://verifier.example/oid4vp/request-uri/${output.correlationId}", created.requestUri)
        assertEquals(output.requestUri, created.authorizationRequestUri)
        assertEquals(JsonPrimitive("n"), created.fields["nonce.value"])

        // Everything the stages produced, and the caller's fields, are stored for the later stages.
        assertEquals(invitation, persisted.creationFields["invitation"])
        assertEquals(JsonPrimitive("s"), persisted.creationFields["start.value"])
        assertEquals(JsonPrimitive("n"), persisted.creationFields["nonce.value"])
        assertEquals(JsonPrimitive("c"), persisted.creationFields["created.value"])
        assertTrue(StageHookProbe.failures.isEmpty())
    }

    @Test
    fun aRefusalAfterTheRequestWasCreatedLeavesNoUsableSessionAndReportsTheFailure() = runTest {
        StageHookProbe.refuseAfterCreate = IdkError.INVALID_STATE(message = "connector refused")
        val (command, store) = commandAndStore("stage-refused")

        val result = command.execute(input("stage-refused"))

        assertTrue(result.isErr)
        val session = assertNotNull(store.getByCorrelationId("stage-refused").getOrThrow())
        assertEquals(AuthorizationSessionStatus.ERROR, session.status)
        assertEquals(null, store.getForRequestUri("stage-refused", markRetrieved = false).getOrThrow(), "a wallet can no longer fetch it")
        val failure = StageHookProbe.failures.single()
        assertEquals(PresentationFailureReason.REQUEST_REFUSED, failure.reason)
        assertEquals("request_refused", failure.error)
    }

    private fun commandAndStore(id: String): Pair<CreateAuthRequestServiceCommand, com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore> {
        val app = createJvmUniversalOid4vpTestAppGraph(this)
        val session = app.userContextManager.getAnonymous().sessionContextManager.createOrGetFromId(id, principalType = PrincipalType.USER)
        val registry = (session.graph as SessionScopedCommandRegistry.Graph).sessionScopedCommandRegistry
        val command = registry.get(CreateAuthRequestServiceCommand.COMMAND_ID) as CreateAuthRequestServiceCommand
        val store = (session.graph as Oid4VpVerifierServiceImpl.Graph).oid4vpVerifierService.authorizationSessionStore
        return command to store
    }

    private fun input(correlationId: String) = CreateAuthorizationRequestInput(
        dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "pid", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:pid")))),
        clientId = "https://verifier.example",
        responseUri = "https://verifier.example/response",
        requestUriBase = "https://verifier.example",
        correlationId = correlationId,
    )
}

/** What the probe hooks saw and how they answer. The default answers nothing, so other tests are unaffected. */
object StageHookProbe {
    val calls = mutableListOf<String>()
    val beforeCreate = mutableListOf<AuthorizationRequestCreationContext>()
    val nonces = mutableListOf<String>()
    val nonceFields = mutableListOf<Map<String, JsonElement>>()
    val created = mutableListOf<AuthorizationRequestCreatedContext>()
    val failures = mutableListOf<PresentationFailureContext>()
    var produced: Map<String, Map<String, JsonElement>> = emptyMap()
    var refuseAfterCreate: IdkError? = null

    fun reset() {
        calls.clear(); beforeCreate.clear(); nonces.clear(); nonceFields.clear(); created.clear(); failures.clear()
        produced = emptyMap()
        refuseAfterCreate = null
    }

    fun answer(stage: String): IdkResult<AuthorizationRequestCreationResult, IdkError> {
        calls += stage
        return Ok(AuthorizationRequestCreationResult(produced[stage].orEmpty()))
    }
}

@Inject
@ContributesBinding(SessionScope::class, binding = binding<AuthorizationRequestCreationHook>())
@ContributesBinding(SessionScope::class, binding = binding<AuthorizationRequestCreationHook?>())
class ProbeCreationHook : AuthorizationRequestCreationHook {
    override suspend fun beforeCreate(context: AuthorizationRequestCreationContext): IdkResult<AuthorizationRequestCreationResult, IdkError> {
        StageHookProbe.beforeCreate += context
        return StageHookProbe.answer("beforeCreate")
    }

    override suspend fun afterNonce(
        context: AuthorizationRequestCreationContext,
        nonce: String,
        fields: Map<String, JsonElement>,
    ): IdkResult<AuthorizationRequestCreationResult, IdkError> {
        StageHookProbe.nonces += nonce
        StageHookProbe.nonceFields += fields
        return StageHookProbe.answer("afterNonce")
    }

    override suspend fun afterCreate(context: AuthorizationRequestCreatedContext): IdkResult<AuthorizationRequestCreationResult, IdkError> {
        StageHookProbe.created += context
        StageHookProbe.refuseAfterCreate?.let {
            StageHookProbe.calls += "afterCreate"
            return Err(it)
        }
        return StageHookProbe.answer("afterCreate")
    }
}

@Inject
@ContributesBinding(SessionScope::class, binding = binding<AuthorizationExchangeHook>())
@ContributesBinding(SessionScope::class, binding = binding<AuthorizationExchangeHook?>())
class ProbeExchangeHook : AuthorizationExchangeHook {
    override suspend fun onPresentationFailed(context: PresentationFailureContext) {
        StageHookProbe.failures += context
    }
}
