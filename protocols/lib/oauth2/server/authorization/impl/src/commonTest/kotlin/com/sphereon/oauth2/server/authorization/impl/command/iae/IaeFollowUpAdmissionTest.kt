/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.api.session.AppCommandInvoker
import com.sphereon.core.defaults.random.defaultSecureRandom
import com.sphereon.di.context.PrincipalInput
import com.sphereon.di.context.TenantInput
import com.sphereon.oauth2.common.command.VerifyDpopProofCommand
import com.sphereon.oauth2.common.model.VerifyDpopProofOptions
import com.sphereon.oauth2.common.model.VerifyDpopProofResult
import com.sphereon.oauth2.common.model.PkceMethod
import com.sphereon.oauth2.server.authorization.command.HandleIaeFollowUpArgs
import com.sphereon.oauth2.server.authorization.command.IaeFollowUpAdmission
import com.sphereon.oauth2.server.authorization.command.IaeResult
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.model.AuthorizationCodeData
import com.sphereon.oauth2.server.authorization.model.IaeChallengePin
import com.sphereon.oauth2.server.authorization.model.IaeErrors
import com.sphereon.oauth2.server.authorization.model.IaeInteractionTypes
import com.sphereon.oauth2.server.authorization.model.IaeSession
import com.sphereon.oauth2.server.authorization.model.IaeSessionStatus
import com.sphereon.oauth2.server.authorization.storage.IaeAtomicAuthorizationCodeExchange
import com.sphereon.oauth2.server.authorization.storage.IaePendingChallengeStorage
import com.sphereon.openid.oid4vp.verifier.VerifiedPresentation
import com.sphereon.openid.oid4vp.verifier.iae.IaeVerifiedCredential
import com.sphereon.openid.oid4vp.verifier.iae.VerifiedIaePresentation
import com.sphereon.openid.oid4vp.verifier.iae.VerifyIaePresentationArgs
import com.sphereon.openid.oid4vp.verifier.iae.VerifyIaePresentationCommand
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock

/**
 * The follow-up consults the deployment's [IaeFollowUpAdmission] after the presentation verified and before a code
 * exists: a FORBIDDEN refusal is `access_denied` without a code, any other error fails closed, and without an
 * admission the flow is unchanged.
 */
class IaeFollowUpAdmissionTest {
    private val ctx = OAuth2ServerTestContext("iae-follow-up-admission", this)
    private val endpoint = "https://as.example.com/iae"

    private val badge =
        IaeVerifiedCredential(
            credentialQueryId = "badge",
            credentialFormat = "dc+sd-jwt",
            credentialType = "https://issuer.example/vct/badge",
            issuer = "did:web:issuer.example",
            verifiedPresentation = VerifiedPresentation(credential = JsonObject(mapOf("sub" to JsonPrimitive("employee-1")))),
            issuerSignedCredential = "h.badge.s",
        )

    private val session =
        IaeSession(
            sessionId = "grant-1",
            authSession = "auth",
            clientId = "wallet",
            responseType = "code",
            codeChallenge = "challenge",
            codeChallengeMethod = PkceMethod.S256.value,
            interactionTypesSupported = listOf(IaeInteractionTypes.OPENID4VP_PRESENTATION),
            status = IaeSessionStatus.INTERACTION_REQUIRED,
            currentInteractionType = IaeInteractionTypes.OPENID4VP_PRESENTATION,
            vpNonce = "nonce",
            vpSessionId = "verifier-session",
            createdAt = 0,
            expiresAt = Clock.System.now().epochSeconds + 300,
            challengePin = IaeChallengePin("as-1", "GiftCard", "badge-verifier", "badge", 1, endpoint),
            issuerState = "offer-state-1",
        )

    private val verify =
        object : VerifyIaePresentationCommand {
            override val inputTypeToken = typeToken<VerifyIaePresentationArgs>()
            override val outputTypeToken = typeToken<VerifiedIaePresentation>()
            override val isEnabled = true

            override suspend fun execute(args: VerifyIaePresentationArgs): IdkResult<VerifiedIaePresentation, IdkError> =
                Ok(VerifiedIaePresentation(listOf(badge)))
        }

    /** Runs the command it is given, as the in-process invoker does. */
    private val invoker =
        object : AppCommandInvoker {
            override fun resolve(commandId: String): ServiceCommand<*, *, *>? = null

            override suspend fun <TInput : Any, TOutput : Any, TError : IdkErrorType> execute(
                command: ServiceCommand<TInput, TOutput, TError>,
                input: TInput,
            ): IdkResult<TOutput, TError> = command.execute(input)

            override fun has(commandId: String): Boolean = false

            override fun listCommandIds(): List<String> = emptyList()

            override suspend fun <TInput : Any, TOutput : Any, TError : IdkErrorType> execute(
                tenantInput: TenantInput,
                principalInput: PrincipalInput,
                command: ServiceCommand<TInput, TOutput, TError>,
                input: TInput,
                correlationId: String?,
            ): IdkResult<TOutput, TError> = command.execute(input)
        }

    private val unusedDpop =
        object : VerifyDpopProofCommand {
            override val inputTypeToken = typeToken<VerifyDpopProofOptions>()
            override val outputTypeToken = typeToken<VerifyDpopProofResult>()
            override val isEnabled = true

            override suspend fun execute(args: VerifyDpopProofOptions): IdkResult<VerifyDpopProofResult, IdkError> = error("not expected")
        }

    private class RecordingExchange : IaeAtomicAuthorizationCodeExchange {
        val codes = mutableListOf<AuthorizationCodeData>()

        override suspend fun exchange(
            authSession: String,
            expectedSession: IaeSession,
            code: AuthorizationCodeData,
        ): IdkResult<Boolean, IdkError> {
            codes += code
            return Ok(true)
        }
    }

    private data class Asked(
        val tenantId: String,
        val authorizationServerId: String,
        val credentialConfigurationId: String,
        val issuerState: String?,
        val credentialDigest: String,
    )

    private fun command(
        exchange: IaeAtomicAuthorizationCodeExchange,
        admission: IaeFollowUpAdmission?,
    ) = HandleIaeFollowUpCommandImpl(
        execution = ctx.execution,
        pendingChallenges =
            object : IaePendingChallengeStorage {
                override suspend fun create(session: IaeSession): IdkResult<Boolean, IdkError> = Ok(false)

                override suspend fun find(authSession: String): IdkResult<IaeSession?, IdkError> = Ok(session.takeIf { it.authSession == authSession })
            },
        verifyPresentation = verify,
        invoker = invoker,
        codeExchange = exchange,
        secureRandom = defaultSecureRandom(),
        configProvider = TestOAuth2ServersConfigProvider(),
        verifyDpopProof = unusedDpop,
        followUpAdmission = admission,
    )

    private val args =
        HandleIaeFollowUpArgs(
            authSession = "auth",
            challengeEndpoint = endpoint,
            openid4vpResponse = JsonObject(mapOf("vp_token" to JsonPrimitive("presented"))),
        )

    @Test
    fun aRefusedCredentialIsAccessDeniedAndGetsNoCode() =
        runTest {
            val exchange = RecordingExchange()
            val asked = mutableListOf<Asked>()
            val refusal = "The presented credential already completed the allowed number of grants"
            val admission =
                IaeFollowUpAdmission { tenantId, authorizationServerId, credentialConfigurationId, issuerState, credentialDigest ->
                    asked += Asked(tenantId, authorizationServerId, credentialConfigurationId, issuerState, credentialDigest)
                    Err(IdkError.fromString(message = refusal, code = "iae_grant_limit_reached", category = ErrorCategory.FORBIDDEN))
                }

            val result = assertIs<IaeResult.Error>(command(exchange, admission).execute(args).value)

            assertEquals(IaeErrors.ACCESS_DENIED, result.response.error)
            assertEquals(refusal, result.response.errorDescription)
            assertTrue(exchange.codes.isEmpty(), "no authorization code may be issued")
            assertEquals(
                listOf(Asked(ctx.execution.tenantId, "as-1", "GiftCard", "offer-state-1", iaeCredentialDigest(listOf(badge)))),
                asked,
            )
        }

    @Test
    fun anAdmissionFailureFailsClosed() =
        runTest {
            val exchange = RecordingExchange()
            val admission = IaeFollowUpAdmission { _, _, _, _, _ -> Err(IdkError.fromString(message = "issuer unreachable", code = "unavailable")) }

            val result = command(exchange, admission).execute(args)

            assertTrue(result.isErr, "an admission that cannot answer must not let a code through")
            assertTrue(exchange.codes.isEmpty())
        }

    @Test
    fun anAdmittedCredentialGetsItsCode() =
        runTest {
            val exchange = RecordingExchange()
            val result = command(exchange, IaeFollowUpAdmission { _, _, _, _, _ -> Ok(Unit) }).execute(args)

            assertIs<IaeResult.AuthorizationCode>(result.value)
            assertEquals(1, exchange.codes.size)
        }

    @Test
    fun withoutAnAdmissionTheFlowIsUnchanged() =
        runTest {
            val exchange = RecordingExchange()
            val result = command(exchange, admission = null).execute(args)

            val code = assertIs<IaeResult.AuthorizationCode>(result.value)
            assertEquals(exchange.codes.single().code, code.response.authorizationCode)
        }
}
