/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.defaults.random.defaultSecureRandom
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.oauth2.common.command.VerifyDpopProofCommand
import com.sphereon.oauth2.common.model.DpopJwtHeader
import com.sphereon.oauth2.common.model.DpopJwtPayload
import com.sphereon.oauth2.common.model.VerifyDpopProofOptions
import com.sphereon.oauth2.common.model.VerifyDpopProofResult
import com.sphereon.oauth2.server.authorization.command.HandleIaeFollowUpArgs
import com.sphereon.oauth2.server.authorization.command.IaeResult
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.model.IaeChallengePin
import com.sphereon.oauth2.server.authorization.model.IaeErrors
import com.sphereon.oauth2.server.authorization.model.IaeInteractionTypes
import com.sphereon.oauth2.server.authorization.model.IaeSession
import com.sphereon.oauth2.server.authorization.model.IaeSessionStatus
import com.sphereon.oauth2.server.authorization.storage.IaePendingChallengeStorage
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Clock

/**
 * OID4VCI 1.1: with DPoP the auth_session is bound to the key the initial request proved, and the follow-up must reach
 * the endpoint the challenge was bound to. These rules run before the presentation is looked at.
 */
class IaeFollowUpDpopBindingTest {
    private val ctx = OAuth2ServerTestContext("iae-dpop-binding", this)
    private val endpoint = "https://as.example.com/iae"

    private val jwk =
        Jwk.fromJsonObject(
            Json.parseToJsonElement(
                """{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}""",
            ).jsonObject,
        )

    /** Each proof string proves the key whose thumbprint is the proof with `proof-` replaced by `jkt-`. */
    private val dpop =
        object : VerifyDpopProofCommand {
            override val inputTypeToken = typeToken<VerifyDpopProofOptions>()
            override val outputTypeToken = typeToken<VerifyDpopProofResult>()
            override val isEnabled = true

            override suspend fun execute(args: VerifyDpopProofOptions): IdkResult<VerifyDpopProofResult, IdkError> {
                if (!args.dpopProof.startsWith("proof-") || args.httpUrl != endpoint || args.httpMethod != "POST") {
                    return Err(IdkError.fromString(code = "invalid_dpop_proof", message = "bad proof"))
                }
                return Ok(
                    VerifyDpopProofResult(
                        header = DpopJwtHeader(typ = "dpop+jwt", alg = "ES256", jwk = jwk),
                        payload = DpopJwtPayload(jti = "j", htm = "POST", htu = endpoint, iat = 0),
                        jwkThumbprint = args.dpopProof.replace("proof-", "jkt-"),
                    ),
                )
            }
        }

    /** The DPoP rules refuse before verification, so these tests never reach the verifier. */
    private val unusedInvoker =
        object : com.sphereon.core.api.session.AppCommandInvoker {
            override fun resolve(commandId: String): com.sphereon.core.api.service.ServiceCommand<*, *, *>? = null

            override suspend fun <TInput : Any, TOutput : Any, TError : com.sphereon.core.api.error.IdkErrorType> execute(
                command: com.sphereon.core.api.service.ServiceCommand<TInput, TOutput, TError>,
                input: TInput,
            ): IdkResult<TOutput, TError> = error("not expected")

            override fun has(commandId: String): Boolean = false

            override fun listCommandIds(): List<String> = emptyList()

            override suspend fun <TInput : Any, TOutput : Any, TError : com.sphereon.core.api.error.IdkErrorType> execute(
                tenantInput: com.sphereon.di.context.TenantInput,
                principalInput: com.sphereon.di.context.PrincipalInput,
                command: com.sphereon.core.api.service.ServiceCommand<TInput, TOutput, TError>,
                input: TInput,
                correlationId: String?,
            ): IdkResult<TOutput, TError> = error("not expected")
        }

    private fun session(dpopJkt: String?) =
        IaeSession(
            sessionId = "s",
            authSession = "auth",
            clientId = "wallet",
            responseType = "code",
            interactionTypesSupported = listOf(IaeInteractionTypes.OPENID4VP_PRESENTATION),
            status = IaeSessionStatus.INTERACTION_REQUIRED,
            currentInteractionType = IaeInteractionTypes.OPENID4VP_PRESENTATION,
            createdAt = 0,
            expiresAt = Clock.System.now().epochSeconds + 300,
            challengePin = IaeChallengePin("as", "Diploma", "education-verifier", "diploma-holder", 2, endpoint),
            dpopJkt = dpopJkt,
        )

    private fun command(session: IaeSession) =
        HandleIaeFollowUpCommandImpl(
            execution = ctx.execution,
            pendingChallenges =
                object : IaePendingChallengeStorage {
                    override suspend fun create(session: IaeSession): IdkResult<Boolean, IdkError> = Ok(false)

                    override suspend fun find(authSession: String): IdkResult<IaeSession?, IdkError> = Ok(session.takeIf { it.authSession == authSession })
                },
            invoker = unusedInvoker,
            secureRandom = defaultSecureRandom(),
            configProvider = TestOAuth2ServersConfigProvider(),
            verifyDpopProof = dpop,
        )

    private suspend fun error(session: IaeSession, args: HandleIaeFollowUpArgs): String? =
        (command(session).execute(args).value as? IaeResult.Error)?.response?.error

    @Test
    fun aFollowUpAtAnotherEndpointIsAnInvalidSession() =
        runTest {
            assertEquals(IaeErrors.INVALID_SESSION, error(session(null), HandleIaeFollowUpArgs("auth", challengeEndpoint = "https://other.example/iae")))
        }

    @Test
    fun aBoundSessionRefusesAMissingOrForeignProof() =
        runTest {
            assertEquals(IaeErrors.INVALID_DPOP_PROOF, error(session("jkt-A"), HandleIaeFollowUpArgs("auth", challengeEndpoint = endpoint)))
            assertEquals(IaeErrors.INVALID_DPOP_PROOF, error(session("jkt-A"), HandleIaeFollowUpArgs("auth", challengeEndpoint = endpoint, dpopProof = "proof-B")))
            assertEquals(IaeErrors.INVALID_DPOP_PROOF, error(session("jkt-A"), HandleIaeFollowUpArgs("auth", challengeEndpoint = endpoint, dpopProof = "forged")))
        }

    @Test
    fun theBoundKeyPassesOnToThePresentation() =
        runTest {
            // The DPoP rules pass; the follow-up then refuses only because no presentation was sent.
            assertEquals(IaeErrors.INVALID_REQUEST, error(session("jkt-A"), HandleIaeFollowUpArgs("auth", challengeEndpoint = endpoint, dpopProof = "proof-A")))
            assertEquals(IaeErrors.INVALID_REQUEST, error(session(null), HandleIaeFollowUpArgs("auth", challengeEndpoint = endpoint)))
        }
}
