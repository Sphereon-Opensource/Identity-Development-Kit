/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.oauth2.server.authorization.impl.command.token.grant

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.StringResult
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.TokenRequestData
import com.sphereon.oauth2.server.authorization.command.VerifiedClientAuthorization
import com.sphereon.oauth2.server.authorization.command.VerifiedClientCredentialsGrant
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.HandleTokenRequestArgs
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A client_credentials access token states how the workload proved itself on this request, as RFC 8176 `amr`: `pop`
 * for a key (RFC 7523 `private_key_jwt`, RFC 8705 mTLS), plus `hwk` only for a key whose hardware binding was verified
 * at registration. A shared secret or an unknown method states nothing.
 */
class ClientCredentialsClientAuthenticationAmrTest {
    @Test
    fun theAmrTableStatesOnlyWhatTheClientAuthenticationProved() {
        fun amr(method: ClientAuthenticationMethod?, hardwareBound: Boolean) =
            authorization(method, hardwareBound).authenticationAmr()

        // These prove a key from the registered JWKS, which verified custody covers.
        listOf(ClientAuthenticationMethod.PRIVATE_KEY_JWT, ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH).forEach { method ->
            assertEquals(listOf("pop"), amr(method, hardwareBound = false), "$method with an unverified key")
            assertEquals(listOf("pop", "hwk"), amr(method, hardwareBound = true), "$method with verified hardware custody")
        }
        // PKI mTLS proves a key from any certificate the CA issued for the subject; no registration covers it.
        assertEquals(listOf("pop"), amr(ClientAuthenticationMethod.TLS_CLIENT_AUTH, hardwareBound = false))
        assertEquals(listOf("pop"), amr(ClientAuthenticationMethod.TLS_CLIENT_AUTH, hardwareBound = true))

        val provesNothing =
            listOf(
                ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                ClientAuthenticationMethod.CLIENT_SECRET_POST,
                ClientAuthenticationMethod.CLIENT_SECRET_JWT,
                ClientAuthenticationMethod.NONE,
                ClientAuthenticationMethod.ATTEST_JWT_CLIENT_AUTH,
                null,
            )
        provesNothing.forEach { method ->
            listOf(false, true).forEach { hardwareBound ->
                assertTrue(amr(method, hardwareBound).isEmpty(), "$method with hardwareBound=$hardwareBound must state no amr")
            }
        }
    }

    @Test
    fun aHardwareBoundKeyUsedForPrivateKeyJwtGivesPopAndHwk() =
        runTest {
            val minted = issue(authorization(ClientAuthenticationMethod.PRIVATE_KEY_JWT, hardwareBound = true))
            assertEquals(listOf("pop", "hwk"), minted.amr)
        }

    @Test
    fun anUnverifiedKeyUsedForMutualTlsGivesPopOnly() =
        runTest {
            val minted = issue(authorization(ClientAuthenticationMethod.TLS_CLIENT_AUTH, hardwareBound = false))
            assertEquals(listOf("pop"), minted.amr)
        }

    @Test
    fun aClientSecretGivesNoAmrEvenWhenTheRegisteredKeysAreHardwareBound() =
        runTest {
            val minted = issue(authorization(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, hardwareBound = true))
            assertTrue(minted.amr.isNullOrEmpty())
        }

    @Test
    fun aRegistrationLookedUpWithoutAuthenticatingStatesNothing() =
        runTest {
            val minted = issue(authorization(method = null, hardwareBound = true))
            assertTrue(minted.amr.isNullOrEmpty())
        }

    @Test
    fun anotherClientsAuthenticationFactsAreNeverStated() =
        runTest {
            val other =
                authorization(ClientAuthenticationMethod.PRIVATE_KEY_JWT, hardwareBound = true).copy(clientId = "other-workload")
            val minted = issue(trusted = null, inContext = other)
            assertNull(minted.amr?.takeIf { it.isNotEmpty() })
        }

    private fun authorization(
        method: ClientAuthenticationMethod?,
        hardwareBound: Boolean,
    ) = VerifiedClientAuthorization(
        clientId = CLIENT_ID,
        grantTypes = listOf(GrantType.CLIENT_CREDENTIALS),
        defaultAccessTokenAudience = AUDIENCE,
        registeredKeysHardwareBound = hardwareBound,
        authenticationMethod = method,
    )

    private suspend fun issue(
        trusted: VerifiedClientAuthorization?,
        inContext: VerifiedClientAuthorization? = trusted,
    ): CreateAccessTokenArgs {
        val recorder = RecordingCreateAccessToken()
        val handler =
            ClientCredentialsGrantHandlerImpl(
                verifyClientCredentialsGrant = GrantedForClient,
                createAccessToken = recorder,
                createTokenResponse = PlainTokenResponse,
            )
        val params = GrantParameters.ClientCredentials()
        val result = handler.handleTrusted(params, context(params, inContext), trusted)
        assertTrue(result.isOk, "issuance must succeed: ${if (result.isErr) result.error else ""}")
        return recorder.args ?: throw AssertionError("no access token was minted")
    }

    private fun context(
        params: GrantParameters,
        clientAuthorization: VerifiedClientAuthorization?,
    ) = GrantContext(
        tokenRequest =
            TokenRequestData(
                grantType = GrantType.CLIENT_CREDENTIALS,
                clientId = CLIENT_ID,
                clientAuthentication = ClientAuthenticationConfig.None(CLIENT_ID),
                grantParameters = params,
                httpUrl = "https://as.example.com/token",
            ),
        tenantId = "tenant-test",
        resolvedClientId = CLIENT_ID,
        proofJkt = null,
        certThumbprintS256 = null,
        applied = HandleTokenRequestArgs(requestBody = emptyMap(), requestHeaders = emptyMap(), httpUrl = "https://as.example.com/token"),
        serverConfig = OAuth2ServerInstanceConfig(issuer = "https://as.example.com"),
        clientAuthorization = clientAuthorization,
        clientAuthenticationMethod = clientAuthorization?.authenticationMethod,
    )

    private class RecordingCreateAccessToken : CreateAccessTokenCommand {
        var args: CreateAccessTokenArgs? = null
        override val inputTypeToken = typeToken<CreateAccessTokenArgs>()
        override val outputTypeToken = typeToken<StringResult>()
        override val isEnabled = true

        override suspend fun execute(args: CreateAccessTokenArgs): IdkResult<StringResult, IdkError> {
            this.args = args
            return Ok(StringResult("access-token"))
        }
    }

    private object GrantedForClient : VerifyClientCredentialsGrantCommand {
        override val inputTypeToken = typeToken<VerifyClientCredentialsGrantArgs>()
        override val outputTypeToken = typeToken<VerifiedClientCredentialsGrant>()
        override val isEnabled = true

        override suspend fun execute(args: VerifyClientCredentialsGrantArgs): IdkResult<VerifiedClientCredentialsGrant, IdkError> =
            Ok(VerifiedClientCredentialsGrant(subject = args.clientId, clientId = args.clientId, audience = listOf(AUDIENCE)))
    }

    private object PlainTokenResponse : CreateTokenResponseCommand {
        override val inputTypeToken = typeToken<CreateTokenResponseArgs>()
        override val outputTypeToken = typeToken<TokenResponse>()
        override val isEnabled = true

        override suspend fun execute(args: CreateTokenResponseArgs): IdkResult<TokenResponse, IdkError> =
            Ok(TokenResponse(accessToken = args.accessToken, tokenType = args.tokenType))
    }

    private companion object {
        const val CLIENT_ID = "workload-1"
        const val AUDIENCE = "https://api.example.com"
    }
}
