/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.oauth2.server.authorization.impl.command.token.grant

import com.sphereon.core.api.IdkResult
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
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.TokenRequestData
import com.sphereon.oauth2.server.authorization.command.VerifiedAuthorizationCodeGrant
import com.sphereon.oauth2.server.authorization.command.VerifiedClientCredentialsGrant
import com.sphereon.oauth2.server.authorization.command.VerifiedRefreshTokenGrant
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantCommand
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantCommand
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.GrantHandler
import com.sphereon.oauth2.server.authorization.command.token.HandleTokenRequestArgs
import com.sphereon.oauth2.server.authorization.command.token.VerifiedDeviceCodeGrant
import com.sphereon.oauth2.server.authorization.command.token.VerifyDeviceCodeGrantArgs
import com.sphereon.oauth2.server.authorization.command.token.VerifyDeviceCodeGrantCommand
import com.sphereon.oauth2.server.authorization.impl.provider.NoCredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryAuthorizationCodeStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryClientRegistryImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryDeviceAuthorizationStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryOAuth2BackingStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryTokenStorageImpl
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.TestUserAuthenticationProvider
import com.sphereon.oauth2.server.authorization.audit.NoOpOAuth2AuditEmitter
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock

/**
 * Only the OID4VCI 1.0 §6.1 pre-authorized code grant may be redeemed without a client. Every other grant refuses a token
 * request that names no client with `invalid_client` (RFC 6749 §5.2) before any verifier or minting command runs, instead
 * of continuing with an empty client identifier.
 */
class GrantRequiresClientIdTest {
    private val ctx = OAuth2ServerTestContext("grant-requires-client-id-test", this)

    private fun context(grantType: GrantType, params: GrantParameters) = GrantContext(
        tokenRequest = TokenRequestData(
            grantType = grantType,
            clientId = null,
            clientAuthentication = ClientAuthenticationConfig.Anonymous,
            grantParameters = params,
            httpUrl = "https://as.example.com/token",
        ),
        tenantId = "tenant-test",
        resolvedClientId = null,
        proofJkt = null,
        certThumbprintS256 = null,
        applied = HandleTokenRequestArgs(requestBody = emptyMap(), requestHeaders = emptyMap(), httpUrl = "https://as.example.com/token"),
        serverConfig = OAuth2ServerInstanceConfig(issuer = "https://as.example.com"),
        clientAuthenticationMethod = ClientAuthenticationMethod.NONE,
    )

    private suspend fun assertRefused(handler: GrantHandler, grantType: GrantType, params: GrantParameters) {
        val result = handler.handle(params, context(grantType, params))
        assertTrue(result.isErr, "${grantType.value} must refuse a request without client_id")
        assertEquals("invalid_client", result.error.code, "${grantType.value} must answer invalid_client")
    }

    @Test
    fun authorizationCodeGrantWithoutClientIdIsRefused() = runTest {
        val handler = AuthorizationCodeGrantHandlerImpl(
            authorizationCodeStorage = InMemoryAuthorizationCodeStorageImpl(InMemoryOAuth2BackingStorageImpl()),
            verifyAuthorizationCodeGrant = Unreachable.verifyAuthorizationCode,
            createAccessToken = Unreachable.createAccessToken,
            createRefreshToken = lazy { Unreachable.createRefreshToken },
            createIdToken = lazy { Unreachable.createIdToken },
            createTokenResponse = Unreachable.createTokenResponse,
            credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
            log = ctx.execution.log,
        )
        assertRefused(handler, GrantType.AUTHORIZATION_CODE, GrantParameters.AuthorizationCode(code = "code-1", redirectUri = "https://client.example.com/cb"))
    }

    @Test
    fun refreshTokenGrantWithoutClientIdIsRefused() = runTest {
        val handler = RefreshTokenGrantHandlerImpl(
            tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl()),
            auditEmitter = NoOpOAuth2AuditEmitter,
            verifyRefreshTokenGrant = Unreachable.verifyRefreshToken,
            createAccessToken = Unreachable.createAccessToken,
            createRefreshToken = lazy { Unreachable.createRefreshToken },
            createIdToken = lazy { Unreachable.createIdToken },
            createTokenResponse = Unreachable.createTokenResponse,
            credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
        )
        assertRefused(handler, GrantType.REFRESH_TOKEN, GrantParameters.RefreshToken(refreshToken = "rt-1"))
    }

    @Test
    fun clientCredentialsGrantWithoutClientIdIsRefused() = runTest {
        val handler = ClientCredentialsGrantHandlerImpl(
            verifyClientCredentialsGrant = Unreachable.verifyClientCredentials,
            createAccessToken = Unreachable.createAccessToken,
            createTokenResponse = Unreachable.createTokenResponse,
        )
        assertRefused(handler, GrantType.CLIENT_CREDENTIALS, GrantParameters.ClientCredentials())
    }

    @Test
    fun passwordGrantWithoutClientIdIsRefused() = runTest {
        val handler = PasswordGrantHandlerImpl(
            clientRegistry = InMemoryClientRegistryImpl(InMemoryOAuth2BackingStorageImpl()),
            userAuthenticationProvider = TestUserAuthenticationProvider(),
            createAccessToken = Unreachable.createAccessToken,
            createRefreshToken = lazy { Unreachable.createRefreshToken },
            createIdToken = lazy { Unreachable.createIdToken },
            createTokenResponse = Unreachable.createTokenResponse,
        )
        assertRefused(handler, GrantType.PASSWORD, GrantParameters.Password(username = "alice", password = "alice-secret"))
    }

    @Test
    fun deviceCodeGrantWithoutClientIdIsRefused() = runTest {
        val handler = DeviceCodeGrantHandlerImpl(
            verifyDeviceCodeGrantCommand = Unreachable.verifyDeviceCode,
            deviceAuthorizationStorage = InMemoryDeviceAuthorizationStorageImpl(InMemoryOAuth2BackingStorageImpl()),
            clock = Clock.System,
            createAccessToken = Unreachable.createAccessToken,
            createRefreshToken = lazy { Unreachable.createRefreshToken },
            createIdToken = lazy { Unreachable.createIdToken },
            createTokenResponse = Unreachable.createTokenResponse,
            clientRegistry = InMemoryClientRegistryImpl(InMemoryOAuth2BackingStorageImpl()),
        )
        assertRefused(handler, GrantType.DEVICE_CODE, GrantParameters.DeviceCode(deviceCode = "device-1"))
    }

    /** Commands the refusal must never reach: a request without a client is refused before verification or minting. */
    private object Unreachable {
        private fun reached(command: String): Nothing = throw AssertionError("$command must not run for a request without client_id")

        val verifyAuthorizationCode = object : VerifyAuthorizationCodeGrantCommand {
            override val inputTypeToken = typeToken<VerifyAuthorizationCodeGrantArgs>()
            override val outputTypeToken = typeToken<VerifiedAuthorizationCodeGrant>()
            override val isEnabled = true
            override suspend fun execute(args: VerifyAuthorizationCodeGrantArgs): IdkResult<VerifiedAuthorizationCodeGrant, IdkError> =
                reached("verifyAuthorizationCodeGrant")
        }
        val verifyRefreshToken = object : VerifyRefreshTokenGrantCommand {
            override val inputTypeToken = typeToken<VerifyRefreshTokenGrantArgs>()
            override val outputTypeToken = typeToken<VerifiedRefreshTokenGrant>()
            override val isEnabled = true
            override suspend fun execute(args: VerifyRefreshTokenGrantArgs): IdkResult<VerifiedRefreshTokenGrant, IdkError> =
                reached("verifyRefreshTokenGrant")
        }
        val verifyClientCredentials = object : VerifyClientCredentialsGrantCommand {
            override val inputTypeToken = typeToken<VerifyClientCredentialsGrantArgs>()
            override val outputTypeToken = typeToken<VerifiedClientCredentialsGrant>()
            override val isEnabled = true
            override suspend fun execute(args: VerifyClientCredentialsGrantArgs): IdkResult<VerifiedClientCredentialsGrant, IdkError> =
                reached("verifyClientCredentialsGrant")
        }
        val verifyDeviceCode = object : VerifyDeviceCodeGrantCommand {
            override val inputTypeToken = typeToken<VerifyDeviceCodeGrantArgs>()
            override val outputTypeToken = typeToken<VerifiedDeviceCodeGrant>()
            override val isEnabled = true
            override suspend fun execute(args: VerifyDeviceCodeGrantArgs): IdkResult<VerifiedDeviceCodeGrant, IdkError> =
                reached("verifyDeviceCodeGrant")
        }
        val createAccessToken = object : CreateAccessTokenCommand {
            override val inputTypeToken = typeToken<CreateAccessTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true
            override suspend fun execute(args: CreateAccessTokenArgs): IdkResult<StringResult, IdkError> = reached("createAccessToken")
        }
        val createRefreshToken = object : CreateRefreshTokenCommand {
            override val inputTypeToken = typeToken<CreateRefreshTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true
            override suspend fun execute(args: CreateRefreshTokenArgs): IdkResult<StringResult, IdkError> = reached("createRefreshToken")
        }
        val createIdToken = object : CreateIdTokenCommand {
            override val inputTypeToken = typeToken<CreateIdTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true
            override suspend fun execute(args: CreateIdTokenArgs): IdkResult<StringResult, IdkError> = reached("createIdToken")
        }
        val createTokenResponse = object : CreateTokenResponseCommand {
            override val inputTypeToken = typeToken<CreateTokenResponseArgs>()
            override val outputTypeToken = typeToken<TokenResponse>()
            override val isEnabled = true
            override suspend fun execute(args: CreateTokenResponseArgs): IdkResult<TokenResponse, IdkError> = reached("createTokenResponse")
        }
    }
}
