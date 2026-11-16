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
import com.sphereon.oauth2.server.authorization.command.VerifiedPreAuthCodeGrant
import com.sphereon.oauth2.server.authorization.command.VerifyPreAuthCodeArgs
import com.sphereon.oauth2.server.authorization.command.VerifyPreAuthorizedCodeGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.HandleTokenRequestArgs
import com.sphereon.oauth2.server.authorization.provider.CredentialIssuerAudience
import com.sphereon.oauth2.server.authorization.provider.CredentialIssuerAudienceResolver
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import com.sphereon.oauth2.common.model.PreAuthorizedAnonymousAccess
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * RFC 9068 section 2.2 makes `sub` and `client_id` REQUIRED in every JWT access token. OID4VCI 1.0 section 6.1 lets a wallet
 * redeem a pre-authorized code without client authentication. These cases pin what the pre-authorized grant names as the
 * token's subject and client in each situation; neither is ever empty, and the subject never equals the client id.
 */
class PreAuthorizedCodeGrantAccessTokenClaimsTest {
    private class Harness(boundSubject: String?) {
        var minted: CreateAccessTokenArgs? = null
        val handler = PreAuthorizedCodeGrantHandlerImpl(
            verifyPreAuthorizedCodeGrant = object : VerifyPreAuthorizedCodeGrantCommand {
                override val inputTypeToken = typeToken<VerifyPreAuthCodeArgs>()
                override val outputTypeToken = typeToken<VerifiedPreAuthCodeGrant>()
                override val isEnabled = true
                override suspend fun execute(args: VerifyPreAuthCodeArgs): IdkResult<VerifiedPreAuthCodeGrant, IdkError> =
                    Ok(VerifiedPreAuthCodeGrant(sessionId = "session-42", subject = boundSubject, credentialConfigurationIds = emptyList(),
                        issuerIdentifier = "https://issuer.example.com", useCredentialIdentifiers = false))
            },
            createAccessToken = object : CreateAccessTokenCommand {
                override val inputTypeToken = typeToken<CreateAccessTokenArgs>()
                override val outputTypeToken = typeToken<StringResult>()
                override val isEnabled = true
                override suspend fun execute(args: CreateAccessTokenArgs): IdkResult<StringResult, IdkError> {
                    minted = args
                    return Ok(StringResult(value = "AT"))
                }
            },
            createTokenResponse = object : CreateTokenResponseCommand {
                override val inputTypeToken = typeToken<CreateTokenResponseArgs>()
                override val outputTypeToken = typeToken<TokenResponse>()
                override val isEnabled = true
                override suspend fun execute(args: CreateTokenResponseArgs): IdkResult<TokenResponse, IdkError> =
                    Ok(TokenResponse(accessToken = args.accessToken, tokenType = args.tokenType))
            },
            credentialIssuerAudienceResolver = object : CredentialIssuerAudienceResolver {
                override suspend fun boundCredentialIssuers(): List<CredentialIssuerAudience> = emptyList()
            },
        )
    }

    private fun context(requestClientId: String?, method: ClientAuthenticationMethod?, resolvedClientId: String? = requestClientId) = GrantContext(
        tokenRequest = TokenRequestData(
            grantType = GrantType.PRE_AUTHORIZED_CODE,
            clientId = requestClientId,
            clientAuthentication = ClientAuthenticationConfig.Anonymous,
            grantParameters = GrantParameters.PreAuthorizedCode(preAuthorizedCode = "code-1"),
            httpUrl = "https://as.example.com/token",
        ),
        tenantId = "tenant-test",
        resolvedClientId = resolvedClientId,
        proofJkt = null,
        certThumbprintS256 = null,
        applied = HandleTokenRequestArgs(requestBody = emptyMap(), requestHeaders = emptyMap(), httpUrl = "https://as.example.com/token"),
        serverConfig = OAuth2ServerInstanceConfig(issuer = "https://as.example.com"),
        clientAuthenticationMethod = method,
    )

    private suspend fun mint(boundSubject: String?, context: GrantContext): CreateAccessTokenArgs {
        val harness = Harness(boundSubject)
        assertTrue(harness.handler.handle(GrantParameters.PreAuthorizedCode(preAuthorizedCode = "code-1"), context).isOk)
        return harness.minted!!
    }

    @Test
    fun anAnonymousRedemptionWithoutClientIdNamesTheAnonymousClientAndTheIssuance() = runTest {
        val args = mint(null, context(null,ClientAuthenticationMethod.NONE))
        assertEquals(PreAuthorizedCodeGrantHandlerImpl.ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID, args.clientId)
        assertEquals("pre-authorized:session-42", args.subject)
    }

    @Test
    fun anAnonymousRedemptionNeverAssertsTheClientIdItClaimed() = runTest {
        // OID4VCI lets an anonymous wallet send a bare client_id; it is not authenticated, so the token does not assert it.
        val args = mint(null, context("admin-console", ClientAuthenticationMethod.NONE))
        assertEquals(PreAuthorizedCodeGrantHandlerImpl.ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID, args.clientId)
        assertEquals("pre-authorized:session-42", args.subject)
    }

    @Test
    fun anAnonymousRedemptionKeepsTheClaimedClientIdOnlyAsAnInternalClaim() = runTest {
        val args = mint(null, context("wallet-e2e", ClientAuthenticationMethod.NONE))
        assertEquals(PreAuthorizedCodeGrantHandlerImpl.ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID, args.clientId)
        assertEquals("wallet-e2e", args.additionalClaims[PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM])
        assertTrue(PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM.startsWith("oid4vci.internal."), "kept out of the JWT")
    }

    @Test
    fun noClaimedClientIdIsRecordedWithoutOneOrForAnAuthenticatedClient() = runTest {
        val anonymous = mint(null, context(null, ClientAuthenticationMethod.NONE))
        assertFalse(PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM in anonymous.additionalClaims)
        val attested = mint(null, context("wallet-provider-app", ClientAuthenticationMethod.ATTEST_JWT_CLIENT_AUTH))
        assertFalse(PreAuthorizedAnonymousAccess.CLAIMED_CLIENT_ID_CLAIM in attested.additionalClaims)
    }

    @Test
    fun anOfferBoundSubjectIsTheTokenSubject() = runTest {
        val args = mint("holder-7", context(null,ClientAuthenticationMethod.NONE))
        assertEquals("holder-7", args.subject)
        assertEquals(PreAuthorizedCodeGrantHandlerImpl.ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID, args.clientId)
    }

    @Test
    fun anAuthenticatedWalletIsTheClientAndNeverTheSubject() = runTest {
        // A verified wallet attestation resolves the client id from the attestation's subject.
        val attested = mint(null, context(null,ClientAuthenticationMethod.ATTEST_JWT_CLIENT_AUTH, resolvedClientId = "wallet-provider-app"))
        assertEquals("wallet-provider-app", attested.clientId)
        assertEquals("pre-authorized:session-42", attested.subject)
        assertNotEquals(attested.clientId, attested.subject, "a pre-authorized token must never look like the client's own token")

        val bound = mint("holder-7", context("wallet-provider-app", ClientAuthenticationMethod.ATTEST_JWT_CLIENT_AUTH))
        assertEquals("wallet-provider-app", bound.clientId)
        assertEquals("holder-7", bound.subject)
    }

    @Test
    fun aBlankBoundSubjectFallsBackToTheIssuanceAndAnUnrecordedMethodCountsAsAnonymous() = runTest {
        val args = mint(" ", context("wallet-provider-app", null))
        assertEquals("pre-authorized:session-42", args.subject)
        assertEquals(PreAuthorizedCodeGrantHandlerImpl.ANONYMOUS_PRE_AUTHORIZED_CLIENT_ID, args.clientId)
    }
}
