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

package com.sphereon.oauth2.server.authorization.impl.authzdetails

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.StringResult
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import com.sphereon.oauth2.common.config.FeaturePolicy
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.common.model.PkceMethod
import com.sphereon.oauth2.common.model.ResponseType
import com.sphereon.oauth2.common.model.TokenResponse
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailOutcome
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsEndpoint
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsRequestContext
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsTypeHandler
import com.sphereon.oauth2.server.authorization.claims.ContributedClaim
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContext
import com.sphereon.oauth2.server.authorization.claims.TokenClaimsContributor
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.command.AuthorizationRequestData
import com.sphereon.oauth2.server.authorization.command.BuildServerMetadataArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateAccessTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateIdTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenArgs
import com.sphereon.oauth2.server.authorization.command.CreateRefreshTokenCommand
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseArgs
import com.sphereon.oauth2.server.authorization.command.CreateTokenResponseCommand
import com.sphereon.oauth2.server.authorization.command.GrantParameters
import com.sphereon.oauth2.server.authorization.command.IntrospectTokenArgs
import com.sphereon.oauth2.server.authorization.command.TokenRequestData
import com.sphereon.oauth2.server.authorization.command.VerifiedAuthorizationCodeGrant
import com.sphereon.oauth2.server.authorization.command.VerifiedRefreshTokenGrant
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyAuthorizationCodeGrantCommand
import com.sphereon.oauth2.server.authorization.command.VerifyClientCredentialsGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyPushedAuthorizationRequestArgs
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantArgs
import com.sphereon.oauth2.server.authorization.command.VerifyRefreshTokenGrantCommand
import com.sphereon.oauth2.server.authorization.command.token.GrantContext
import com.sphereon.oauth2.server.authorization.command.token.HandleTokenRequestArgs
import com.sphereon.oauth2.server.authorization.impl.claims.TokenClaimContributions
import com.sphereon.oauth2.server.authorization.impl.command.authorization.Oid4vciUnregisteredWalletAdmissionRule
import com.sphereon.oauth2.server.authorization.impl.command.authorization.VerifyAuthorizationRequestCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.discovery.BuildServerMetadataCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.introspection.AuthServerIntrospectTokenCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.introspection.InternalIntrospectionClientAuthorizer
import com.sphereon.oauth2.server.authorization.impl.command.par.VerifyPushedAuthorizationRequestCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.VerifyClientCredentialsGrantCommandImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.grant.AuthorizationCodeGrantHandlerImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.grant.ClientCredentialsGrantHandlerImpl
import com.sphereon.oauth2.server.authorization.impl.command.token.grant.RefreshTokenGrantHandlerImpl
import com.sphereon.oauth2.server.authorization.impl.config.RecordingSessionLogService
import com.sphereon.oauth2.server.authorization.impl.provider.NoCredentialIssuerAudienceResolver
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryAuthorizationCodeStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryOAuth2BackingStorageImpl
import com.sphereon.oauth2.server.authorization.impl.storage.memory.InMemoryTokenStorageImpl
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import com.sphereon.oauth2.server.authorization.impl.testutil.StubBuildSignedAuthorizationServerMetadataCommand
import com.sphereon.oauth2.server.authorization.impl.testutil.StubClientRegistry
import com.sphereon.oauth2.server.authorization.impl.testutil.TestOAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.impl.testutil.fixedAsInstanceIdProvider
import com.sphereon.oauth2.server.authorization.impl.testutil.fixedSigningIdentifierResolver
import com.sphereon.oauth2.server.authorization.model.AccessTokenData
import com.sphereon.oauth2.server.authorization.model.AuthorizationCodeData
import com.sphereon.oauth2.server.authorization.model.ClientRegistration
import com.sphereon.oauth2.server.authorization.model.ClientType
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/**
 * RFC 9396 processing: the type registry, client policy, request validation at the authorization and pushed
 * authorization endpoints, authorization for the subject, the token endpoint for authorization code, refresh and
 * client credentials grants, the token response member, the access-token claim, introspection and metadata.
 */
class AuthorizationDetailsProcessorTest {
    private val ctx = OAuth2ServerTestContext("authorization-details-test", this)

    /**
     * An `example` type: fields `type`, `identifier` (required) and `locations`. Authorization refuses the subject
     * `denied`, and enriches the detail with the informational `granted_to` field.
     */
    private class ExampleHandler : AuthorizationDetailsTypeHandler {
        override val type: String = EXAMPLE
        override val informationalFields: Set<String> = setOf("granted_to")
        val seenSubjects = mutableListOf<String>()

        override suspend fun validate(
            detail: JsonObject,
            context: AuthorizationDetailsRequestContext,
        ): IdkResult<AuthorizationDetailOutcome, IdkError> {
            if ((detail.keys - setOf("type", "identifier", "locations")).isNotEmpty()) return Ok(AuthorizationDetailOutcome.reject("unknown field"))
            if (detail["identifier"] !is JsonPrimitive) return Ok(AuthorizationDetailOutcome.reject("identifier required"))
            return Ok(AuthorizationDetailOutcome.accept(detail))
        }

        override suspend fun authorize(
            detail: JsonObject,
            context: AuthorizationDetailsGrantContext,
        ): IdkResult<AuthorizationDetailOutcome, IdkError> {
            seenSubjects += context.subject
            if (context.subject == "denied") return Ok(AuthorizationDetailOutcome.reject("not for this subject"))
            return Ok(AuthorizationDetailOutcome.accept(JsonObject(detail + ("granted_to" to JsonPrimitive(context.subject)))))
        }
    }

    /** Records the authorization details a token claim contributor receives. */
    private class RecordingContributor : TokenClaimsContributor {
        override val id: String = "recording"
        val seen = mutableListOf<TokenClaimsContext>()

        override suspend fun contribute(context: TokenClaimsContext): IdkResult<List<ContributedClaim>, IdkError> {
            seen += context
            return Ok(emptyList())
        }
    }

    private fun example(
        identifier: String,
        locations: List<String>? = null,
    ): JsonObject =
        buildJsonObject {
            put("type", EXAMPLE)
            put("identifier", identifier)
            locations?.let { put("locations", JsonArray(it.map { location -> JsonPrimitive(location) })) }
        }

    private fun processor(
        handler: ExampleHandler = ExampleHandler(),
        configuredTypes: List<String>? = null,
    ) = AuthorizationDetailsProcessor(
        setOf(handler, OpenIdCredentialAuthorizationDetailsHandler()),
        TestOAuth2ServersConfigProvider(
            OAuth2ServersConfig(servers = mapOf("default" to OAuth2ServerInstanceConfig(authorizationDetailsTypesSupported = configuredTypes))),
        ),
    )

    private fun client(types: Set<String>? = null) =
        ClientRegistration(
            clientId = CLIENT_ID,
            clientType = ClientType.CONFIDENTIAL,
            grantTypes = listOf(GrantType.AUTHORIZATION_CODE, GrantType.CLIENT_CREDENTIALS, GrantType.REFRESH_TOKEN),
            responseTypes = listOf(ResponseType.CODE),
            redirectUris = listOf(REDIRECT_URI),
            tokenEndpointAuthMethod = ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
            defaultAccessTokenAudience = AUDIENCE,
            authorizationDetailsTypes = types,
        )

    private fun requestContext(client: ClientRegistration = client()) =
        AuthorizationDetailsRequestContext(
            endpoint = AuthorizationDetailsEndpoint.AUTHORIZATION,
            tenantId = "tenant-1",
            serverId = "default",
            client = client,
            grantType = "authorization_code",
            scopes = emptySet(),
        )

    private fun json(vararg details: JsonObject): String = JsonArray(details.toList()).toString()

    @Test
    fun theRegistryDispatchesByTypeAndRefusesUnknownTypesAndMalformedInput() =
        runTest {
            val processor = processor()
            val validated = processor.validateRequest(json(example("a")), requestContext())
            assertEquals(listOf(example("a")), validated.value)

            for (raw in listOf(
                json(buildJsonObject { put("type", "unknown_type") }),
                "not-json",
                """{"type":"example"}""",
                """[{"identifier":"a"}]""",
                json(buildJsonObject { put("type", EXAMPLE); put("identifier", "a"); put("extra", "x") }),
            )) {
                val refused = processor.validateRequest(raw, requestContext())
                assertTrue(refused.isErr, raw)
                assertEquals("invalid_authorization_details", refused.error.code, raw)
            }
            assertTrue(processor.validateRequest(null, requestContext()).value.isEmpty())
        }

    @Test
    fun aClientMayOnlyUseTheTypesItIsRegisteredForWhenItDeclaresThem() =
        runTest {
            val processor = processor()
            val restricted = requestContext(client(types = setOf(OpenIdCredentialAuthorizationDetailsHandler.TYPE)))
            assertEquals("invalid_authorization_details", processor.validateRequest(json(example("a")), restricted).error.code)
            assertTrue(processor.validateRequest(json(example("a")), requestContext(client(types = setOf(EXAMPLE)))).isOk)
            assertTrue(processor.validateRequest(json(example("a")), requestContext(client(types = null))).isOk, "no declaration means every supported type")
        }

    @Test
    fun theConfiguredListNarrowsTheSupportedTypes() =
        runTest {
            val narrowed = processor(configuredTypes = listOf(OpenIdCredentialAuthorizationDetailsHandler.TYPE))
            assertEquals(listOf(OpenIdCredentialAuthorizationDetailsHandler.TYPE), narrowed.supportedTypes())
            assertEquals("invalid_authorization_details", narrowed.validateRequest(json(example("a")), requestContext()).error.code)
            assertEquals(listOf(EXAMPLE, OpenIdCredentialAuthorizationDetailsHandler.TYPE), processor().supportedTypes())
        }

    @Test
    fun authorizationRefusesNarrowsAndEnrichesPerSubject() =
        runTest {
            val processor = processor()
            val granted = processor.authorize(listOf(example("a")), grantContext(subject = "user-1")).value
            assertEquals(JsonPrimitive("user-1"), granted.single()["granted_to"])
            assertEquals("invalid_authorization_details", processor.authorize(listOf(example("a")), grantContext(subject = "denied")).error.code)
        }

    @Test
    fun aTokenRequestMayOnlySelectASubsetOfTheGrant() =
        runTest {
            val processor = processor()
            val granted = processor.authorize(listOf(example("a"), example("b")), grantContext()).value
            assertEquals(listOf(granted[1]), processor.select(listOf(example("b")), granted, CLIENT_ID).value)
            assertEquals(granted, processor.select(emptyList(), granted, CLIENT_ID).value)
            assertEquals("invalid_authorization_details", processor.select(listOf(example("c")), granted, CLIENT_ID).error.code)
        }

    @Test
    fun openIdCredentialRequestsFollowOid4vci() =
        runTest {
            val processor = processor()
            val valid = """[{"type":"openid_credential","credential_configuration_id":"pid","locations":["https://issuer.example"]}]"""
            assertTrue(processor.validateRequest(valid, requestContext()).isOk)
            val missing = """[{"type":"openid_credential"}]"""
            assertTrue(processor.validateRequest(missing, requestContext()).isErr)
            val legacyFormat = """[{"type":"openid_credential","format":"jwt_vc_json","credential_configuration_id":"pid"}]"""
            assertTrue(processor.validateRequest(legacyFormat, requestContext()).isErr, "format is not an OID4VCI 1.0 field")
            val restricted = requestContext(client().copy(credentialConfigurationIds = setOf("mdl")))
            assertTrue(processor.validateRequest(valid, restricted).isErr, "credential configuration allow-list")
        }

    @Test
    fun theAuthorizationEndpointNormalisesTheValidatedDetailsIntoTheRequest() =
        runTest {
            val command =
                VerifyAuthorizationRequestCommandImpl(
                    ctx.execution,
                    StubClientRegistry(mapOf(CLIENT_ID to client())),
                    TestOAuth2ServersConfigProvider(OAuth2ServersConfig()),
                    emptySet(),
                    NoCredentialIssuerAudienceResolver(),
                    Oid4vciUnregisteredWalletAdmissionRule(),
                    fixedAsInstanceIdProvider(),
                    processor(),
                )
            val verified = command.execute(authorizationRequest(""" [ {"type":"example","identifier":"a"} ] """)).value
            assertEquals(json(example("a")), verified.request.additionalParameters[AUTHORIZATION_DETAILS])
            assertEquals("invalid_authorization_details", command.execute(authorizationRequest(json(buildJsonObject { put("type", "nope") }))).error.code)
        }

    @Test
    fun aPushedAuthorizationRequestIsValidatedAndStoredNormalised() =
        runTest {
            val command =
                VerifyPushedAuthorizationRequestCommandImpl(
                    ctx.execution,
                    StubClientRegistry(mapOf(CLIENT_ID to client())),
                    TestOAuth2ServersConfigProvider(OAuth2ServersConfig()),
                    NoCredentialIssuerAudienceResolver(),
                    Oid4vciUnregisteredWalletAdmissionRule(),
                    fixedAsInstanceIdProvider(),
                    processor(),
                )
            val verified = command.execute(VerifyPushedAuthorizationRequestArgs(authorizationRequest(json(example("a"))), CLIENT_ID)).value
            assertEquals(json(example("a")), verified.request.additionalParameters[AUTHORIZATION_DETAILS])
            val refused = command.execute(VerifyPushedAuthorizationRequestArgs(authorizationRequest(json(buildJsonObject { put("type", "nope") })), CLIENT_ID))
            assertEquals("invalid_authorization_details", refused.error.code)
        }

    @Test
    fun theAuthorizationCodeGrantReturnsAndEmbedsTheGrantedDetails() =
        runTest {
            val processor = processor()
            val granted = processor.authorize(listOf(example("a"), example("b", locations = listOf("https://elsewhere.example"))), grantContext()).value
            val recording = RecordingContributor()
            val captured = mutableListOf<CreateAccessTokenArgs>()
            val capturedRefresh = mutableListOf<CreateRefreshTokenArgs>()
            val handler =
                AuthorizationCodeGrantHandlerImpl(
                    authorizationCodeStorage = InMemoryAuthorizationCodeStorageImpl(InMemoryOAuth2BackingStorageImpl()),
                    verifyAuthorizationCodeGrant = codeVerifier(AuthorizationDetailsProcessor.encode(granted)!!),
                    createAccessToken = capturingAccessToken(captured),
                    createRefreshToken = lazy { capturingRefreshToken(capturedRefresh) },
                    createIdToken = lazy { idTokens() },
                    createTokenResponse = tokenResponses(),
                    credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
                    log = RecordingSessionLogService(),
                    tokenClaims = TokenClaimContributions.standalone(setOf(recording)),
                    authorizationDetailsProcessor = processor,
                )
            val context = grantContextFor(GrantParameters.AuthorizationCode(code = "code-1", redirectUri = REDIRECT_URI))
            val response = handler.handle(context.tokenRequest.grantParameters, context).value

            // Section 7: the token response carries everything assigned to the token.
            assertEquals(JsonArray(granted), response.authorizationDetails)
            // Section 9.1: the access token carries only what is meant for its audience.
            assertEquals(JsonArray(listOf(granted[0])), captured.single().additionalClaims[AUTHORIZATION_DETAILS])
            assertEquals(granted, recording.seen.first().authorizationDetails)
            // The refresh token keeps the full grant.
            assertEquals(AuthorizationDetailsProcessor.encode(granted), capturedRefresh.single().authorizationDetails)

            // Section 6: a token request may narrow the grant; asking for more is refused.
            val narrowed =
                handler.handle(
                    GrantParameters.AuthorizationCode(code = "code-1", redirectUri = REDIRECT_URI, authorizationDetails = json(example("a"))),
                    context,
                ).value
            assertEquals(JsonArray(listOf(granted[0])), narrowed.authorizationDetails)
            val exceeding =
                handler.handle(
                    GrantParameters.AuthorizationCode(code = "code-1", redirectUri = REDIRECT_URI, authorizationDetails = json(example("z"))),
                    context,
                )
            assertEquals("invalid_authorization_details", exceeding.error.code)
        }

    @Test
    fun scopeAuthorizedCredentialConfigurationsStillMintOpenIdCredentialDetails() =
        runTest {
            val captured = mutableListOf<CreateAccessTokenArgs>()
            val handler =
                AuthorizationCodeGrantHandlerImpl(
                    authorizationCodeStorage = InMemoryAuthorizationCodeStorageImpl(InMemoryOAuth2BackingStorageImpl()),
                    verifyAuthorizationCodeGrant = codeVerifier(null, mapOf(CREDENTIAL_CONFIGURATION_IDS to listOf("pid"), "issuer_state" to "offer-1")),
                    createAccessToken = capturingAccessToken(captured),
                    createRefreshToken = lazy { capturingRefreshToken(mutableListOf()) },
                    createIdToken = lazy { idTokens() },
                    createTokenResponse = tokenResponses(),
                    credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
                    log = RecordingSessionLogService(),
                    authorizationDetailsProcessor = processor(),
                )
            val context = grantContextFor(GrantParameters.AuthorizationCode(code = "code-1", redirectUri = REDIRECT_URI))
            val detail = handler.handle(context.tokenRequest.grantParameters, context).value.authorizationDetails!!.jsonArray.single().jsonObject
            assertEquals("openid_credential", detail["type"]?.jsonPrimitive?.content)
            assertEquals("pid", detail["credential_configuration_id"]?.jsonPrimitive?.content)
            val identifier = detail["credential_identifiers"]!!.jsonArray.single().jsonPrimitive.content
            assertTrue(identifier.startsWith("urn:vdx:oid4vci:credential:offer-1:"))
        }

    @Test
    fun clientCredentialsTakeTheirDetailsFromTheTokenRequestUnderClientPolicy() =
        runTest {
            val example = ExampleHandler()
            val processor = processor(example)
            val verifier =
                VerifyClientCredentialsGrantCommandImpl(
                    ctx.execution,
                    StubClientRegistry(mapOf(CLIENT_ID to client(types = setOf(EXAMPLE)))),
                    fixedAsInstanceIdProvider(),
                    TestOAuth2ServersConfigProvider(OAuth2ServersConfig()),
                    processor,
                )
            val captured = mutableListOf<CreateAccessTokenArgs>()
            val handler =
                ClientCredentialsGrantHandlerImpl(
                    verifyClientCredentialsGrant = verifier,
                    createAccessToken = capturingAccessToken(captured),
                    createTokenResponse = tokenResponses(),
                    authorizationDetailsProcessor = processor,
                )
            val params = GrantParameters.ClientCredentials(authorizationDetails = json(example("a")))
            val response = handler.handle(params, grantContextFor(params, GrantType.CLIENT_CREDENTIALS)).value
            val issued = response.authorizationDetails!!.jsonArray.single().jsonObject
            assertEquals(JsonPrimitive(CLIENT_ID), issued["granted_to"], "authorized with the client as the subject")
            assertEquals(JsonArray(listOf(issued)), captured.single().additionalClaims[AUTHORIZATION_DETAILS])
            assertEquals(listOf(CLIENT_ID), example.seenSubjects)

            val openIdOnly =
                VerifyClientCredentialsGrantCommandImpl(
                    ctx.execution,
                    StubClientRegistry(mapOf(CLIENT_ID to client(types = setOf(OpenIdCredentialAuthorizationDetailsHandler.TYPE)))),
                    fixedAsInstanceIdProvider(),
                    TestOAuth2ServersConfigProvider(OAuth2ServersConfig()),
                    processor,
                )
            val refused = openIdOnly.execute(VerifyClientCredentialsGrantArgs(clientId = CLIENT_ID, requestedAuthorizationDetails = json(example("a"))))
            assertEquals("invalid_authorization_details", refused.error.code)
        }

    @Test
    fun openIdCredentialIsRefusedOnTheClientCredentialsGrant() =
        runTest {
            val processor = processor()
            val verifier =
                VerifyClientCredentialsGrantCommandImpl(
                    ctx.execution,
                    StubClientRegistry(mapOf(CLIENT_ID to client())),
                    fixedAsInstanceIdProvider(),
                    TestOAuth2ServersConfigProvider(OAuth2ServersConfig()),
                    processor,
                )
            val credential = """[{"type":"openid_credential","credential_configuration_id":"pid"}]"""
            val refused = verifier.execute(VerifyClientCredentialsGrantArgs(clientId = CLIENT_ID, requestedAuthorizationDetails = credential))
            assertTrue(refused.isErr, "a client credentials token must never carry an issuance detail")
            assertEquals("invalid_authorization_details", refused.error.code)

            // The same detail stays valid for the two issuance grants.
            assertTrue(processor.validateRequest(credential, requestContext()).isOk, "authorization code")
            val preAuthorized = requestContext().copy(endpoint = AuthorizationDetailsEndpoint.TOKEN, grantType = GrantType.PRE_AUTHORIZED_CODE.value)
            assertTrue(processor.validateRequest(credential, preAuthorized).isOk, "pre-authorized code")
            val clientCredentials = requestContext().copy(endpoint = AuthorizationDetailsEndpoint.TOKEN, grantType = GrantType.CLIENT_CREDENTIALS.value)
            assertEquals("invalid_authorization_details", processor.validateRequest(credential, clientCredentials).error.code)
            val unknownGrant = requestContext().copy(grantType = null)
            assertEquals("invalid_authorization_details", processor.validateRequest(credential, unknownGrant).error.code)
        }

    @Test
    fun openIdCredentialAuthorizationRefusesGrantsOtherThanTheIssuanceGrants() =
        runTest {
            val processor = processor()
            val detail = OpenIdCredentialAuthorizationDetailsHandler.forConfiguration("pid")
            assertEquals(listOf(detail), processor.authorize(listOf(detail), grantContext()).value)
            val preAuthorized = grantContext().copy(grantType = GrantType.PRE_AUTHORIZED_CODE.value)
            assertEquals(listOf(detail), processor.authorize(listOf(detail), preAuthorized).value)
            val clientCredentials =
                grantContext().copy(subject = CLIENT_ID, subjectKind = TokenSubjectKind.CLIENT, grantType = GrantType.CLIENT_CREDENTIALS.value)
            assertEquals("invalid_authorization_details", processor.authorize(listOf(detail), clientCredentials).error.code)
        }

    @Test
    fun refreshKeepsTheChainGrantAndMayNarrowIt() =
        runTest {
            val processor = processor()
            val granted = processor.authorize(listOf(example("a"), example("b")), grantContext()).value
            val captured = mutableListOf<CreateAccessTokenArgs>()
            val capturedRefresh = mutableListOf<CreateRefreshTokenArgs>()
            val handler =
                RefreshTokenGrantHandlerImpl(
                    tokenStorage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl()),
                    auditEmitter = com.sphereon.oauth2.server.authorization.audit.NoOpOAuth2AuditEmitter,
                    verifyRefreshTokenGrant = refreshVerifier(AuthorizationDetailsProcessor.encode(granted)!!),
                    createAccessToken = capturingAccessToken(captured),
                    createRefreshToken = lazy { capturingRefreshToken(capturedRefresh) },
                    createIdToken = lazy { idTokens() },
                    createTokenResponse = tokenResponses(),
                    credentialIssuerAudienceResolver = NoCredentialIssuerAudienceResolver(),
                    authorizationDetailsProcessor = processor,
                )
            val whole = GrantParameters.RefreshToken(refreshToken = "refresh-1")
            assertEquals(JsonArray(granted), handler.handle(whole, grantContextFor(whole, GrantType.REFRESH_TOKEN, rotate = true)).value.authorizationDetails)

            val subset = GrantParameters.RefreshToken(refreshToken = "refresh-1", authorizationDetails = json(example("b")))
            val narrowed = handler.handle(subset, grantContextFor(subset, GrantType.REFRESH_TOKEN, rotate = true)).value
            assertEquals(JsonArray(listOf(granted[1])), narrowed.authorizationDetails)
            assertEquals(JsonArray(listOf(granted[1])), captured.last().additionalClaims[AUTHORIZATION_DETAILS])
            // The successor refresh token keeps the whole grant.
            capturedRefresh.forEach { assertEquals(AuthorizationDetailsProcessor.encode(granted), it.authorizationDetails) }

            val more = GrantParameters.RefreshToken(refreshToken = "refresh-1", authorizationDetails = json(example("c")))
            assertEquals("invalid_authorization_details", handler.handle(more, grantContextFor(more, GrantType.REFRESH_TOKEN)).error.code)
        }

    @Test
    fun introspectionReturnsTheAccessTokenDetailsAsATopLevelMember() =
        runTest {
            val storage = InMemoryTokenStorageImpl(InMemoryOAuth2BackingStorageImpl())
            val details = JsonArray(listOf(example("a")))
            val now = Clock.System.now()
            storage.storeAccessToken(
                "at-1",
                AccessTokenData(
                    accessToken = "at-1",
                    tokenType = "Bearer",
                    clientId = CLIENT_ID,
                    subject = "user-1",
                    issuer = "https://auth.example.com",
                    issuedAt = now,
                    expiresAt = now + 10.minutes,
                    additionalData = mapOf(AUTHORIZATION_DETAILS to details),
                ),
            )
            val command =
                AuthServerIntrospectTokenCommandImpl(
                    execution = ctx.execution,
                    tokenStorage = storage,
                    configProvider =
                        TestOAuth2ServersConfigProvider(
                            OAuth2ServersConfig(servers = mapOf("default" to OAuth2ServerInstanceConfig(issuer = "https://auth.example.com", introspection = FeaturePolicy.SUPPORTED))),
                        ),
                    internalClientAuthorizer = InternalIntrospectionClientAuthorizer { Ok(false) },
                )
            val response = command.execute(IntrospectTokenArgs(token = "at-1", clientId = CLIENT_ID)).value
            assertEquals(details, response.additionalClaims[AUTHORIZATION_DETAILS])
            val encoded = Json.encodeToString(com.sphereon.oauth2.common.model.TokenIntrospectionResponse.serializer(), response)
            assertEquals(details, Json.parseToJsonElement(encoded).jsonObject[AUTHORIZATION_DETAILS], "top-level member")
        }

    @Test
    fun metadataListsTheRegisteredTypes() =
        runTest {
            val config =
                OAuth2ServerInstanceConfig(
                    issuer = "https://op.example.com",
                    oidc = FeaturePolicy.SUPPORTED,
                    par = FeaturePolicy.DISABLED,
                    dpop = FeaturePolicy.DISABLED,
                    attestation = FeaturePolicy.DISABLED,
                    iae = FeaturePolicy.DISABLED,
                    logout = FeaturePolicy.DISABLED,
                    pkce = FeaturePolicy.REQUIRED,
                    pkceMethodsSupported = setOf("S256"),
                    responseTypesSupported = setOf("code"),
                    subjectTypesSupported = listOf("public"),
                    idTokenSigningAlgValuesSupported = setOf("ES256"),
                    tokenEndpointAuthMethodsSupported = setOf("client_secret_basic"),
                    introspectionEndpointAuthMethodsSupported = setOf("client_secret_basic"),
                    revocationEndpointAuthMethodsSupported = setOf("client_secret_basic"),
                )
            val provider = TestOAuth2ServersConfigProvider(OAuth2ServersConfig(servers = mapOf("default" to config)))
            val command =
                BuildServerMetadataCommandImpl(
                    execution = ctx.execution,
                    configProvider = provider,
                    asInstanceIdProvider = fixedAsInstanceIdProvider(),
                    signingIdentifierResolver =
                        fixedSigningIdentifierResolver(
                            ManagedOptsKeyInfo(identifier = KeyInfo<KeyType>(alias = "rar-es256", kid = "rar-es256", signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256)),
                        ),
                    grantHandlers = emptyMap(),
                    kmsProviderRegistry = ctx.kmsProviderRegistry,
                    metadataContributors = emptySet(),
                    buildSignedMetadata = StubBuildSignedAuthorizationServerMetadataCommand(ctx.execution),
                    authorizationDetailsProcessor = AuthorizationDetailsProcessor(setOf(ExampleHandler(), OpenIdCredentialAuthorizationDetailsHandler()), provider),
                )
            assertEquals(listOf(EXAMPLE, "openid_credential"), command.execute(BuildServerMetadataArgs()).value.authorizationDetailsTypesSupported)
        }

    @Test
    fun theStoredFormRoundTrips() {
        val details = listOf(example("a"), example("b"))
        assertEquals(details, AuthorizationDetailsProcessor.decode(AuthorizationDetailsProcessor.encode(details)))
        assertNull(AuthorizationDetailsProcessor.encode(emptyList()))
        assertNull(AuthorizationDetailsProcessor.decode("{}"))
        assertTrue(AuthorizationDetailsProcessor.decode(null)!!.isEmpty())
    }

    private fun grantContext(subject: String = "user-1") =
        AuthorizationDetailsGrantContext(
            tenantId = "tenant-1",
            serverId = "default",
            clientId = CLIENT_ID,
            subject = subject,
            subjectKind = TokenSubjectKind.USER,
            grantType = "authorization_code",
            scopes = emptySet(),
        )

    private fun authorizationRequest(details: String) =
        AuthorizationRequestData(
            clientId = CLIENT_ID,
            redirectUri = REDIRECT_URI,
            responseType = listOf(ResponseType.CODE),
            scope = null,
            state = "xyz",
            codeChallenge = "a".repeat(43),
            codeChallengeMethod = PkceMethod.S256,
            additionalParameters = mapOf(AUTHORIZATION_DETAILS to details),
        )

    private fun codeVerifier(
        grantedDetails: String?,
        extra: Map<String, Any> = emptyMap(),
    ): VerifyAuthorizationCodeGrantCommand =
        object : VerifyAuthorizationCodeGrantCommand {
            override val inputTypeToken = typeToken<VerifyAuthorizationCodeGrantArgs>()
            override val outputTypeToken = typeToken<VerifiedAuthorizationCodeGrant>()
            override val isEnabled = true

            override suspend fun execute(args: VerifyAuthorizationCodeGrantArgs): IdkResult<VerifiedAuthorizationCodeGrant, IdkError> {
                val now = Clock.System.now()
                val additional = buildMap<String, Any> {
                    grantedDetails?.let { put(AUTHORIZATION_DETAILS, it) }
                    putAll(extra)
                }
                val code =
                    AuthorizationCodeData(
                        code = "code-1",
                        clientId = CLIENT_ID,
                        subject = "user-1",
                        redirectUri = REDIRECT_URI,
                        issuedAt = now,
                        expiresAt = now + 10.minutes,
                        additionalData = additional,
                    )
                return Ok(
                    VerifiedAuthorizationCodeGrant(
                        codeData = code,
                        subject = "user-1",
                        clientId = CLIENT_ID,
                        scope = "read",
                        resource = listOf(AUDIENCE),
                        additionalData = additional,
                    ),
                )
            }
        }

    private fun refreshVerifier(grantedDetails: String): VerifyRefreshTokenGrantCommand =
        object : VerifyRefreshTokenGrantCommand {
            override val inputTypeToken = typeToken<VerifyRefreshTokenGrantArgs>()
            override val outputTypeToken = typeToken<VerifiedRefreshTokenGrant>()
            override val isEnabled = true

            override suspend fun execute(args: VerifyRefreshTokenGrantArgs): IdkResult<VerifiedRefreshTokenGrant, IdkError> =
                Ok(
                    VerifiedRefreshTokenGrant(
                        subject = "user-1",
                        clientId = CLIENT_ID,
                        scope = "read",
                        defaultAccessTokenAudience = AUDIENCE,
                        refreshTokenId = "refresh-1",
                        authorizationDetails = grantedDetails,
                    ),
                )
        }

    private fun capturingAccessToken(captured: MutableList<CreateAccessTokenArgs>): CreateAccessTokenCommand =
        object : CreateAccessTokenCommand {
            override val inputTypeToken = typeToken<CreateAccessTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true

            override suspend fun execute(args: CreateAccessTokenArgs): IdkResult<StringResult, IdkError> {
                captured += args
                return Ok(StringResult(value = "AT-${captured.size}"))
            }
        }

    private fun capturingRefreshToken(captured: MutableList<CreateRefreshTokenArgs>): CreateRefreshTokenCommand =
        object : CreateRefreshTokenCommand {
            override val inputTypeToken = typeToken<CreateRefreshTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true

            override suspend fun execute(args: CreateRefreshTokenArgs): IdkResult<StringResult, IdkError> {
                captured += args
                return Ok(StringResult(value = "RT-${captured.size}"))
            }
        }

    private fun idTokens(): CreateIdTokenCommand =
        object : CreateIdTokenCommand {
            override val inputTypeToken = typeToken<CreateIdTokenArgs>()
            override val outputTypeToken = typeToken<StringResult>()
            override val isEnabled = true

            override suspend fun execute(args: CreateIdTokenArgs): IdkResult<StringResult, IdkError> = Ok(StringResult(value = "IDT"))
        }

    private fun tokenResponses(): CreateTokenResponseCommand =
        object : CreateTokenResponseCommand {
            override val inputTypeToken = typeToken<CreateTokenResponseArgs>()
            override val outputTypeToken = typeToken<TokenResponse>()
            override val isEnabled = true

            override suspend fun execute(args: CreateTokenResponseArgs): IdkResult<TokenResponse, IdkError> =
                Ok(
                    TokenResponse(
                        accessToken = args.accessToken,
                        tokenType = args.tokenType,
                        refreshToken = args.refreshToken,
                        scope = args.scope,
                        authorizationDetails = args.authorizationDetails,
                    ),
                )
        }

    private fun grantContextFor(
        params: GrantParameters,
        grantType: GrantType = GrantType.AUTHORIZATION_CODE,
        rotate: Boolean = false,
    ): GrantContext =
        GrantContext(
            tokenRequest =
                TokenRequestData(
                    grantType = grantType,
                    clientId = CLIENT_ID,
                    clientAuthentication = ClientAuthenticationConfig.None(clientId = CLIENT_ID),
                    grantParameters = params,
                    httpUrl = "https://as.example.com/token",
                ),
            tenantId = "tenant-1",
            resolvedClientId = CLIENT_ID,
            proofJkt = null,
            certThumbprintS256 = null,
            applied = HandleTokenRequestArgs(requestBody = emptyMap(), requestHeaders = emptyMap(), httpUrl = "https://as.example.com/token"),
            serverConfig = OAuth2ServerInstanceConfig(issuer = "https://as.example.com", refreshTokenRotation = rotate),
        )

    private companion object {
        const val EXAMPLE = "example"
        const val CLIENT_ID = "client-1"
        const val REDIRECT_URI = "https://client.example.com/cb"
        const val AUDIENCE = "https://api.example.com"
    }
}
