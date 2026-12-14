/*
 * Copyright 2023-2026 Sphereon International B.V.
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

package com.sphereon.identity.idv.oidc

import com.sphereon.attribute.flow.AttributePath
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.conf.OpaqueSecretResolver
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionScope
import com.sphereon.identity.idv.model.AttributeMapping
import com.sphereon.identity.idv.model.AuthMethodReference
import com.sphereon.identity.idv.model.CallbackComplete
import com.sphereon.identity.idv.model.CallbackFailed
import com.sphereon.identity.idv.model.CallbackOutcome
import com.sphereon.identity.idv.model.CallbackWork
import com.sphereon.identity.idv.model.CancelAcknowledged
import com.sphereon.identity.idv.model.CancelOutcome
import com.sphereon.identity.idv.model.CancelWork
import com.sphereon.identity.idv.model.DispatchOutcome
import com.sphereon.identity.idv.model.DispatchWork
import com.sphereon.identity.idv.model.DriverError
import com.sphereon.identity.idv.model.AuthAssuranceLevel
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import com.sphereon.identity.idv.model.IdvBindingMethod
import com.sphereon.identity.idv.model.IdvBindingRecord
import com.sphereon.identity.idv.model.IdvError
import com.sphereon.identity.idv.model.IdvEvidenceId
import com.sphereon.identity.idv.model.IdvEvidenceIssuer
import com.sphereon.identity.idv.model.IdvEvidenceRecord
import com.sphereon.identity.idv.model.IdvEvidenceRole
import com.sphereon.identity.idv.model.IdvEvidenceType
import com.sphereon.identity.idv.model.IdvStepAudit
import com.sphereon.identity.idv.model.IdvTask
import com.sphereon.identity.idv.model.IdvValidationResult
import com.sphereon.identity.idv.model.IdvMethodDefinition
import com.sphereon.identity.idv.model.IdvMethodDriver
import com.sphereon.identity.idv.model.IdvMethodType
import com.sphereon.identity.idv.model.IdvNodeId
import com.sphereon.identity.idv.model.IdvNodeResult
import com.sphereon.identity.idv.model.OidcMethodDefinition
import com.sphereon.identity.idv.model.PendingDispatch
import com.sphereon.identity.idv.model.PollAction
import com.sphereon.identity.idv.model.PollFailed
import com.sphereon.identity.idv.model.PollOutcome
import com.sphereon.identity.idv.model.PollPending
import com.sphereon.identity.idv.model.PollWork
import com.sphereon.identity.idv.model.RedirectAction
import com.sphereon.identity.idv.model.ResolvedIdentifier
import com.sphereon.identity.idv.model.SubmitFailed
import com.sphereon.identity.idv.model.SubmitOutcome
import com.sphereon.identity.idv.model.SubmitWork
import com.sphereon.ktor.http.client.provider.withCounterpartyEgress
import com.sphereon.oauth2.client.command.CreatePkceArgs
import com.sphereon.oauth2.client.command.CreatePkceCommand
import com.sphereon.oauth2.client.command.DiscoveryMode
import com.sphereon.oauth2.client.command.ExchangeTokenArgs
import com.sphereon.oauth2.client.command.ExchangeTokenCommand
import com.sphereon.oauth2.client.command.FetchAuthorizationServerMetadataCommand
import com.sphereon.oauth2.client.command.FetchServerMetadataArgs
import com.sphereon.oauth2.client.command.FetchUserInfoArgs
import com.sphereon.oauth2.client.command.FetchUserInfoCommand
import com.sphereon.oauth2.client.metadata.IssuerJwksResolver
import com.sphereon.oauth2.common.model.PkceMethod
import com.sphereon.oauth2.common.command.ValidateIdTokenArgs
import com.sphereon.oauth2.common.command.ValidateIdTokenCommand
import com.sphereon.oauth2.common.model.IdTokenValidationOptions
import com.sphereon.oauth2.common.model.TokenRequest
import dev.whyoleg.cryptography.random.CryptographyRandom
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/**
 * [IdvMethodDriver] for `oidc`: the person signs in at an OpenID Connect provider with the
 * authorization code flow and PKCE (S256).
 *
 * Dispatch fetches the provider's discovery document, stores the request (state, nonce, PKCE verifier,
 * metadata) and answers with a redirect to the authorization endpoint. The callback requires `state`,
 * exchanges the code with the client secret resolved from the tenant's secret store, and verifies the
 * ID token: its signature against the provider's JWKS, chosen by the JOSE header `kid`, and `iss`,
 * `aud`, `azp` when present, `exp`, `iat` (with clock skew) and `nonce`. The step's authentication
 * assurance is what the provider asserted ([OidcAssertedLevels]: `acr`, `amr`), capped by the method and
 * absent when the provider asserted nothing; `amr` keeps only the provider's registered values and nothing
 * is added here. Identity assurance comes only from a provider the method flags as an eID means
 * ([isEidMeans]): the level it asserted (`verified_claims` or a registered eIDAS `acr`), capped by the
 * method, recorded as `eid_means` evidence bound by `eid_authentication` ([eidMeansEvidence]). Any other
 * sign-in carries no identity level and no evidence record.
 *
 * Every fetch at the provider (discovery, JWKS, token, userinfo) runs under the counterparty egress
 * rule: https only, and no loopback, private, link-local or otherwise internal address, by name or by
 * the address a name resolves to.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<IdvMethodDriver>())
class OidcMethodDriver(
    private val sessionContext: SessionContext,
    private val opaqueSecretResolver: OpaqueSecretResolver,
    private val createPkceCommand: CreatePkceCommand,
    private val fetchMetadataCommand: FetchAuthorizationServerMetadataCommand,
    private val exchangeTokenCommand: ExchangeTokenCommand,
    private val fetchUserInfoCommand: FetchUserInfoCommand,
    private val issuerJwksResolver: IssuerJwksResolver,
    private val validateIdTokenCommand: ValidateIdTokenCommand,
    private val stateStore: OidcDriverStateStore,
    private val clock: Clock = Clock.System,
) : IdvMethodDriver {
    override val methodType: IdvMethodType = IdvMethodType.OIDC

    override suspend fun dispatch(work: DispatchWork): IdkResult<DispatchOutcome, IdvError> {
        val definition =
            work.methodDefinition as? OidcMethodDefinition
                ?: return Err(driverError(work.nodeId, work.methodDefinition, "OIDC driver received unsupported method definition"))
        val tenantId = tenantId()
        val issuer = issuerOf(definition.discoveryUrl)
        val metadata =
            withCounterpartyEgress {
                fetchMetadataCommand.execute(FetchServerMetadataArgs(issuer = issuer, discoveryMode = DiscoveryMode.OIDC_FIRST))
            }.getOrElse { error ->
                return Err(driverError(work.nodeId, definition, "OIDC discovery failed for '$issuer': ${error.message.defaultMessage}"))
            }
        val authorizationEndpoint = definition.authorizationEndpointOverride ?: metadata.authorizationEndpoint
        if (authorizationEndpoint.isNullOrBlank() || metadata.jwksUri.isNullOrBlank()) {
            return Err(driverError(work.nodeId, definition, "OIDC metadata of '$issuer' has no authorization endpoint or jwks_uri"))
        }
        val pkce =
            createPkceCommand.execute(CreatePkceArgs(allowedMethods = listOf(PkceMethod.S256))).getOrElse { error ->
                return Err(driverError(work.nodeId, definition, "PKCE generation failed: ${error.message.defaultMessage}"))
            }

        val now = clock.now()
        val expiresAt = now + REQUEST_LIFETIME
        val state = randomToken()
        val nonce = randomToken()
        val redirectUri = work.callbackBaseUrl
        stateStore.put(
            OidcDriverState(
                tenantId = tenantId,
                executionId = work.executionId.value,
                nodeId = work.nodeId.value,
                methodId = definition.id.value,
                state = state,
                nonce = nonce,
                redirectUri = redirectUri,
                clientId = definition.clientId,
                clientSecretId = definition.clientSecretId,
                codeVerifier = pkce.codeVerifier,
                metadata = definition.tokenEndpointOverride?.let { metadata.copy(tokenEndpoint = it) } ?: metadata,
                issuedAt = now,
                expiresAt = expiresAt,
            ),
        )

        val url =
            buildAuthorizationUrl(
                definition = definition,
                authorizationEndpoint = authorizationEndpoint,
                redirectUri = redirectUri,
                state = state,
                nonce = nonce,
                codeChallenge = pkce.codeChallenge,
                codeChallengeMethod = pkce.codeChallengeMethod.value,
            )
        return Ok(PendingDispatch(RedirectAction(url = url, callbackRef = redirectUri, expiresAt = expiresAt)))
    }

    override suspend fun submit(work: SubmitWork): IdkResult<SubmitOutcome, IdvError> =
        Ok(SubmitFailed(driverError(work.nodeId, work.methodDefinition, "OIDC flow expects an authorization callback, not user input submission")))

    override suspend fun callback(work: CallbackWork): IdkResult<CallbackOutcome, IdvError> {
        val definition =
            work.methodDefinition as? OidcMethodDefinition
                ?: return failed(work.nodeId, work.methodDefinition, "OIDC driver received unsupported method definition")
        val tenantId = tenantId()
        val pending =
            stateStore.get(tenantId, work.executionId.value, work.nodeId.value)
                ?: return failed(work.nodeId, definition, "No OIDC request found for this callback")

        val callbackState = work.callbackData["state"]
        if (callbackState.isNullOrBlank()) return failed(work.nodeId, definition, "OIDC callback has no state")
        if (!constantTimeEquals(callbackState, pending.state)) return failed(work.nodeId, definition, "OIDC state mismatch")
        // The request is used once, whatever the outcome below.
        stateStore.remove(tenantId, work.executionId.value, work.nodeId.value)
            ?: return failed(work.nodeId, definition, "This OIDC callback was already handled")
        if (clock.now() >= pending.expiresAt) return failed(work.nodeId, definition, "The OIDC request expired")

        work.callbackData["iss"]?.let { responseIssuer ->
            // RFC 9207: when the provider names itself in the response, it must be the issuer the request went to.
            if (responseIssuer.trimEnd('/') != pending.metadata.issuer.trimEnd('/')) {
                return failed(work.nodeId, definition, "OIDC authorization response issuer mismatch")
            }
        }
        val code = work.callbackData["code"]
        if (code.isNullOrBlank()) {
            val error = work.callbackData["error"] ?: "missing_authorization_code"
            return failed(work.nodeId, definition, "OIDC callback failed: $error")
        }

        val clientSecret =
            opaqueSecretResolver.resolve(pending.clientSecretId).getOrElse {
                return failed(work.nodeId, definition, "OIDC client secret is unavailable")
            }
        val tokenResponse =
            withCounterpartyEgress {
                exchangeTokenCommand.execute(
                    ExchangeTokenArgs(
                        tokenEndpoint = pending.metadata.tokenEndpoint,
                        request =
                            TokenRequest(
                                grantType = "authorization_code",
                                code = code,
                                redirectUri = pending.redirectUri,
                                codeVerifier = pending.codeVerifier,
                                clientId = pending.clientId,
                                clientSecret = clientSecret,
                            ),
                    ),
                )
            }.getOrElse { error ->
                return failed(work.nodeId, definition, "Token exchange failed: ${error.message.defaultMessage}")
            }
        val idToken = tokenResponse.idToken ?: return failed(work.nodeId, definition, "The token response has no ID token")

        val trustedJwks =
            withCounterpartyEgress { issuerJwksResolver.resolve(pending.metadata) }.getOrElse { error ->
                return failed(work.nodeId, definition, "The provider's keys could not be loaded: ${error.message.defaultMessage}")
            }
        val validated =
            validateIdTokenCommand
                .execute(
                    ValidateIdTokenArgs(
                        idToken = idToken,
                        options =
                            IdTokenValidationOptions(
                                expectedIssuer = pending.metadata.issuer,
                                expectedAudience = pending.clientId,
                                expectedNonce = pending.nonce,
                                accessToken = tokenResponse.accessToken,
                                clockSkewSeconds = CLOCK_SKEW_SECONDS,
                                trustedJwks = trustedJwks,
                            ),
                    ),
                ).getOrElse { error ->
                    return failed(work.nodeId, definition, "The ID token is not valid: ${error.message.defaultMessage}")
                }

        // The signature is verified, so the payload can be read as the provider's own statement.
        val idTokenClaims = decodeJwtPayload(validated.rawIdToken)
        val userInfoEndpoint = pending.metadata.userinfoEndpoint
        val userInfoClaims =
            if (definition.userInfoEnabled && !userInfoEndpoint.isNullOrBlank()) {
                val claims =
                    withCounterpartyEgress {
                        fetchUserInfoCommand.execute(FetchUserInfoArgs(accessToken = tokenResponse.accessToken, userinfoEndpoint = userInfoEndpoint))
                    }.getOrElse { error ->
                        return failed(work.nodeId, definition, "UserInfo request failed: ${error.message.defaultMessage}")
                    }.claims
                // OIDC Core 5.3.4: userinfo claims belong to the person only when `sub` matches the ID token.
                if (claims["sub"]?.jsonPrimitive?.contentOrNull != validated.payload.sub) {
                    return failed(work.nodeId, definition, "UserInfo subject does not match the ID token subject")
                }
                claims
            } else {
                emptyMap()
            }

        // ID token claims win over userinfo claims: only the ID token is signed.
        val claims = userInfoClaims + idTokenClaims
        val mappings = definition.attributeMappings + if (definition.userInfoEnabled) definition.userInfoAttributeMappings else emptyList()
        val missing = mappings.filter { it.required && extractValue(it.sourceAttribute, claims) == null }
        if (missing.isNotEmpty()) {
            return failed(work.nodeId, definition, "The provider did not deliver required claims: ${missing.joinToString { it.sourceAttribute.value }}")
        }
        val attributes = buildMappedAttributes(mappings, claims).toMutableMap()
        val subjectPath = definition.subjectBinding.target.attributePath
        val subjectValue = attributes[subjectPath] ?: extractValue(subjectPath, claims) ?: JsonPrimitive(validated.payload.sub)
        attributes[subjectPath] = subjectValue
        // The levels are what the provider asserted, capped by the method; nothing asserted means none.
        val amr = OidcAssertedLevels.registeredAmr(validated.payload.amr)
        // Identity: only a provider the method flags as an eID means (`upstreamEvidence: eid_means`) gives
        // evidence with a level, and only the level it asserted, capped by the method. A plain sign-in proves
        // control of an account at the provider, not who the person is.
        val eidMeans = isEidMeans(definition)
        val identityAssurance =
            if (eidMeans) {
                OidcAssertedLevels.capped(
                    OidcAssertedLevels.identityAssurance(validated.payload.acr, idTokenClaims),
                    definition.assurance.maxIdentityAssurance.takeIf { definition.assurance.providesIdentityEvidence },
                )
            } else {
                null
            }
        val authenticationAssurance =
            OidcAssertedLevels.capped(
                OidcAssertedLevels.authenticationAssurance(validated.payload.acr, amr),
                definition.assurance.maxAuthenticationAssurance.takeIf { definition.assurance.providesAuthentication },
            )
        // A level the identity provider does not assert stays absent, on the step and on its identifiers.
        val identifiers = buildIdentifiers(mappings, attributes, identityAssurance)
        val evidence =
            identityAssurance?.let { level ->
                eidMeansEvidence(work.nodeId, pending.metadata.issuer, validated.payload.acr, level, mappings.map { it.targetAttribute }.toSet() + subjectPath)
            }

        val result =
            IdvNodeResult(
                nodeId = work.nodeId,
                methodId = definition.id,
                identifiers = identifiers,
                attributes = attributes,
                identityAssurance = identityAssurance,
                authenticationAssurance = authenticationAssurance,
                amr = amr.map(::AuthMethodReference).toSet(),
                evidence = listOfNotNull(evidence),
                bindings = listOfNotNull(evidence?.let { IdvBindingRecord(evidenceId = it.id, method = IdvBindingMethod.EID_AUTHENTICATION, passed = true) }),
                audit =
                    IdvStepAudit(
                        provider = pending.metadata.issuer,
                        method = "oidc",
                        timestamp = clock.now(),
                        metadata =
                            buildMap {
                                put("issuer", JsonPrimitive(pending.metadata.issuer))
                                put("subject", JsonPrimitive(validated.payload.sub))
                                validated.payload.acr?.let { put("acr", JsonPrimitive(it)) }
                                put("amr", JsonArray(amr.map(::JsonPrimitive)))
                                identityAssurance?.let { put("identity_assurance", JsonPrimitive(it.serializedValue)) }
                                authenticationAssurance?.let { put("authentication_assurance", JsonPrimitive(it.name.lowercase())) }
                                validated.payload.authTime?.let { put("auth_time", JsonPrimitive(it)) }
                            },
                    ),
                trustFramework = definition.compliance.trustFramework,
                evidenceStrength = definition.compliance.evidenceStrength,
                applicantPresence = definition.compliance.applicantPresence,
            )
        return Ok(CallbackComplete(result))
    }

    override suspend fun poll(work: PollWork): IdkResult<PollOutcome, IdvError> {
        val pending =
            stateStore.get(tenantId(), work.executionId.value, work.nodeId.value)
                ?: return Ok(PollFailed(driverError(work.nodeId, work.methodDefinition, "No OIDC request found to poll")))
        if (clock.now() >= pending.expiresAt) {
            stateStore.remove(tenantId(), work.executionId.value, work.nodeId.value)
            return Ok(PollFailed(driverError(work.nodeId, work.methodDefinition, "The OIDC request expired")))
        }
        return Ok(PollPending(PollAction(nextCheckAt = pending.expiresAt, pollIntervalMs = 5_000)))
    }

    override suspend fun cancel(work: CancelWork): IdkResult<CancelOutcome, IdvError> {
        val removed = stateStore.remove(tenantId(), work.executionId.value, work.nodeId.value)
        return Ok(CancelAcknowledged(cleanedUp = removed != null))
    }

    private fun failed(
        nodeId: IdvNodeId,
        definition: IdvMethodDefinition,
        message: String,
    ): IdkResult<CallbackOutcome, IdvError> = Ok(CallbackFailed(driverError(nodeId, definition, message)))

    private fun buildMappedAttributes(
        mappings: List<AttributeMapping>,
        claims: Map<String, JsonElement>,
    ): Map<AttributePath, JsonElement> =
        buildMap {
            mappings.forEach { mapping -> extractValue(mapping.sourceAttribute, claims)?.let { put(mapping.targetAttribute, it) } }
        }

    private fun buildIdentifiers(
        mappings: List<AttributeMapping>,
        attributes: Map<AttributePath, JsonElement>,
        assurance: EidasAssuranceLevel?,
    ): List<ResolvedIdentifier> =
        mappings.mapNotNull { mapping ->
            val identifierType = mapping.identifierType ?: return@mapNotNull null
            val value = (attributes[mapping.targetAttribute] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
            ResolvedIdentifier(type = identifierType, value = value, verified = true, identityAssurance = assurance)
        }

    private fun buildAuthorizationUrl(
        definition: OidcMethodDefinition,
        authorizationEndpoint: String,
        redirectUri: String,
        state: String,
        nonce: String,
        codeChallenge: String,
        codeChallengeMethod: String,
    ): String {
        val params =
            buildList {
                add("response_type=code")
                add("client_id=${urlEncode(definition.clientId)}")
                add("redirect_uri=${urlEncode(redirectUri)}")
                add("scope=${urlEncode(scopesOf(definition).joinToString(" "))}")
                add("state=${urlEncode(state)}")
                add("nonce=${urlEncode(nonce)}")
                add("code_challenge=${urlEncode(codeChallenge)}")
                add("code_challenge_method=${urlEncode(codeChallengeMethod)}")
                val configuredAcr = definition.acrValues.map(String::trim).filter(String::isNotEmpty)
                if (configuredAcr.isNotEmpty()) {
                    add("acr_values=${urlEncode(configuredAcr.joinToString(" "))}")
                }
                definition.claimsRequest?.let { claimsJson ->
                    add("claims=${urlEncode(claimsJson.toString())}")
                }
                val excluded = buildSet {
                    addAll(RESERVED_PARAMETERS)
                    if (configuredAcr.isNotEmpty()) add("acr_values")
                    if (definition.claimsRequest != null) add("claims")
                }
                definition.additionalParams
                    .filterKeys { it !in excluded }
                    .forEach { (key, value) -> add("${urlEncode(key)}=${urlEncode(value)}") }
            }
        val separator = if (authorizationEndpoint.contains('?')) "&" else "?"
        return "$authorizationEndpoint$separator${params.joinToString("&")}"
    }

    private fun driverError(
        nodeId: IdvNodeId,
        definition: IdvMethodDefinition,
        message: String,
    ) = DriverError(message = message, nodeId = nodeId, methodId = definition.id)

    /** The tenant of the session that runs the step. */
    private fun tenantId(): String = sessionContext.context.tenant.tenantId

    companion object {
        /** How long the person has to finish signing in at the provider. */
        val REQUEST_LIFETIME = 10.minutes

        /** Allowed difference between this server's clock and the provider's for `exp` and `iat`. */
        const val CLOCK_SKEW_SECONDS: Long = 60

        private const val DISCOVERY_SUFFIX = "/.well-known/openid-configuration"

        /** Parameters the driver sets itself; a method's additional parameters cannot override them. */
        private val RESERVED_PARAMETERS =
            setOf("response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method")

        /** The issuer of a discovery URL: the URL without its `/.well-known/openid-configuration` suffix. */
        fun issuerOf(discoveryUrl: String): String = discoveryUrl.trim().removeSuffix("/").removeSuffix(DISCOVERY_SUFFIX).trimEnd('/')

        /** The scheme recorded on eID means evidence from an upstream OpenID Connect provider. */
        const val SCHEME_OIDC: String = "oidc"

        /** The provider's ID token signature, issuer, audience and nonce were verified. */
        const val CHECK_ID_TOKEN: String = "id_token_validation"

        /**
         * True when the method treats its provider as an eID means: its profile lists `eid_means` among the
         * evidence it produces, which the method's `upstreamEvidence: eid_means` setting turns on.
         */
        fun isEidMeans(definition: OidcMethodDefinition): Boolean = definition.assurance.evidenceProduced.any { it.type == IdvEvidenceType.EID_MEANS }

        /**
         * The evidence of a sign-in at a provider flagged as an eID means: authoritative `eid_means` at the level the
         * provider asserted ([level], already capped), issued by [issuer], validating [attributes]. The sign-in
         * itself binds it to the applicant (`eid_authentication`).
         */
        fun eidMeansEvidence(
            nodeId: IdvNodeId,
            issuer: String,
            acr: String?,
            level: EidasAssuranceLevel,
            attributes: Set<AttributePath>,
        ): IdvEvidenceRecord =
            IdvEvidenceRecord(
                id = IdvEvidenceId("${nodeId.value}:eid_means"),
                type = IdvEvidenceType.EID_MEANS,
                role = IdvEvidenceRole.AUTHORITATIVE,
                validation =
                    IdvValidationResult(
                        typeAccepted = true,
                        issuerTrusted = true,
                        signatureValid = true,
                        withinValidity = true,
                        genuine = true,
                        checks = setOf(CHECK_ID_TOKEN),
                    ),
                issuer = IdvEvidenceIssuer(id = issuer),
                assertedLevel = level,
                scheme = acr?.takeIf { it in OidcAssertedLevels.EIDAS_ACR } ?: SCHEME_OIDC,
                attributesValidated = attributes,
                tasks = setOf(IdvTask.COLLECTION, IdvTask.VALIDATION, IdvTask.BINDING),
            )

        /** The requested scopes, always with `openid`. */
        fun scopesOf(definition: OidcMethodDefinition): List<String> = (listOf("openid") + definition.scopes).filter { it.isNotBlank() }.distinct()

        /** Compares two strings in time that depends only on their lengths. */
        fun constantTimeEquals(
            a: String,
            b: String,
        ): Boolean {
            val left = a.encodeToByteArray()
            val right = b.encodeToByteArray()
            var diff = left.size xor right.size
            for (i in 0 until maxOf(left.size, right.size)) {
                diff = diff or ((left.getOrElse(i) { 0 }.toInt()) xor (right.getOrElse(i) { 0 }.toInt()))
            }
            return diff == 0
        }

        internal fun extractValue(
            attributePath: AttributePath,
            claims: Map<String, JsonElement>,
        ): JsonElement? {
            claims[attributePath.value]?.let { return it }
            val segments = attributePath.value.split('.').filter { it.isNotBlank() }
            if (segments.isEmpty()) return null
            var current: JsonElement? = claims[segments.first()]
            for (segment in segments.drop(1)) {
                current = (current as? JsonObject)?.get(segment) ?: return null
            }
            return current
        }

        private fun decodeJwtPayload(jwt: String): Map<String, JsonElement> {
            val parts = jwt.split('.')
            if (parts.size != 3) return emptyMap()
            return runCatching { Json.parseToJsonElement(parts[1].decodeFromBase64Url().decodeToString()).jsonObject }.getOrNull().orEmpty()
        }

        private fun randomToken(): String = CryptographyRandom.nextBytes(32).encodeToBase64Url()

        private fun urlEncode(value: String): String {
            val sb = StringBuilder()
            for (byte in value.encodeToByteArray()) {
                val c = byte.toInt() and 0xff
                val ch = c.toChar()
                if (ch.isLetterOrDigit() && c < 0x80 || ch in "-._~") {
                    sb.append(ch)
                } else {
                    sb.append('%')
                    sb.append(HEX[c shr 4])
                    sb.append(HEX[c and 0x0f])
                }
            }
            return sb.toString()
        }

        private const val HEX = "0123456789ABCDEF"
    }
}
