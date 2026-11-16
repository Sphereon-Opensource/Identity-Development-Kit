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

package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.client.command.ParseJarArgs
import com.sphereon.oauth2.client.command.ParseJarCommand
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.server.authorization.command.HandleIaeInitialRequestCommand
import com.sphereon.oauth2.server.authorization.command.HandleIaeInitialRequestArgs
import com.sphereon.oauth2.server.authorization.command.IaeInitialChallengeVerifier
import com.sphereon.oauth2.server.authorization.command.IaeResult
import com.sphereon.oauth2.server.authorization.model.IaeChallengePin
import com.sphereon.oauth2.server.authorization.storage.IaePendingChallengeStorage
import com.sphereon.oauth2.server.authorization.model.IaeErrorResponse
import com.sphereon.oauth2.server.authorization.model.IaeErrors
import com.sphereon.oauth2.server.authorization.model.IaeInteractionRequiredResponse
import com.sphereon.oauth2.server.authorization.model.IaeInteractionTypes
import com.sphereon.oauth2.server.authorization.model.IaeSession
import com.sphereon.oauth2.server.authorization.model.IaeSessionStatus
import com.sphereon.oauth2.common.command.VerifyDpopProofCommand
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.command.par.HandlePushedAuthorizationRequestArgs
import com.sphereon.oauth2.server.authorization.command.par.HandlePushedAuthorizationRequestCommand
import com.sphereon.oauth2.common.model.VerifyDpopProofOptions
import com.sphereon.oauth2.common.config.isEnabled
import com.sphereon.oauth2.server.authorization.provider.CredentialInteractiveAuthorization
import com.sphereon.oauth2.server.authorization.provider.CredentialIssuerAudienceResolver
import dev.whyoleg.cryptography.random.CryptographyRandom
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Implementation of [HandleIaeInitialRequestCommand].
 *
 * Validates the initial authorization request and obtains a signed OpenID4VP request from the
 * configured verifier. It returns the challenge only after its exact bindings are stored durably.
 *
 * Registered via [com.sphereon.oauth2.server.authorization.impl.command.OAuth2AuthServerCommandDescriptors].
 */
@Inject
@SingleIn(SessionScope::class)
@OptIn(ExperimentalObjCName::class)
@ObjCName("HandleIaeInitialRequestCommandImpl", exact = true)
@ExposeImplBinding
class HandleIaeInitialRequestCommandImpl(
    execution: SessionExecution,
    private val parseJarCommand: ParseJarCommand? = null,
    private val credentialIssuers: CredentialIssuerAudienceResolver,
    private val configProvider: OAuth2ServersConfigProvider,
    private val verifyDpopProof: VerifyDpopProofCommand,
    private val pushAuthorizationRequest: HandlePushedAuthorizationRequestCommand,
    private val asInstanceIdProvider: OAuth2ServerInstanceIdProvider,
    private val initialVerifier: IaeInitialChallengeVerifier? = null,
    private val pendingChallenges: IaePendingChallengeStorage? = null,
) : TypedServiceCommandAdapter<HandleIaeInitialRequestArgs, IaeResult, IdkError>(
        commandId = HandleIaeInitialRequestCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<HandleIaeInitialRequestArgs>(),
        outputTypeToken = typeToken<IaeResult>(),
    ),
    HandleIaeInitialRequestCommand {
    override val commandId: String get() = HandleIaeInitialRequestCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is HandleIaeInitialRequestArgs

    override suspend fun doExecute(
        args: HandleIaeInitialRequestArgs,
        applyDuring: (HandleIaeInitialRequestArgs) -> HandleIaeInitialRequestArgs,
    ): IdkResult<IaeResult, IdkError> {
        val applied = applyDuring(args)

        // RFC 9101: if a `request` JWT is present, parse it and let its claims override form params.
        val jarToken = applied.request
        val resolved =
            if (jarToken != null) {
                val jarArgs =
                    ParseJarArgs(
                        jarToken = jarToken,
                        issuer = applied.clientId,
                        // Audience validation is delegated to ParseJarCommand; pass empty string when no
                        // issuer identifier is available at this layer so the command can handle it.
                        audience = "",
                    )
                val jarCommand =
                    parseJarCommand
                        ?: return Ok(
                            IaeResult.Error(
                                IaeErrorResponse(
                                    error = IaeErrors.INVALID_REQUEST,
                                    errorDescription = "JAR (request parameter) is not supported by this server",
                                ),
                            ),
                        )

                val parseResult = jarCommand.execute(jarArgs)
                if (parseResult.isErr) {
                    return Ok(
                        IaeResult.Error(
                            IaeErrorResponse(
                                error = IaeErrors.INVALID_REQUEST,
                                errorDescription = "Invalid request object: ${parseResult.error.message.defaultMessage}",
                            ),
                        ),
                    )
                }

                val parsed = parseResult.value
                val authReq = parsed.authorizationRequest

                // Extract interaction_types_supported from additional parameters in the JWT.
                // It may be a comma-separated string or a JSON array stored as an additional claim.
                val jarInteractionTypes: List<String>? =
                    authReq.additionalParameters["interaction_types_supported"]
                        ?.let { element ->
                            when (element) {
                                is JsonArray -> {
                                    element.map { it.jsonPrimitive.content }.filter { it.isNotBlank() }
                                }

                                is JsonPrimitive -> {
                                    element.content
                                        .split(",")
                                        .map { it.trim() }
                                        .filter { it.isNotBlank() }
                                }

                                else -> {
                                    null
                                }
                            }
                        }
                        ?: parsed.claims["interaction_types_supported"]?.let { raw ->
                            when (raw) {
                                is String -> raw.split(",").map { it.trim() }.filter { it.isNotBlank() }
                                is List<*> -> raw.filterIsInstance<String>().filter { it.isNotBlank() }
                                else -> null
                            }
                        }

                // JAR params override individually supplied form params (RFC 9101 Section 4).
                applied.copy(
                    clientId = authReq.clientId,
                    responseType = authReq.responseType.takeIf { it.isNotBlank() } ?: applied.responseType,
                    redirectUri = authReq.redirectUri ?: applied.redirectUri,
                    scope = authReq.scope ?: applied.scope,
                    codeChallenge = authReq.codeChallenge ?: applied.codeChallenge,
                    codeChallengeMethod = authReq.codeChallengeMethod ?: applied.codeChallengeMethod,
                    issuerState = authReq.issuerState ?: applied.issuerState,
                    interactionTypesSupported = jarInteractionTypes ?: applied.interactionTypesSupported,
                )
            } else {
                applied
            }

        return executeInternal(resolved)
    }

    private suspend fun executeInternal(args: HandleIaeInitialRequestArgs): IdkResult<IaeResult, IdkError> {
        if (args.responseType != "code" || args.codeChallenge.isNullOrBlank() || args.codeChallengeMethod != "S256")
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "IA authorization requires code and S256 PKCE"))
        val details = args.authorizationDetails.orEmpty().mapNotNull { runCatching { it.jsonObject }.getOrNull() }
        val ids = details.mapNotNull { it["credential_configuration_id"]?.jsonPrimitive?.contentOrNull }
            .filter { it.isNotBlank() }.distinct()
        if (ids.size != 1) return Err(IdkError.INVALID_STATE(message = "IA requires one configured credential type"))
        val configurationId = ids.single()
        // OID4VCI `locations`: an authorization server serving several credential issuers is told which one is meant.
        val locations = details.flatMap { detail ->
            (detail["locations"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.trim()?.trimEnd('/') }.orEmpty()
        }.toSet()
        val interactive = interactiveAuthorizationFor(configurationId, locations).getOrElse { return Err(it) }
        if (interactive.interactionType == IaeInteractionTypes.AUTH_VIA_WEB) return continueViaWeb(args)
        val queryId = requireNotNull(interactive.dcqlQueryId)
        if (IaeInteractionTypes.OPENID4VP_PRESENTATION !in args.interactionTypesSupported)
            return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.MISSING_INTERACTION_TYPE,
                errorDescription = "Wallet does not support the required interaction")))
        val asId = asInstanceIdProvider.currentAsInstanceId()?.trim()?.takeIf { it.isNotEmpty() }
            ?: return Err(IdkError.INVALID_STATE(message = "IA authorization server unavailable"))
        if (!configProvider.serverConfig.iae.isEnabled)
            return Err(IdkError.INVALID_STATE(message = "IA is not enabled on the authorization server"))
        // The endpoint as the wallet reached it, derived like discovery's base URL; the presentation request is bound to it
        // (expected_origins, ia: audience) and it is the DPoP htu.
        val challengeEndpoint = args.challengeEndpoint?.trim()?.takeIf { it.startsWith("https://") }
            ?: return Err(IdkError.INVALID_STATE(message = "IA requires the https authorization challenge endpoint"))
        // OID4VCI 1.1: with DPoP, the auth_session is bound to the proved key for the rest of the sequence.
        val dpopJkt =
            args.dpopProof?.let { proof ->
                verifyDpopProof.execute(VerifyDpopProofOptions(dpopProof = proof, httpMethod = "POST", httpUrl = challengeEndpoint))
                    .getOrElse {
                        return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.INVALID_DPOP_PROOF, errorDescription = "Invalid DPoP proof")))
                    }.jwkThumbprint
            }
        val verifier = initialVerifier ?: return Err(IdkError.INVALID_STATE(message = "IA verifier bridge unavailable"))
        val storage = pendingChallenges ?: return Err(IdkError.INVALID_STATE(message = "IA durable storage unavailable"))
        val authSession = generateToken("iae")
        val nonce = generateToken("nonce")
        val sessionId = generateToken("session")
        val created = verifier.create(asId, configurationId, requireNotNull(interactive.verifierId), queryId, challengeEndpoint, sessionId, nonce)
            .getOrElse { return Err(it) }
        if (created.verifierId != interactive.verifierId || created.verifierSessionId.isBlank() || created.queryId != queryId ||
            created.challengeEndpoint != challengeEndpoint ||
            created.queryVersion <= 0 || created.nonce != nonce ||
            !created.challengeEndpoint.matches(Regex("^https://[^/?#@\\s]+/[^#\\s]*$")) ||
            created.request.keys != setOf("request") || !isSignedRequest((created.request["request"] as? JsonPrimitive)?.contentOrNull))
            return Err(IdkError.INVALID_STATE(message = "IA verifier returned an invalid pinned request"))
        val now = Clock.System.now()
        val session = IaeSession(
            sessionId = sessionId, authSession = authSession, clientId = args.clientId,
            redirectUri = args.redirectUri, responseType = args.responseType, scope = args.scope,
            authorizationDetails = args.authorizationDetails, codeChallenge = args.codeChallenge,
            codeChallengeMethod = args.codeChallengeMethod, interactionTypesSupported = args.interactionTypesSupported,
            status = IaeSessionStatus.INTERACTION_REQUIRED, currentInteractionType = IaeInteractionTypes.OPENID4VP_PRESENTATION,
            vpNonce = nonce, vpSessionId = created.verifierSessionId, createdAt = now.epochSeconds,
            expiresAt = (now + 600.seconds).epochSeconds,
            challengePin = IaeChallengePin(asId, configurationId, created.verifierId, queryId, created.queryVersion, created.challengeEndpoint),
            dpopJkt = dpopJkt,
            issuerState = args.issuerState?.takeIf(String::isNotBlank),
        )
        val stored = storage.create(session).getOrElse { return Err(it) }
        if (!stored) return Err(IdkError.INVALID_STATE(message = "IA challenge already exists"))
        return Ok(IaeResult.InteractionRequired(IaeInteractionRequiredResponse(
            interactionTypeRequired = IaeInteractionTypes.OPENID4VP_PRESENTATION, authSession = authSession,
            openid4vpRequest = created.request,
        )))
    }

    /**
     * OID4VCI 1.1 `auth_via_web`: the request, with its own client authentication, is pushed (RFC 9126) and the wallet
     * continues the authorization in the browser with that `request_uri`; the ordinary authorization flow authenticates the
     * End-User and redirects back with the code. No auth_session is returned. The redirect must be https and PKCE is
     * required, as the draft asks.
     */
    private suspend fun continueViaWeb(args: HandleIaeInitialRequestArgs): IdkResult<IaeResult, IdkError> {
        if (IaeInteractionTypes.AUTH_VIA_WEB !in args.interactionTypesSupported) {
            return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.MISSING_INTERACTION_TYPE, errorDescription = "Wallet does not support the required interaction")))
        }
        if (args.redirectUri?.startsWith("https://") != true) {
            return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.INVALID_REQUEST, errorDescription = "auth_via_web requires an https redirect_uri")))
        }
        val body = args.requestBody ?: return Err(IdkError.INVALID_STATE(message = "auth_via_web needs the request as received"))
        val endpoint = args.challengeEndpoint?.takeIf { it.startsWith("https://") }
            ?: return Err(IdkError.INVALID_STATE(message = "IA requires the https authorization challenge endpoint"))
        val pushed =
            pushAuthorizationRequest.execute(
                HandlePushedAuthorizationRequestArgs(
                    requestBody = body - "interaction_types_supported",
                    requestHeaders = args.requestHeaders,
                    baseUrlOverride = endpoint.removeSuffix("/iae"),
                    parEndpointUrl = endpoint,
                ),
            ).getOrElse { return Err(it) }
        return Ok(
            IaeResult.InteractionRequired(
                IaeInteractionRequiredResponse(
                    interactionTypeRequired = IaeInteractionTypes.AUTH_VIA_WEB,
                    requestUri = pushed.requestUri,
                    expiresIn = pushed.expiresIn,
                ),
            ),
        )
    }

    /**
     * The Interactive Authorization the credential issuers bound to this authorization server configured for
     * [configurationId]: exactly one issuer, narrowed by [locations] when the request names issuers, must require it.
     */
    private suspend fun interactiveAuthorizationFor(
        configurationId: String,
        locations: Set<String>,
    ): IdkResult<CredentialInteractiveAuthorization, IdkError> {
        val configured =
            credentialIssuers.boundCredentialIssuers()
                .filter { locations.isEmpty() || it.audience.trimEnd('/') in locations }
                .mapNotNull { it.interactiveAuthorizationByConfigurationId[configurationId] }
                .distinct()
        return when (configured.size) {
            1 -> Ok(configured.single())
            0 -> Err(IdkError.INVALID_STATE(message = "IA is not configured for this credential"))
            else -> Err(IdkError.INVALID_STATE(message = "IA is configured differently by several issuers; name one in locations"))
        }
    }

    // Shape guard only: the trusted verifier bridge owns signature and registered-key validation.
    private fun isSignedRequest(value: String?): Boolean {
        val parts = value?.split('.') ?: return false
        if (parts.size != 3 || parts.any { it.isBlank() }) return false
        return runCatching {
            val header = json.parseToJsonElement(parts[0].decodeFromBase64Url().decodeToString()).jsonObject
            val alg = header["alg"]?.jsonPrimitive?.contentOrNull
            !alg.isNullOrBlank() && alg != "none"
        }.getOrDefault(false)
    }
    private fun generateToken(prefix: String): String {
        val randomBytes = CryptographyRandom.nextBytes(TOKEN_RANDOM_BYTES)
        return "${prefix}_${randomBytes.encodeToBase64Url()}"
    }

    companion object {
        // draft-ietf-oauth-first-party-apps-04 Section 5.3.1: at least 256 bits of entropy.
        private const val TOKEN_RANDOM_BYTES = 32

        private val json =
            kotlinx.serialization.json.Json {
                ignoreUnknownKeys = true
                encodeDefaults = false
            }
    }
}
