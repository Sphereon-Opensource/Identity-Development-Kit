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

package com.sphereon.oauth2.server.authorization.impl.command.authorization

import com.sphereon.oauth2.common.config.acrVocabulary
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.claims.TokenSubjectKind
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AUTHORIZATION_DETAILS
import com.sphereon.oauth2.server.authorization.impl.authzdetails.AuthorizationDetailsProcessor
import com.sphereon.oauth2.server.authorization.impl.authzdetails.CREDENTIAL_CONFIGURATION_IDS
import com.sphereon.oauth2.server.authorization.impl.authzdetails.OpenIdCredentialAuthorizationDetailsHandler
import com.sphereon.oauth2.server.authorization.impl.config.NoActiveServerInstance
import com.sphereon.oauth2.server.authorization.impl.config.activeServerKey
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.random.SecureRandom
import com.sphereon.core.api.service.AuthAssuranceLevel
import com.sphereon.core.api.service.SignInAcr
import com.sphereon.core.api.service.StringResult
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.common.model.PkceMethod
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantEvent
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantLifecycleHook
import com.sphereon.oauth2.server.authorization.command.AuthorizationGrantStep
import com.sphereon.oauth2.server.authorization.impl.command.putClaims
import com.sphereon.oauth2.server.authorization.impl.command.toGrantRefusal
import kotlinx.serialization.json.buildJsonObject
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationCodeArgs
import com.sphereon.oauth2.server.authorization.command.CreateAuthorizationCodeCommand
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.model.AuthorizationCodeData
import com.sphereon.oauth2.server.authorization.model.AuthorizationSession
import com.sphereon.oauth2.server.authorization.model.ConsentDecision
import com.sphereon.oauth2.server.authorization.requiredaction.RequiredActionEvaluator
import com.sphereon.oauth2.server.authorization.stepup.OAuth2AcrEnforcementResult
import com.sphereon.oauth2.server.authorization.stepup.OAuth2AcrEnforcer
import com.sphereon.oauth2.server.authorization.storage.AuthorizationCodeStorage
import com.sphereon.oauth2.server.authorization.storage.ClientRegistry
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSessionIdProvider
import com.sphereon.oauth2.server.authorization.storage.PushedAuthorizationRequestStorage
import com.sphereon.oauth2.server.authorization.impl.time.OAUTH2_ARTIFACT_CLOCK
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Named
import dev.zacsweers.metro.SingleIn
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Implementation of CreateAuthorizationCodeCommand
 *
 * Creates authorization codes according to RFC 6749 Section 4.1.2.
 *
 * Authorization codes are short-lived credentials that represent the resource owner's
 * authorization to access their protected resources.
 *
 * Code structure:
 * - Opaque random string (not JWT)
 * - Cryptographically secure random generation
 * - Sufficient entropy (256 bits recommended)
 * - Short-lived (typically 10 minutes max)
 * - Single-use (MUST be consumed atomically)
 *
 * The code is stored in AuthorizationCodeStorage with associated metadata including:
 * - Client ID binding
 * - Redirect URI binding
 * - PKCE challenge (if present)
 * - DPoP JKT (if present)
 * - Scope
 * - Subject (user ID)
 *
 * Security considerations:
 * - Codes MUST be single-use (RFC 6749 Section 10.5)
 * - Codes MUST be short-lived (typically 10 minutes)
 * - Codes MUST be bound to client_id
 * - Codes MUST be bound to redirect_uri
 * - PKCE binding MUST be preserved
 * - DPoP binding MUST be preserved
 */
@Inject
@SingleIn(SessionScope::class)
@OptIn(ExperimentalObjCName::class)
@ObjCName("CreateAuthorizationCodeCommandImpl", exact = true)
@ExposeImplBinding
class CreateAuthorizationCodeCommandImpl(
    execution: SessionExecution,
    private val authorizationCodeStorage: AuthorizationCodeStorage,
    private val configProvider: OAuth2ServersConfigProvider,
    private val secureRandom: SecureRandom,
    private val loginSessionIdProvider: OidcLoginSessionIdProvider,
    private val pushedAuthorizationRequestStorage: PushedAuthorizationRequestStorage,
    private val acrEnforcer: OAuth2AcrEnforcer,
    private val clientRegistry: ClientRegistry,
    private val requiredActionEvaluators: Set<RequiredActionEvaluator>,
    @param:Named(OAUTH2_ARTIFACT_CLOCK) private val artifactClock: Clock = Clock.System,
    private val asInstanceIdProvider: OAuth2ServerInstanceIdProvider = NoActiveServerInstance,
    private val authorizationDetailsProcessor: AuthorizationDetailsProcessor = AuthorizationDetailsProcessor.standalone(),
    private val grantLifecycleHook: AuthorizationGrantLifecycleHook? = null,
) : TypedServiceCommandAdapter<CreateAuthorizationCodeArgs, StringResult, IdkError>(
        commandId = CreateAuthorizationCodeCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<CreateAuthorizationCodeArgs>(),
        outputTypeToken = typeToken<StringResult>(),
    ),
    CreateAuthorizationCodeCommand {
    override val commandId: String get() = CreateAuthorizationCodeCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is CreateAuthorizationCodeArgs

    override suspend fun doExecute(
        args: CreateAuthorizationCodeArgs,
        applyDuring: (CreateAuthorizationCodeArgs) -> CreateAuthorizationCodeArgs,
    ): IdkResult<StringResult, IdkError> {
        val applied = applyDuring(args)
        return executeInternal(
            session = applied.session,
            userId = applied.userId,
            consent = applied.consent,
            userClaims = applied.userClaims,
            acr = applied.acr,
            amr = applied.amr,
            authenticationMethod = applied.authenticationMethod,
            explicitLoginSessionId = applied.loginSessionId,
        ).map { StringResult(it) }.mapError { IdkError.fromDTO(it) }
    }

    private suspend fun executeInternal(
        session: AuthorizationSession,
        userId: String,
        consent: ConsentDecision,
        userClaims: Map<String, Any> = emptyMap(),
        acr: String? = null,
        amr: List<String>? = null,
        authenticationMethod: com.sphereon.oauth2.server.authorization.provider.AuthenticationMethod? = null,
        explicitLoginSessionId: String? = null,
    ): IdkResult<String, AuthorizationServerError> {
        val now = artifactClock.now()
        val effectiveLifetime = configProvider.serverConfig.authorizationCodeLifetimeSeconds
        val expiresAt = now + effectiveLifetime.seconds

        // FAPI 2.0 SP §5.3.2.2 Note 3: PAR request_uri is single-use AT THE POINT OF
        // AUTHORIZATION, not at every `/authorize` visit. Consume here, atomically, so the
        // first concurrent code-issuance wins and any racing flow against the same
        // request_uri sees `null` and is rejected. Skip when the session wasn't PAR-backed.
        val parRequestUri = session.requestUri
        if (parRequestUri != null) {
            val consumeResult = pushedAuthorizationRequestStorage.consumeRequest(parRequestUri)
            if (consumeResult.isErr) {
                return Err(
                    AuthorizationServerError.ServerError(
                        details = "Failed to consume pushed authorization request: ${consumeResult.error.details}",
                        exception = consumeResult.error.exception,
                    ),
                )
            }
            if (consumeResult.value == null) {
                // Another concurrent flow against the same request_uri already minted a code,
                // or the PAR entry expired between /authorize and code issuance. Either way
                // the request_uri is gone and we cannot issue a second code under it.
                return Err(
                    AuthorizationServerError.InvalidRequest(
                        details = "Pushed authorization request_uri already consumed or expired: $parRequestUri",
                    ),
                )
            }
        }

        // RFC 9470 / OIDC Core §3.1.2.1 step-up enforcement. Compare the achieved
        // authentication state (acr / aal / amr / authTime) against the request's
        // `acr_values` and `max_age` parameters. The enforcer returns either Sufficient
        // (with the granted ACR string to put on the id_token) or Insufficient with the
        // challenge parameters the AS surfaces back to the caller.
        //
        // Achieved AAL is best-effort here: the IDK doesn't yet pipe an authenticated
        // AAL through to the code-issuance call site (the legacy [acr] arg is the only
        // signal). When acr_values is requested and the achieved acr maps to a known AAL
        // we use that level; otherwise default to AAL1 so a request for AAL2+ correctly
        // demands step-up. EDK deployments with a real authenticator can rebind
        // [OAuth2AcrEnforcer] to use [AuthenticatedUser.aal] directly.
        val vocabulary = configProvider.serverConfig.acrVocabulary
        // The session acr is a value a sign-in records ([SignInAcr]); the server's own token URIs are not read here.
        val achievedAal = SignInAcr.levelOf(acr) ?: inferAalFromAcr(acr) ?: AuthAssuranceLevel.AAL1
        val achievedAmr = amr?.toSet().orEmpty()
        val enforcement =
            acrEnforcer.enforce(
                requestedAcrValues = session.acrValues,
                currentAcr = acr,
                currentAal = achievedAal,
                currentAmr = achievedAmr,
                authTimeEpochSeconds = session.authTime,
                maxAge = session.maxAge,
                nowEpochSeconds = now.epochSeconds,
                vocabulary = vocabulary,
            )
        val effectiveAcr: String? =
            when (enforcement) {
                is OAuth2AcrEnforcementResult.Sufficient -> {
                    enforcement.grantedAcr
                }

                is OAuth2AcrEnforcementResult.Insufficient -> {
                    return Err(
                        AuthorizationServerError.UnmetAuthRequirements(
                            requiredAal = enforcement.requiredAal.name,
                            currentAal = enforcement.currentAal.name,
                            acrValues = enforcement.acrValues,
                            maxAge = enforcement.maxAge,
                            reason = enforcement.reason.name,
                        )
                    )
                }
            }

        // ── RequiredActions enforcement (P2-K1) ────────────────────────────
        // Run every RequiredActionEvaluator and refuse to mint if any returns
        // unmet obligations. The IDK ships zero evaluators (no-op gate by default);
        // EDK overlays add concrete evaluators (force-password-rotation,
        // accept-terms-version, mandatory-mfa-enrollment) via @ContributesIntoSet.
        // The orchestrator that ROUTES to the matching IDV graph based on the
        // returned actions is a follow-up — for now the gate refuses the mint and
        // surfaces the action ids on the error meta so the caller can react.
        if (requiredActionEvaluators.isNotEmpty()) {
            val clientLookup = clientRegistry.getClient(session.clientId)
            if (!clientLookup.isOk) {
                return Err(
                    AuthorizationServerError.ServerError(
                        details = "RequiredAction evaluation: client lookup failed: ${clientLookup.error}",
                        exception = null,
                    ),
                )
            }
            val client =
                clientLookup.value
                    ?: session.admittedClient?.takeIf {
                        it.clientId == session.clientId && GrantType.AUTHORIZATION_CODE in it.grantTypes
                    }
                    ?: return Err(AuthorizationServerError.ClientNotFound(clientId = session.clientId))

            // Evaluators are SessionScope and resolve tenant from their own session-scoped
            // dependencies (TenantConfigService cascades naturally to AppConfigService;
            // SessionExecution exposes the tenant binding when needed). The gate just
            // hands them the client/user/session and unions the unmet actions.
            val unmet = mutableListOf<com.sphereon.oauth2.server.authorization.requiredaction.RequiredAction>()
            for (evaluator in requiredActionEvaluators) {
                unmet += evaluator.evaluate(client = client, userId = userId, session = session)
            }
            if (unmet.isNotEmpty()) {
                return Err(
                    AuthorizationServerError.RequiredActionsPending(
                        actionIds = unmet.map { it.actionId },
                        actionLabels = unmet.map { it.displayName },
                        actionMetadata = unmet.map { it.metadata },
                    ),
                )
            }
        }

        // RFC 9396: the subject is known now, so each type decides what it grants this subject (accept, narrow,
        // enrich, refuse). The code carries the granted details; the requested ones stay on the session only.
        val codeAdditionalData = grantAuthorizationDetails(session, userId).getOrElse { return Err(it) }

        // The deployment's grant lifecycle hook sees the authenticated authorization before the code exists and may
        // refuse it. It sees what the code will carry: the granted authorization details and their configurations.
        grantLifecycleHook?.let { hook ->
            val event =
                AuthorizationGrantEvent(
                    step = AuthorizationGrantStep.AUTHORIZATION_CODE,
                    clientId = session.clientId,
                    subject = userId,
                    scope = consent.grantedScopes?.joinToString(" ") ?: session.scope,
                    authorizationDetails = (codeAdditionalData[AUTHORIZATION_DETAILS] as? String)?.takeIf(String::isNotBlank),
                    issuerState = (codeAdditionalData["issuer_state"] as? String)?.takeIf(String::isNotBlank),
                    credentialConfigurationIds =
                        (codeAdditionalData[CREDENTIAL_CONFIGURATION_IDS] as? List<*>)?.filterIsInstance<String>().orEmpty(),
                    userClaims = buildJsonObject { putClaims(userClaims) },
                    acr = effectiveAcr,
                    amr = amr,
                    authTime = session.authTime,
                )
            hook.onGrantStep(event).getOrElse { refusal -> return Err(refusal.toGrantRefusal()) }
        }

        // Generate cryptographically secure random authorization code
        // 256 bits = 32 bytes, encoded as base64url
        val code = generateSecureCode()

        // Convert code challenge method from String to PkceMethod
        val pkceMethod =
            session.codeChallengeMethod?.let { method ->
                when (method.uppercase()) {
                    "PLAIN" -> PkceMethod.PLAIN
                    "S256" -> PkceMethod.S256
                    else -> null
                }
            }

        // H23: Mark an interactive user-consented authentic-source proofing transaction when the user granted
        // verify/retrieve scope with an explicit RFC 8707 resource indicator and PKCE challenge. Downstream
        // EdkPidReleasePolicyGate still enforces admitted (tenantId, serverId, clientId, audience, scopes).
        val grantedScopesSet = consent.grantedScopes?.toSet().orEmpty()
        val isAuthenticSourceProofing =
            ("verify" in grantedScopesSet || "retrieve" in grantedScopesSet) &&
                session.resource?.any { it.isNotBlank() } == true &&
                !session.codeChallenge.isNullOrBlank()
        val finalAdditionalData = if (isAuthenticSourceProofing) {
            codeAdditionalData + ("authentic_source_proofing_active" to true)
        } else {
            codeAdditionalData
        }

        // Create authorization code data
        val codeData =
            AuthorizationCodeData(
                code = code,
                clientId = session.clientId,
                subject = userId,
                redirectUri = session.redirectUri,
                scope = consent.grantedScopes?.joinToString(" "),
                resource = session.resource,
                defaultAccessTokenAudience = session.defaultAccessTokenAudience,
                admittedClient = session.admittedClient,
                admittedAudiences = session.admittedAudiences,
                codeChallenge = session.codeChallenge,
                codeChallengeMethod = pkceMethod,
                dpopJkt = session.dpopJkt,
                nonce = session.nonce,
                authTime = session.authTime ?: now.epochSeconds,
                issuedAt = now,
                expiresAt = expiresAt,
                used = false,
                acr = effectiveAcr,
                amr = amr,
                userClaims = userClaims,
                additionalData = finalAdditionalData,
                // Prefer the caller-resolved authoritative session id (the federated
                // authentication session id or a store-validated OidcLoginSession id) so an
                // arbitrary or stale `oidc_login_sid` cookie can never hijack token/ID-token
                // session binding away from the actual session that authenticated the user.
                // Fall back to the cookie-derived id or pending session id only for legacy
                // callers that do not supply [explicitLoginSessionId].
                sessionId =
                    explicitLoginSessionId?.takeIf(String::isNotBlank)
                        ?: loginSessionIdProvider.currentLoginSessionId()
                        ?: session.sessionId,
            )

        // Store authorization code
        return authorizationCodeStorage
            .storeAuthorizationCode(code, codeData)
            .mapError { error ->
                AuthorizationServerError.ServerError(
                    details = "Failed to store authorization code: $error",
                    exception = null,
                )
            }.map { code }
    }

    /**
     * The code's additional data: the session's, with the requested authorization details replaced by the ones granted
     * to [userId], and the OID4VCI credential configurations of the granted `openid_credential` details recorded.
     */
    private suspend fun grantAuthorizationDetails(
        session: AuthorizationSession,
        userId: String,
    ): IdkResult<Map<String, Any>, AuthorizationServerError> {
        val stored = session.additionalData[AUTHORIZATION_DETAILS] as? String
        if (stored.isNullOrBlank()) return Ok(session.additionalData)
        val requested =
            AuthorizationDetailsProcessor.decode(stored)
                ?: return Err(AuthorizationServerError.ServerError(details = "Stored authorization_details of the session are invalid"))
        val granted =
            authorizationDetailsProcessor
                .authorize(
                    requested,
                    AuthorizationDetailsGrantContext(
                        tenantId = runCatching { execution.tenantId }.getOrNull()?.takeIf { it.isNotBlank() && it != "anonymous" },
                        serverId = activeServerKey(asInstanceIdProvider, configProvider),
                        clientId = session.clientId,
                        subject = userId,
                        subjectKind = TokenSubjectKind.USER,
                        grantType = GrantType.AUTHORIZATION_CODE.value,
                        scopes = session.scope?.split(" ")?.filter(String::isNotBlank)?.toSet().orEmpty(),
                        audience = session.resource,
                    ),
                ).getOrElse { return Err(it) }
        return Ok(
            buildMap {
                putAll(session.additionalData - AUTHORIZATION_DETAILS)
                AuthorizationDetailsProcessor.encode(granted)?.let { put(AUTHORIZATION_DETAILS, it) }
                granted
                    .mapNotNull(OpenIdCredentialAuthorizationDetailsHandler::configurationIdOf)
                    .takeIf { it.isNotEmpty() }
                    ?.let { put(CREDENTIAL_CONFIGURATION_IDS, it) }
            },
        )
    }

    /**
     * Generate a cryptographically secure random authorization code.
     * 32 bytes (256 bits) of entropy, base64url encoded per RFC 6749 §10.10.
     */
    private suspend fun generateSecureCode(): String = secureRandom.newToken()

    /**
     * Best-effort AAL inference from a known SAML ACR string. Used by the step-up
     * enforcement path when the authenticator surfaces an ACR but no explicit AAL.
     * Returns null for unknown ACR vocabularies — the enforcer treats null as AAL1.
     */
    private fun inferAalFromAcr(acr: String?): AuthAssuranceLevel? =
        acr?.let { value ->
            AuthAssuranceLevel.entries.firstOrNull { it.acr == value }
                ?: when (value) {
                    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport" -> AuthAssuranceLevel.AAL1
                    "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract" -> AuthAssuranceLevel.AAL2
                    "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI" -> AuthAssuranceLevel.AAL3
                    else -> null
                }
        }
}
