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
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.random.SecureRandom
import com.sphereon.core.api.session.AppCommandInvoker
import com.sphereon.core.defaults.context.DefaultTenantInputString
import com.sphereon.openid.oid4vp.verifier.iae.IaeVerifiedCredential
import com.sphereon.openid.oid4vp.verifier.iae.VerifyIaePresentationArgs
import com.sphereon.openid.oid4vp.verifier.iae.VerifyIaePresentationCommand
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.oauth2.server.authorization.command.IAE_GRANT_ID
import com.sphereon.oauth2.server.authorization.command.IAE_VERIFIED_CREDENTIAL_DIGEST
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.command.HandleIaeFollowUpArgs
import com.sphereon.oauth2.server.authorization.command.HandleIaeFollowUpCommand
import com.sphereon.oauth2.server.authorization.command.IaeFollowUpAdmission
import com.sphereon.oauth2.common.command.VerifyDpopProofCommand
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.common.model.VerifyDpopProofOptions
import com.sphereon.oauth2.common.model.PkceMethod
import com.sphereon.oauth2.server.authorization.command.IaeResult
import com.sphereon.oauth2.server.authorization.model.AuthorizationCodeData
import com.sphereon.oauth2.server.authorization.model.IaeAuthorizationCodeResponse
import com.sphereon.oauth2.server.authorization.model.IaeErrorResponse
import com.sphereon.oauth2.server.authorization.model.IaeErrors
import com.sphereon.oauth2.server.authorization.model.IaeInteractionTypes
import com.sphereon.oauth2.server.authorization.model.IaeSession
import com.sphereon.oauth2.server.authorization.model.IaeSessionStatus
import com.sphereon.oauth2.server.authorization.storage.IaeAtomicAuthorizationCodeExchange
import com.sphereon.oauth2.server.authorization.storage.IaePendingChallengeStorage
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

import dev.zacsweers.metro.ExposeImplBinding

/**
 * Implementation of [HandleIaeFollowUpCommand].
 *
 * Processes Intermediate Requests to the Authorization Challenge Endpoint (OID4VCI 1.1 "Interactive
 * Authorization", draft-ietf-oauth-first-party-apps-04 Section 5.3):
 * 1. Looks up the pending challenge by its `auth_session` in the durable [IaePendingChallengeStorage];
 *    an unknown or expired value is `invalid_session`.
 * 2. Requires the challenge to await an interaction.
 * 3. For [IaeInteractionTypes.OPENID4VP_PRESENTATION], verifies the `openid4vp_response` against the
 *    pinned verifier session and its nonce.
 *
 * 4. Derives the End-User from the verified presentations through the [IaeSubjectResolver]
 *    ([CredentialIaeSubjectResolver] unless a deployment binds its own). No End-User, no code.
 * 5. Asks the [IaeFollowUpAdmission], when the deployment binds one, whether the verified credentials may complete this
 *    authorization; a FORBIDDEN refusal is `access_denied` with the refusal's message, any other error yields no code.
 * 6. Issues an ordinary authorization code (FiPA Section 5.2.1) and stores it only through the
 *    [IaeAtomicAuthorizationCodeExchange], which consumes the challenge in the same transaction, so a
 *    challenge yields at most one code and the token endpoint redeems it like any other.
 *
 * The code carries the challenge's client, its S256 PKCE challenge and its `redirect_uri` only when the
 * initial request had one (FiPA Section 6), authorizes exactly the pinned credential configuration and
 * expires no later than the challenge. [IaeInteractionTypes.AUTH_VIA_WEB] is not offered by the initial
 * request and is refused here.
 *
 * Registered via [com.sphereon.oauth2.server.authorization.impl.command.OAuth2AuthServerCommandDescriptors].
 */
@Inject
@SingleIn(SessionScope::class)
@OptIn(ExperimentalObjCName::class)
@ObjCName("HandleIaeFollowUpCommandImpl", exact = true)
@ExposeImplBinding
class HandleIaeFollowUpCommandImpl(
    execution: SessionExecution,
    private val pendingChallenges: IaePendingChallengeStorage? = null,
    private val verifyPresentation: VerifyIaePresentationCommand? = null,
    private val invoker: AppCommandInvoker,
    private val codeExchange: IaeAtomicAuthorizationCodeExchange? = null,
    private val subjectResolver: IaeSubjectResolver? = null,
    private val secureRandom: SecureRandom,
    private val configProvider: OAuth2ServersConfigProvider,
    private val verifyDpopProof: VerifyDpopProofCommand,
    private val followUpAdmission: IaeFollowUpAdmission? = null,
) : TypedServiceCommandAdapter<HandleIaeFollowUpArgs, IaeResult, IdkError>(
        commandId = HandleIaeFollowUpCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<HandleIaeFollowUpArgs>(),
        outputTypeToken = typeToken<IaeResult>(),
    ),
    HandleIaeFollowUpCommand {
    override val commandId: String get() = HandleIaeFollowUpCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is HandleIaeFollowUpArgs

    override suspend fun doExecute(
        args: HandleIaeFollowUpArgs,
        applyDuring: (HandleIaeFollowUpArgs) -> HandleIaeFollowUpArgs,
    ): IdkResult<IaeResult, IdkError> {
        val applied = applyDuring(args)
        return executeInternal(applied)
    }

    private suspend fun executeInternal(args: HandleIaeFollowUpArgs): IdkResult<IaeResult, IdkError> {
        val storage = pendingChallenges ?: return Err(IdkError.INVALID_STATE(message = "IA durable storage unavailable"))
        // Step 1: the auth_session names exactly one pending, unexpired challenge.
        val session =
            storage.find(args.authSession).getOrElse { return Err(it) }
                ?.takeIf { Clock.System.now().epochSeconds < it.expiresAt }
                ?: return Ok(
                    IaeResult.Error(
                        IaeErrorResponse(
                            error = IaeErrors.INVALID_SESSION,
                            errorDescription = "The auth_session is invalid or expired",
                        ),
                    ),
                )

        // The follow-up must reach the endpoint the challenge was bound to, and prove the bound DPoP key (OID4VCI 1.1).
        val pinnedEndpoint = session.challengePin?.challengeEndpoint
        if (pinnedEndpoint == null || args.challengeEndpoint != pinnedEndpoint) {
            return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.INVALID_SESSION, errorDescription = "The auth_session belongs to another endpoint")))
        }
        val dpopProof = args.dpopProof
        val followUpJkt =
            when {
                dpopProof != null ->
                    verifyDpopProof.execute(
                        VerifyDpopProofOptions(
                            dpopProof = dpopProof,
                            httpMethod = "POST",
                            httpUrl = pinnedEndpoint,
                            expectedJwkThumbprint = session.dpopJkt,
                        ),
                    ).getOrElse {
                        return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.INVALID_DPOP_PROOF, errorDescription = "Invalid DPoP proof")))
                    }.jwkThumbprint
                session.dpopJkt != null ->
                    return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.INVALID_DPOP_PROOF, errorDescription = "The auth_session is bound to a DPoP key")))
                else -> null
            }
        if (session.dpopJkt != null && followUpJkt != session.dpopJkt) {
            return Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.INVALID_DPOP_PROOF, errorDescription = "The DPoP key differs from the auth_session's")))
        }

        // Step 2 (cont): Validate session status is INTERACTION_REQUIRED
        if (session.status != IaeSessionStatus.INTERACTION_REQUIRED) {
            return Ok(
                IaeResult.Error(
                    IaeErrorResponse(
                        error = IaeErrors.INVALID_REQUEST,
                        errorDescription = "Session is not awaiting interaction; current status: ${session.status}",
                    ),
                ),
            )
        }

        // Step 3: Branch on currentInteractionType
        return when (session.currentInteractionType) {
            IaeInteractionTypes.OPENID4VP_PRESENTATION -> {
                handleVpPresentation(args, session, followUpJkt)
            }

            else -> {
                Ok(
                    IaeResult.Error(
                        IaeErrorResponse(
                            error = IaeErrors.INVALID_REQUEST,
                            errorDescription = "Unsupported interaction type: ${session.currentInteractionType}",
                        ),
                    ),
                )
            }
        }
    }

    private suspend fun handleVpPresentation(
        args: HandleIaeFollowUpArgs,
        session: IaeSession,
        dpopJkt: String?,
    ): IdkResult<IaeResult, IdkError> {
        // VP response must be present
        val vpResponse =
            args.openid4vpResponse
                ?: return Ok(
                    IaeResult.Error(
                        IaeErrorResponse(
                            error = IaeErrors.INVALID_REQUEST,
                            errorDescription = "openid4vp_response is required for VP presentation interaction",
                        ),
                    ),
                )

        // Check for VP error
        if (vpResponse.containsKey("error")) {
            val vpError = vpResponse["error"]?.jsonPrimitive?.contentOrNull ?: "unknown_error"
            // The pending challenge is not consumed; it expires on its own and can never yield a code.
            return Ok(
                IaeResult.Error(
                    IaeErrorResponse(
                        error = IaeErrors.ACCESS_DENIED,
                        errorDescription = "VP presentation failed: $vpError",
                    ),
                ),
            )
        }

        // The verifier verifies the presentation exactly as it verifies a direct_post response (trust domains, decryption,
        // status, the challenge-endpoint binding, holder binding on every query), for the session this challenge pinned.
        // It runs as the requester workload: the wallet session never verifies on the verifier's behalf.
        val command =
            verifyPresentation
                ?: (invoker.resolve(VerifyIaePresentationCommand.COMMAND_ID) as? VerifyIaePresentationCommand)
                ?: return accessDenied("IA verifier is not available in this service")
        val verifierSessionId = session.vpSessionId ?: return accessDenied("The challenge has no verifier session")
        val nonce = session.vpNonce ?: return accessDenied("The challenge has no presentation nonce")
        val tenantId = execution.tenantId.takeUnless(String::isBlank) ?: return accessDenied("IA requires a resolved tenant")
        val verified =
            invoker.execute(
                tenantInput = DefaultTenantInputString(tenantId),
                principalInput = InteractiveAuthorizationRequesterPrincipalInput,
                command = command,
                input = VerifyIaePresentationArgs(verifierSessionId = verifierSessionId, nonce = nonce, response = vpResponse),
                correlationId = InteractiveAuthorizationRequester.CORRELATION_PREFIX + execution.sessionContext.correlationId,
            ).getOrElse { return accessDenied("The presentation did not verify") }

        return issueAuthorizationCode(args.authSession, session, verified.credentials, dpopJkt)
    }

    private suspend fun issueAuthorizationCode(
        authSession: String,
        session: IaeSession,
        credentials: List<IaeVerifiedCredential>,
        dpopJkt: String?,
    ): IdkResult<IaeResult, IdkError> {
        val exchange = codeExchange ?: return accessDenied("Interactive authorization code issuance is not available")
        val pin = session.challengePin ?: return accessDenied("The authorization challenge has no pinned credential configuration")
        val codeChallenge = session.codeChallenge
        if (codeChallenge.isNullOrBlank() || session.codeChallengeMethod != PkceMethod.S256.value) {
            return accessDenied("The authorization challenge has no S256 code challenge")
        }
        val subject =
            (subjectResolver ?: CredentialIaeSubjectResolver)
                .resolve(session, credentials)
                .getOrElse { return Err(it) }
                ?: return accessDenied("The presentation does not identify the End-User")

        // The deployment may refuse the presented credentials before any code exists, for instance a credential that
        // already completed the grants it allows. A FORBIDDEN refusal is the wallet's answer; anything else fails closed.
        val credentialDigest = iaeCredentialDigest(credentials)
        followUpAdmission?.let { admission ->
            val tenantId = execution.tenantId.takeUnless(String::isBlank) ?: return accessDenied("IA requires a resolved tenant")
            val admitted =
                admission.admit(
                    tenantId = tenantId,
                    authorizationServerId = pin.authorizationServerId,
                    credentialConfigurationId = pin.credentialConfigurationId,
                    issuerState = session.issuerState,
                    credentialDigest = credentialDigest,
                )
            if (admitted.isErr) {
                val refusal = admitted.error
                if (refusal.category != ErrorCategory.FORBIDDEN) return Err(refusal)
                return accessDenied(refusal.message.defaultMessage)
            }
        }

        val now = Clock.System.now()
        val lifetime = configProvider.serverConfig.authorizationCodeLifetimeSeconds.seconds
        val expiresAt = minOf(now + lifetime, Instant.fromEpochSeconds(session.expiresAt))
        val code =
            AuthorizationCodeData(
                code = secureRandom.newToken(),
                clientId = session.clientId,
                subject = pairwiseSubject(subject),
                // FiPA Section 6: redirect_uri is only required at the token endpoint when the challenge had one.
                redirectUri = session.redirectUri.orEmpty(),
                scope = session.scope,
                codeChallenge = codeChallenge,
                codeChallengeMethod = PkceMethod.S256,
                // RFC 9449 Section 10: the code is bound to the DPoP key the sequence proved; /token must prove it too.
                dpopJkt = dpopJkt,
                authTime = now.epochSeconds,
                issuedAt = now,
                expiresAt = expiresAt,
                additionalData = authorizationCodeData(session, pin.credentialConfigurationId, subject, credentials),
                sessionId = session.sessionId,
            )
        val exchanged = exchange.exchange(authSession, session, code).getOrElse { return Err(it) }
        if (!exchanged) {
            // Consumed, expired or changed since it was read: the challenge yields no (further) code.
            return Ok(
                IaeResult.Error(
                    IaeErrorResponse(
                        error = IaeErrors.INVALID_SESSION,
                        errorDescription = "The auth_session is invalid or expired",
                    ),
                ),
            )
        }
        return Ok(IaeResult.AuthorizationCode(IaeAuthorizationCodeResponse(authorizationCode = code.code)))
    }

    /**
     * A subject is only unique per issuer, so the code subject is the SHA-256 of the issuer and the subject,
     * never the bare subject: two issuers stating the same value never yield the same End-User. The stated
     * subject and its issuer ride along in the code's additional data for the Credential Issuer.
     */
    private fun pairwiseSubject(subject: IaeSubject): String =
        hash("${subject.issuer}\u0000${subject.subject}".encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url()

    private fun accessDenied(description: String): IdkResult<IaeResult, IdkError> =
        Ok(IaeResult.Error(IaeErrorResponse(error = IaeErrors.ACCESS_DENIED, errorDescription = description)))

    internal companion object {
        /** Read by the token endpoint to mint the `openid_credential` authorization details. */
        private const val CREDENTIAL_CONFIGURATION_IDS = "credential_configuration_ids"

        /** Read by the token endpoint as the issuance session the token belongs to. */
        private const val ISSUER_STATE = "issuer_state"
        private const val SUBJECT = "iae_subject"
        private const val SUBJECT_ISSUER = "iae_subject_issuer"
        private const val SUBJECT_CREDENTIAL_TYPE = "iae_subject_credential_type"

        /** What the authorization code of a completed challenge carries to the token endpoint. */
        internal fun authorizationCodeData(
            session: IaeSession,
            credentialConfigurationId: String,
            subject: IaeSubject,
            credentials: List<IaeVerifiedCredential>,
        ): Map<String, Any> =
            buildMap {
                put(CREDENTIAL_CONFIGURATION_IDS, listOf(credentialConfigurationId))
                // As for an ordinary authorization code: the token carries the offer's issuer_state to the issuer.
                session.issuerState?.let { put(ISSUER_STATE, it) }
                put(SUBJECT, subject.subject)
                put(SUBJECT_ISSUER, subject.issuer)
                subject.credentialType?.let { put(SUBJECT_CREDENTIAL_TYPE, it) }
                // The grant is this completed challenge; the digest binds it to the credentials that satisfied it.
                put(IAE_GRANT_ID, session.sessionId)
                put(IAE_VERIFIED_CREDENTIAL_DIGEST, iaeCredentialDigest(credentials))
            }
    }
}

/**
 * SHA-256 over the verified credentials, so the same credentials always give the same digest. The presentation
 * envelope (holder proof, nonce) is left out: it differs on every presentation. A credential whose holder chooses what
 * it discloses (SD-JWT) counts by its issuer-signed part, so disclosing more or other claims of the same credential
 * gives the same digest; any other credential counts by its verified content, with object keys sorted.
 */
internal fun iaeCredentialDigest(credentials: List<IaeVerifiedCredential>): String {
    val canonical =
        credentials
            .map {
                val content = it.issuerSignedCredential?.let { signed -> "issuer-signed\u0000$signed" } ?: canonicalJson(it.verifiedPresentation.credential)
                "${it.issuer.orEmpty()}\u0000${it.credentialType.orEmpty()}\u0000$content"
            }
            .sorted()
            .joinToString("\u0001")
    return hash(canonical.encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url()
}

private fun canonicalJson(element: JsonElement): String =
    when (element) {
        is JsonObject -> element.entries.sortedBy { it.key }.joinToString(",", "{", "}") { (k, v) -> "${JsonPrimitive(k)}:${canonicalJson(v)}" }
        is JsonArray -> element.joinToString(",", "[", "]") { canonicalJson(it) }
        else -> element.toString()
    }
