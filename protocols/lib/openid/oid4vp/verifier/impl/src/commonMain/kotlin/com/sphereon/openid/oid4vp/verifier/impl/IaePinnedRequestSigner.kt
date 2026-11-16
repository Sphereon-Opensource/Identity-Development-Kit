package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.client.command.CreateSignedJarArgs
import com.sphereon.oauth2.client.command.CreateSignedJarCommand
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.verifier.requesturi.RequestObjectSigningConfig
import com.sphereon.openid.oid4vp.verifier.requesturi.VerifierSignerBinding
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn

/** Internal only: caller must authorize the tenant-scoped mapping before invoking this signer. */
@Inject
@SingleIn(SessionScope::class)
class IaePinnedRequestSigner(
    private val sessions: AuthorizationSessionStore,
    private val signing: RequestObjectSigningConfig,
    private val createSignedJar: CreateSignedJarCommand,
) {
    suspend fun sign(correlationId: String, verifierId: String, queryId: String, queryVersion: Int,
                     nonce: String, federationEntityId: String, challengeEndpoint: String): IdkResult<String, IdkError> {
        // No request_uri delivery occurred: failed signing and retries must not consume the session.
        val session = sessions.getForRequestUri(correlationId, markRetrieved = false).getOrElse { return Err(it) }
            ?: return Err(IdkError.INVALID_STATE(message = "IAE session unavailable or no longer eligible"))
        val request = session.authorizationRequest
        if (session.correlationId != correlationId || session.instanceId != verifierId ||
            session.verifierId != verifierId || session.dcqlQueryId != queryId ||
            session.dcqlQueryVersion != queryVersion || queryVersion <= 0 || request.nonce != nonce ||
            session.iaeChallengeEndpoint != challengeEndpoint || challengeEndpoint.isBlank() ||
            request.responseMode !in setOf("ia_post", "ia_post.jwt") || request.redirectUri != null ||
            request.additionalParameters.containsKey("response_uri"))
            return Err(IdkError.INVALID_STATE(message = "IAE pinned session mismatch"))
        if (!signing.enabled) return Err(IdkError.INVALID_STATE(message = "IAE signing disabled"))
        val binding = signing.resolveSignerBinding(ClientIdScheme.OPENID_FEDERATION) as? VerifierSignerBinding.Federation
            ?: return Err(IdkError.INVALID_STATE(message = "IAE federation signer unavailable"))
        if (binding.entityIdentifier != federationEntityId || request.clientId != binding.clientId)
            return Err(IdkError.INVALID_STATE(message = "IAE signer mismatch"))
        val jarRequest = request.copy(requestUri = null, request = null,
            additionalParameters = request.additionalParameters.filterKeys { it != "request_uri_method" })
        val args = CreateSignedJarArgs(
            authorizationRequest = jarRequest,
            signingKey = signing.resolveSigningKey(), issuer = binding.requestObjectIssuer(),
            audience = signing.audience, expirationSeconds = signing.expirationSeconds,
            kid = binding.kid, x5c = null, includeIss = signing.includeIss,
        )
        val jar = createSignedJar.execute(args).getOrElse { return Err(it) }.value
        if (jar.split('.').let { it.size != 3 || it.any(String::isBlank) })
            return Err(IdkError.INVALID_STATE(message = "IAE signer did not return a signed JAR"))
        return Ok(jar)
    }
}


