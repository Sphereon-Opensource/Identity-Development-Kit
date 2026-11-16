/* © 2026 Sphereon International B.V. */
package com.sphereon.oauth2.server.authorization.impl.command.introspection

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.command.IaeIntrospectionGrantAuthorizer
import com.sphereon.oauth2.server.authorization.service.InternalClientRoleResolver
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * Admits only the authorization server's own Credential Issuer to the Interactive Authorization grant facts.
 *
 * The caller is the client the introspection command was invoked for. The HTTP introspection endpoint authenticates
 * that client before it gets here, and the hosted Credential Issuer invokes the command in-process with the client of
 * its `issuer` role. The admitted client comes from the server's own configuration: the internal client of the
 * `issuer` role of the active authorization server. Every other internal client, such as another resource server,
 * is refused, as is a server without an `issuer` role.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<IaeIntrospectionGrantAuthorizer>())
@ContributesBinding(SessionScope::class, binding = binding<IaeIntrospectionGrantAuthorizer?>())
class IssuerRoleIaeIntrospectionGrantAuthorizer(
    private val roleResolver: InternalClientRoleResolver,
) : IaeIntrospectionGrantAuthorizer {
    override suspend fun allows(
        callerClientId: String,
        tokenAudience: List<String>,
        tokenIssuer: String?,
        tokenScope: String?,
    ): IdkResult<Boolean, IdkError> {
        val issuerClient = roleResolver.resolveClientId(ISSUER_ROLE) ?: return Ok(false)
        return Ok(callerClientId.isNotBlank() && callerClientId == issuerClient)
    }

    private companion object {
        /** The internal-client role of the Credential Issuer, as `oauth2.servers.<id>.internal-clients.issuer`. */
        const val ISSUER_ROLE = "issuer"
    }
}
