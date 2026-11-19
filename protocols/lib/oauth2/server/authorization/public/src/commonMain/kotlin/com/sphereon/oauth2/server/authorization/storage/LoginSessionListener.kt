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

package com.sphereon.oauth2.server.authorization.storage

import kotlin.time.Instant

/**
 * Request-side facts about a browser sign-in that created an [OidcLoginSession]. Lets a listener
 * keep a per-account record of sign-in sessions and the browsers (devices) they came from.
 *
 * @property userAgent the request's `User-Agent` header, verbatim, or null when absent.
 * @property remoteAddress the client network address as reported by the transport, or null when
 *   the transport does not expose a trustworthy value. Never derived from client-controlled
 *   forwarding headers by the authorization server itself.
 * @property deviceId opaque, random identifier carried in the long-lived `oidc_device_id` browser
 *   cookie. Stable across sign-ins from the same browser profile until the cookie is cleared.
 * @property newDevice true when the browser presented no usable device cookie and [deviceId] was
 *   minted for this sign-in.
 * @property applicationId the application id stamped on the pending authorization request, or
 *   null in application-agnostic mode.
 * @property credentialReference opaque reference to the credential that authenticated the user, as
 *   exposed by the authentication provider (for example a passkey credential id), or null.
 */
data class LoginSessionContext(
    val userAgent: String?,
    val remoteAddress: String?,
    val deviceId: String,
    val newDevice: Boolean,
    val applicationId: String?,
    val credentialReference: String?,
)

/**
 * Observer of browser login session lifecycle events. The authorization server calls it after the
 * corresponding [OidcLoginSessionStore] operation succeeded.
 *
 * A listener failure never fails the sign-in, the session refresh or the logout: callers catch
 * every non-cancellation exception, log it and continue. Implementations should therefore be
 * idempotent and must not rely on being able to veto the operation.
 *
 * The default binding is a no-op. Replace it with `@ContributesBinding(replaces = [...])`.
 */
interface LoginSessionListener {
    /** A new [session] was persisted after a successful end-user authentication. */
    suspend fun onLoginSessionCreated(
        session: OidcLoginSession,
        context: LoginSessionContext,
    )

    /** The idle lifetime of the session [sessionId] was extended at [at]. */
    suspend fun onLoginSessionTouched(
        sessionId: String,
        at: Instant,
    )

    /** The session [sessionId] was revoked, for example by RP-initiated logout. */
    suspend fun onLoginSessionEnded(sessionId: String)
}
