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

package com.sphereon.oauth2.server.authorization.impl.storage

import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.storage.LoginSessionContext
import com.sphereon.oauth2.server.authorization.storage.LoginSessionListener
import com.sphereon.oauth2.server.authorization.storage.OidcLoginSession
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.time.Instant

/**
 * Default [LoginSessionListener] that ignores every login session event. Deployments that keep
 * a record of sign-in sessions or devices contribute their own listener with
 * `replaces = [NoOpLoginSessionListener::class]`.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<LoginSessionListener>())
class NoOpLoginSessionListener : LoginSessionListener {
    override suspend fun onLoginSessionCreated(
        session: OidcLoginSession,
        context: LoginSessionContext,
    ) = Unit

    override suspend fun onLoginSessionTouched(
        sessionId: String,
        at: Instant,
    ) = Unit

    override suspend fun onLoginSessionEnded(sessionId: String) = Unit
}
