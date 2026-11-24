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

package com.sphereon.openid.oid4vp.universal

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlinx.serialization.json.JsonElement

/**
 * What is known about an authorization request just before it is created: the resolved request settings,
 * never presented data. [queryVersion] is the stored query version the request is pinned to, when a stored
 * query is used.
 */
data class AuthorizationRequestCreationContext(
    val tenantId: String,
    val verifierId: String? = null,
    val queryId: String? = null,
    val queryVersion: String? = null,
    val templateId: String? = null,
    val correlationId: String,
    val operationId: String? = null,
)

/**
 * What a creation hook produced for one authorization request: [creationFields] are named values the hook derived
 * before the request existed. The command stores them on the authorization session, so processing after the
 * response is validated can read them. They may hold personal data; they are never logged.
 */
data class AuthorizationRequestCreationResult(
    val creationFields: Map<String, JsonElement> = emptyMap(),
) {
    companion object {
        val NONE: AuthorizationRequestCreationResult = AuthorizationRequestCreationResult()
    }
}

/**
 * Extension point of the create-authorization-request command. It runs once per created request, after the
 * request settings are validated and before the request exists, so it sees every way a request is created.
 * A failure refuses the request; the fields of a success are stored on the session. Assemblies that bind
 * nothing get no behaviour.
 */
interface AuthorizationRequestCreationHook {
    suspend fun beforeCreate(context: AuthorizationRequestCreationContext): IdkResult<AuthorizationRequestCreationResult, IdkError>
}

/**
 * Exposes the hook as an optional graph accessor so the command can declare it as a nullable parameter.
 * An implementation contributes both `binding<AuthorizationRequestCreationHook>()` and
 * `binding<AuthorizationRequestCreationHook?>()`.
 */
@ContributesTo(SessionScope::class)
interface AuthorizationRequestCreationHookOptionalProvider {
    @OptionalBinding
    val optionalAuthorizationRequestCreationHook: AuthorizationRequestCreationHook? get() = null
}
