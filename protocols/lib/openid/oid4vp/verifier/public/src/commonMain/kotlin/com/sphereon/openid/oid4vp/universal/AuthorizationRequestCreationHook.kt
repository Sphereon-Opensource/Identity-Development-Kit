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

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vp.verifier.hook.AuthorizationExchangeHook
import com.sphereon.openid.oid4vp.verifier.hook.PresentationFailureContext
import com.sphereon.openid.oid4vp.verifier.hook.PresentationFailureReason
import com.sphereon.openid.oid4vp.verifier.hook.reportPresentationFailure
import com.sphereon.openid.oid4vp.verifier.hook.requestObjectParameters
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionError
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * What is known about an authorization request just before it is created: the resolved request settings,
 * never presented data. [queryVersion] is the stored query version the request is pinned to, when a stored
 * query is used. [fields] are the named values the caller handed in with the request
 * and stored on the session with what the hooks produce.
 */
data class AuthorizationRequestCreationContext(
    val tenantId: String,
    val verifierId: String? = null,
    val queryId: String? = null,
    val queryVersion: String? = null,
    val templateId: String? = null,
    val correlationId: String,
    val operationId: String? = null,
    val fields: Map<String, JsonElement> = emptyMap(),
)

/**
 * An authorization request that was just created and stored. [requestParameters] are its parameters as the Wallet
 * receives them, before signing. [requestUri] is the `request_uri` the Wallet fetches the Request Object from, null
 * when the request is passed by value. [authorizationRequestUri] is the URI handed to the End-User to open the Wallet,
 * null for a Digital Credentials API request. [fields] are the session's stored fields so far.
 */
data class AuthorizationRequestCreatedContext(
    val creation: AuthorizationRequestCreationContext,
    val sessionId: String,
    val requestParameters: JsonObject,
    val requestUri: String? = null,
    val authorizationRequestUri: String? = null,
    val fields: Map<String, JsonElement> = emptyMap(),
)

/**
 * What a creation hook produced for one authorization request: [creationFields] are named values the hook derived.
 * The command adds them to the fields stored on the authorization session, replacing values under the same name, so
 * the later extension points and the processing after the response is validated can read them. They may hold personal
 * data; they are never logged.
 */
data class AuthorizationRequestCreationResult(
    val creationFields: Map<String, JsonElement> = emptyMap(),
) {
    companion object {
        val NONE: AuthorizationRequestCreationResult = AuthorizationRequestCreationResult()
    }
}

/**
 * Extension points of the create-authorization-request command, so they see every way a request is created. Each
 * runs once per request, in this order:
 *
 * - [beforeCreate], after the request settings are validated and before the nonce or the request exists;
 * - [afterNonce], right after the nonce is generated, with the fields stored so far;
 * - [afterCreate], after the request is built and stored and its URIs are known.
 *
 * A failure of [beforeCreate] or [afterNonce] refuses the request before anything is stored. A failure of
 * [afterCreate] refuses it as well: the stored session moves to the error state, so nothing can answer it. The fields
 * of a success are stored on the session. Assemblies that bind nothing get no behaviour.
 */
interface AuthorizationRequestCreationHook {
    suspend fun beforeCreate(context: AuthorizationRequestCreationContext): IdkResult<AuthorizationRequestCreationResult, IdkError>

    suspend fun afterNonce(
        context: AuthorizationRequestCreationContext,
        nonce: String,
        fields: Map<String, JsonElement>,
    ): IdkResult<AuthorizationRequestCreationResult, IdkError> = Ok(AuthorizationRequestCreationResult.NONE)

    suspend fun afterCreate(context: AuthorizationRequestCreatedContext): IdkResult<AuthorizationRequestCreationResult, IdkError> =
        Ok(AuthorizationRequestCreationResult.NONE)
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

/** Runs the last creation stage and closes a refused session before returning its error. */
suspend fun AuthorizationRequestCreationHook.completeCreation(
    store: AuthorizationSessionStore,
    exchangeHook: AuthorizationExchangeHook?,
    context: AuthorizationRequestCreationContext,
    session: AuthorizationSession,
    requestUri: String?,
    authorizationRequestUri: String?,
): IdkResult<AuthorizationSession, IdkError> {
    val created = afterCreate(
        AuthorizationRequestCreatedContext(
            creation = context,
            sessionId = session.sessionId,
            requestParameters = session.authorizationRequest.requestObjectParameters(),
            requestUri = requestUri,
            authorizationRequestUri = authorizationRequestUri,
            fields = session.creationFields,
        ),
    ).getOrElse { refusal ->
        val refused = store.updateStatus(
            correlationId = session.correlationId,
            status = AuthorizationSessionStatus.ERROR,
            error = AuthorizationSessionError(code = "request_refused", message = "The authorization request was refused"),
        ).getOrElse { return Err(it) }
        exchangeHook?.reportPresentationFailure(
            PresentationFailureContext(
                session = refused,
                reason = PresentationFailureReason.REQUEST_REFUSED,
                error = "request_refused",
                errorDescription = refusal.message.defaultMessage,
            ),
        )
        return Err(refusal)
    }
    if (created.creationFields.isEmpty()) return Ok(session)
    return store.mergeCreationFields(session.correlationId, created.creationFields).map { it ?: session }
}
