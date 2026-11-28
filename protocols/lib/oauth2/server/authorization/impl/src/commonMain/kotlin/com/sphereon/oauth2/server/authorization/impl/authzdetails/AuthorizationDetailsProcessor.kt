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

package com.sphereon.oauth2.server.authorization.impl.authzdetails

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.Log
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.common.config.OAuth2ServersConfigProvider
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailOutcome
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsGrantContext
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsRequestContext
import com.sphereon.oauth2.server.authorization.authzdetails.AuthorizationDetailsTypeHandler
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError
import com.sphereon.oauth2.server.authorization.impl.config.UnconfiguredServersConfigProvider
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Multibinds
import dev.zacsweers.metro.SingleIn
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Declares the [AuthorizationDetailsTypeHandler] multibinding as allow-empty. */
@ContributesTo(SessionScope::class)
interface AuthorizationDetailsTypeHandlerMultibindings {
    @Multibinds(allowEmpty = true)
    fun authorizationDetailsTypeHandlers(): Set<AuthorizationDetailsTypeHandler>
}

/**
 * RFC 9396 processing over the registry of [AuthorizationDetailsTypeHandler]s: parsing (section 2), request-time
 * validation and client policy (sections 5 and 10), authorization for the subject, subset selection for token
 * requests (section 6), per-token issuance (section 7) and audience filtering (section 9).
 *
 * Refusals are `invalid_authorization_details`; a handler error is a server error. The supported types are the
 * registered handlers, narrowed to `authorization-details-types-supported` when the server configures that list.
 */
@Inject
@SingleIn(SessionScope::class)
class AuthorizationDetailsProcessor(
    private val handlers: Set<AuthorizationDetailsTypeHandler>,
    private val configProvider: OAuth2ServersConfigProvider,
) {
    private val byType: Map<String, AuthorizationDetailsTypeHandler> by lazy {
        handlers.groupBy { it.type }.mapValues { (type, sameType) ->
            if (sameType.size > 1) log.warn("Several authorization details handlers for type=$type; the first one is used")
            sameType.first()
        }
    }

    /** Section 10 `authorization_details_types_supported`, sorted; empty when no type is supported. */
    fun supportedTypes(): List<String> =
        supportedTypes(runCatching { configProvider.serverConfig.authorizationDetailsTypesSupported }.getOrNull())

    internal fun supportedTypes(configured: List<String>?): List<String> {
        val registered = byType.keys.sorted()
        return if (configured == null) registered else registered.filter { it in configured }
    }

    /**
     * Parses and validates the raw `authorization_details` parameter of a request. Absent or blank yields an empty
     * list. Every detail must be of a supported type, of a type the client is registered for when the client
     * declares `authorization_details_types`, and accepted by its handler.
     */
    suspend fun validateRequest(
        raw: String?,
        context: AuthorizationDetailsRequestContext,
    ): IdkResult<List<JsonObject>, AuthorizationServerError> {
        val parsed = parse(raw, context.client.clientId).getOrElse { return Err(it) }
        if (parsed.isEmpty()) return Ok(emptyList())
        val supported = supportedTypes().toSet()
        val clientTypes = context.client.authorizationDetailsTypes
        val validated = ArrayList<JsonObject>(parsed.size)
        for (detail in parsed) {
            val type = detail.type()
            val handler = byType[type]?.takeIf { type in supported }
                ?: return invalid("Unknown authorization details type '$type'", context.client.clientId)
            if (clientTypes != null && type !in clientTypes) {
                return invalid("Client is not registered for authorization details type '$type'", context.client.clientId)
            }
            val outcome =
                handler.validate(detail, context).getOrElse { error -> return serverError(type, error) }
            validated += outcome.acceptedOr(type, context.client.clientId) { return Err(it) }
        }
        checkOccurrences(validated, context.client.clientId)?.let { return Err(it) }
        return Ok(validated)
    }

    /**
     * Authorization for the subject: each handler accepts, narrows, enriches, refuses or leaves out its details.
     * Returns the granted details.
     */
    suspend fun authorize(
        details: List<JsonObject>,
        context: AuthorizationDetailsGrantContext,
    ): IdkResult<List<JsonObject>, AuthorizationServerError> {
        val granted = ArrayList<JsonObject>(details.size)
        for (detail in details) {
            val type = detail.type()
            val handler = byType[type] ?: return invalid("Unknown authorization details type '$type'", context.clientId)
            val outcome = handler.authorize(detail, context).getOrElse { error -> return serverError(type, error) }
            outcome.rejection?.let { return invalid(it, context.clientId) }
            outcome.detail?.let { granted += it }
        }
        return Ok(granted)
    }

    /**
     * Section 6: the details a token request asks for, each contained in one of the [granted] details of its type.
     * An empty [requested] selects the whole grant. A requested detail that matches a granted one apart from the
     * informational fields the server added resolves to the granted detail.
     */
    fun select(
        requested: List<JsonObject>,
        granted: List<JsonObject>,
        clientId: String,
    ): IdkResult<List<JsonObject>, AuthorizationServerError> {
        if (requested.isEmpty()) return Ok(granted)
        val selected = ArrayList<JsonObject>(requested.size)
        for (detail in requested) {
            val type = detail.type()
            val handler = byType[type] ?: return invalid("Unknown authorization details type '$type'", clientId)
            val match =
                granted.firstOrNull { candidate -> candidate.type() == type && handler.isWithin(detail, candidate) }
                    ?: return invalid("Requested authorization details of type '$type' exceed the grant", clientId)
            selected += handler.narrow(detail, match)
        }
        return Ok(selected)
    }

    /** Section 7: the details as assigned to one access token. */
    suspend fun issue(
        details: List<JsonObject>,
        context: AuthorizationDetailsGrantContext,
    ): IdkResult<List<JsonObject>, AuthorizationServerError> {
        val issued = ArrayList<JsonObject>(details.size)
        for (detail in details) {
            val type = detail.type()
            val handler = byType[type] ?: return invalid("Unknown authorization details type '$type'", context.clientId)
            issued += handler.issue(detail, context).getOrElse { error -> return serverError(type, error) }
        }
        return Ok(issued)
    }

    /** Section 9.1: the details for a JWT access token and introspection, filtered to [audience]. */
    fun forAudience(
        details: List<JsonObject>,
        audience: List<String>,
    ): List<JsonObject> = details.mapNotNull { detail -> byType[detail.type()]?.forAudience(detail, audience) }

    /**
     * Section 2 structure only: a JSON array of objects that each carry a string `type`. Absent or blank yields an
     * empty list. Used directly for a token request that narrows a grant, where containment in the grant ([select])
     * is the check.
     */
    fun parse(
        raw: String?,
        clientId: String,
    ): IdkResult<List<JsonObject>, AuthorizationServerError> {
        if (raw.isNullOrBlank()) return Ok(emptyList())
        val array =
            runCatching { Json.parseToJsonElement(raw) }.getOrNull() as? JsonArray
                ?: return invalid("authorization_details must be a JSON array of objects", clientId)
        val details = ArrayList<JsonObject>(array.size)
        for (element in array) {
            val detail = element as? JsonObject ?: return invalid("Every authorization_details entry must be a JSON object", clientId)
            val type = (detail[AuthorizationDetailsTypeHandler.TYPE] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (type.isNullOrBlank()) return invalid("Every authorization_details entry requires a string type", clientId)
            details += detail
        }
        return Ok(details)
    }

    private fun checkOccurrences(
        details: List<JsonObject>,
        clientId: String,
    ): AuthorizationServerError? {
        val repeated =
            details.groupingBy { it.type() }.eachCount().entries.firstOrNull { (type, count) ->
                count > 1 && byType[type]?.singleOccurrence == true
            } ?: return null
        return AuthorizationServerError.InvalidAuthorizationDetails(
            details = "At most one authorization details entry of type '${repeated.key}' is allowed",
            clientId = clientId,
        )
    }

    private inline fun AuthorizationDetailOutcome.acceptedOr(
        type: String,
        clientId: String,
        onError: (AuthorizationServerError) -> Nothing,
    ): JsonObject {
        rejection?.let { onError(AuthorizationServerError.InvalidAuthorizationDetails(details = it, clientId = clientId)) }
        return detail?.takeIf { it.type() == type }
            ?: onError(AuthorizationServerError.InvalidAuthorizationDetails(details = "Authorization details of type '$type' were not accepted", clientId = clientId))
    }

    private fun <T> invalid(
        reason: String,
        clientId: String?,
    ): IdkResult<T, AuthorizationServerError> = Err(AuthorizationServerError.InvalidAuthorizationDetails(details = reason, clientId = clientId))

    private fun <T> serverError(
        type: String,
        error: IdkError,
    ): IdkResult<T, AuthorizationServerError> {
        log.warn("Authorization details handler failed type=$type code=${error.code}")
        return Err(AuthorizationServerError.ServerError(details = "Authorization details processing failed for type '$type'", exception = error.exception))
    }

    companion object {
        private val log = Log.app().withTag("AuthorizationDetails")

        /** The `type` of a parsed detail. */
        fun JsonObject.type(): String = (this[AuthorizationDetailsTypeHandler.TYPE] as? JsonPrimitive)?.content.orEmpty()

        /** Stored form: a JSON array, or null when there are no details. */
        fun encode(details: List<JsonObject>): String? = details.takeIf { it.isNotEmpty() }?.let { JsonArray(it).toString() }

        /** Reads the stored form; null when [stored] is not a JSON array of objects. Absent or blank is an empty list. */
        fun decode(stored: String?): List<JsonObject>? {
            if (stored.isNullOrBlank()) return emptyList()
            val array = runCatching { Json.parseToJsonElement(stored) }.getOrNull() as? JsonArray ?: return null
            return array.map { it as? JsonObject ?: return null }
        }

        /** An instance outside the DI graph that knows the built-in `openid_credential` type. */
        fun standalone(
            handlers: Set<AuthorizationDetailsTypeHandler> = setOf(OpenIdCredentialAuthorizationDetailsHandler()),
            configProvider: OAuth2ServersConfigProvider = UnconfiguredServersConfigProvider,
        ): AuthorizationDetailsProcessor = AuthorizationDetailsProcessor(handlers, configProvider)
    }
}
