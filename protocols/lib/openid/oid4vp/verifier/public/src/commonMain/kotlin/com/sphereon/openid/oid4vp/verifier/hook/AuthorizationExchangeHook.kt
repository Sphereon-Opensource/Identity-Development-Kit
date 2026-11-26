/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.openid.oid4vp.verifier.hook

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.Log
import com.sphereon.di.session.SessionScope
import kotlin.coroutines.cancellation.CancellationException
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject

/** How the Wallet fetched the Request Object from the Request URI endpoint (OpenID4VP 1.0, section 5.10). */
@Serializable
enum class RequestObjectRetrievalMethod(val value: String) {
    GET("get"),
    POST("post"),
}

/**
 * One fetch of the Request Object, before the verifier builds and signs it.
 *
 * [session] is the stored authorization session the fetch names. [walletMetadata] is the `wallet_metadata` the Wallet
 * posted, parsed as a JSON object; it is null on a GET, when none was posted, or when the posted value is not a JSON
 * object. [walletNonce] is the posted `wallet_nonce`. [retrievalId] is unique per fetch, so work keyed by it runs again
 * for a second fetch.
 */
data class RequestObjectRetrievalContext(
    val session: AuthorizationSession,
    val method: RequestObjectRetrievalMethod,
    val walletMetadata: JsonObject? = null,
    val walletNonce: String? = null,
    val retrievalId: String,
)

/**
 * What an extension point produced for the exchange: named [fields] the verifier adds to the session's
 * [AuthorizationSession.creationFields], replacing values under the same name, so later extension points see them.
 * They may hold personal data; they are never logged.
 */
@Serializable
data class AuthorizationExchangeHookResult(
    val fields: Map<String, JsonElement> = emptyMap(),
) {
    companion object {
        val NONE: AuthorizationExchangeHookResult = AuthorizationExchangeHookResult()
    }
}

/** Why a presentation ended without an accepted result. [value] is the stable name extension points receive. */
enum class PresentationFailureReason(val value: String) {
    /** The Wallet answered with an Authorization Error Response (OpenID4VP 1.0, section 8.5). */
    WALLET_ERROR("wallet_error"),

    /** The Authorization Response could not be parsed or did not validate. */
    VALIDATION_FAILED("validation_failed"),

    /** An extension point refused the request after it was created or while the Wallet fetched it. */
    REQUEST_REFUSED("request_refused"),

    /** The session expired before the exchange completed. */
    EXPIRED("expired"),
}

/**
 * A presentation that ended without an accepted result. [session] is the session as the verifier last read it; it may
 * already be gone from the store, for example after it expired. [error] is the protocol error code when there is one
 * (the Wallet's error code, or the verifier's error code), [errorDescription] a description of it.
 */
data class PresentationFailureContext(
    val session: AuthorizationSession,
    val reason: PresentationFailureReason,
    val error: String? = null,
    val errorDescription: String? = null,
)

/**
 * Extension points of a running OpenID4VP exchange, after its authorization request exists. Assemblies that bind
 * nothing get no behaviour.
 *
 * [beforeRequestObject] runs on every fetch of the Request Object by reference, before it is built and signed; a
 * failure refuses the fetch: the endpoint answers with an HTTP error, which ends the exchange for the Wallet, and the
 * session moves to the error state. The fields of a success are stored on the session. It never runs for a request
 * that has no Request URI, such as a Digital Credentials API request.
 *
 * [onPresentationFailed] reports an exchange that ended without an accepted result. It is informational: it never
 * changes the answer to the Wallet, and an implementation must not throw. It may run more than once for a session (a
 * Wallet error followed by a response that fails validation); an implementation that must act once per session
 * deduplicates itself.
 */
interface AuthorizationExchangeHook {
    suspend fun beforeRequestObject(context: RequestObjectRetrievalContext): IdkResult<AuthorizationExchangeHookResult, IdkError> =
        Ok(AuthorizationExchangeHookResult.NONE)

    suspend fun onPresentationFailed(context: PresentationFailureContext) {}
}

/**
 * Calls [AuthorizationExchangeHook.onPresentationFailed] so that nothing it does reaches the caller: an exception is
 * swallowed and logged with its type only. Cancellation still propagates.
 */
suspend fun AuthorizationExchangeHook.reportPresentationFailure(context: PresentationFailureContext) {
    try {
        onPresentationFailed(context)
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: Throwable) {
        failureLog.warn("A failed presentation could not be reported: ${failure::class.simpleName}")
    }
}

private val failureLog = Log.app().withTag("Oid4vpExchangeHook")

/**
 * Exposes the hook as an optional graph accessor so verifier commands can declare it as a nullable parameter.
 * An implementation contributes both `binding<AuthorizationExchangeHook>()` and `binding<AuthorizationExchangeHook?>()`.
 */
@ContributesTo(SessionScope::class)
interface AuthorizationExchangeHookOptionalBindings {
    @OptionalBinding
    val optionalAuthorizationExchangeHook: AuthorizationExchangeHook? get() = null
}

private val requestParameterJson = Json { explicitNulls = false }

/**
 * The parameters of this authorization request as a JSON object, the way the Request Object carries them before
 * signing: the self-referencing `request` and `request_uri` and the URL-only `request_uri_method` are left out.
 */
fun AuthorizationRequest.requestObjectParameters(): JsonObject {
    val parameters =
        requestParameterJson
            .encodeToJsonElement(AuthorizationRequest.serializer(), copy(requestUri = null, request = null))
            .jsonObject
    return JsonObject(parameters.filterKeys { it !in REQUEST_OBJECT_EXCLUDED_PARAMETERS })
}

private val REQUEST_OBJECT_EXCLUDED_PARAMETERS = setOf("request", "request_uri", "request_uri_method")
