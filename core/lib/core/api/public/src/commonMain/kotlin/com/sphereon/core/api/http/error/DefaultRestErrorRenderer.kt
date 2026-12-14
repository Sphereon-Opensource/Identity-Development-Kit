package com.sphereon.core.api.http.error

import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Standard REST error response envelope.
 */
@JsExportCompat
@Serializable
data class RestErrorBody(
    val error: RestErrorDetail,
)

/**
 * Error detail within the REST error envelope.
 */
@JsExportCompat
@Serializable
data class RestErrorDetail(
    val code: String,
    val message: String,
    val category: ErrorCategory,
    val details: Map<String, String> = emptyMap(),
)

/**
 * Canonical mapping from [ErrorCategory] to HTTP status code.
 *
 * This is the SINGLE SOURCE OF TRUTH for category-to-HTTP-status mapping.
 * All HTTP error rendering should use this function.
 */
fun categoryToHttpStatus(category: ErrorCategory): Int =
    when (category) {
        ErrorCategory.VALIDATION -> HTTP_BAD_REQUEST
        ErrorCategory.UNAUTHORIZED -> HTTP_UNAUTHORIZED
        ErrorCategory.FORBIDDEN -> HTTP_FORBIDDEN
        ErrorCategory.NOT_FOUND -> HTTP_NOT_FOUND
        ErrorCategory.CONFLICT -> HTTP_CONFLICT
        ErrorCategory.PRECONDITION_FAILED -> HTTP_PRECONDITION_FAILED
        ErrorCategory.UNPROCESSABLE_ENTITY -> HTTP_UNPROCESSABLE_ENTITY
        ErrorCategory.RATE_LIMITED -> HTTP_TOO_MANY_REQUESTS
        ErrorCategory.UNAVAILABLE -> HTTP_SERVICE_UNAVAILABLE
        ErrorCategory.INTERNAL -> HTTP_INTERNAL_SERVER_ERROR
        ErrorCategory.PROTOCOL -> HTTP_NOT_IMPLEMENTED
    }

/**
 * Error meta key marking an error as "accepted, pending": the action did not run now, but was accepted and waits for
 * something else, such as another person's approval. Set it to `"true"`. HTTP renders such an error as
 * 202 Accepted, with the error's code, message and details as the body, so a client can follow the pending work.
 */
const val ACCEPTED_PENDING_META: String = "acceptedPending"

/** True when [error] was accepted and waits, see [ACCEPTED_PENDING_META]. */
fun isAcceptedPending(error: IdkErrorType): Boolean = error.meta[ACCEPTED_PENDING_META]?.toString() == "true"

/** The HTTP status of [error]: 202 for an accepted, pending action, otherwise from its category. */
fun errorHttpStatus(error: IdkErrorType): Int = if (isAcceptedPending(error)) HTTP_ACCEPTED else categoryToHttpStatus(error.category)

/** The body of an accepted, pending action: what was accepted and how to follow it. */
@JsExportCompat
@Serializable
data class RestAcceptedPendingBody(
    val code: String,
    val message: String,
    val details: Map<String, String> = emptyMap(),
)

private const val HTTP_ACCEPTED = 202
private const val HTTP_BAD_REQUEST = 400
private const val HTTP_UNAUTHORIZED = 401
private const val HTTP_FORBIDDEN = 403
private const val HTTP_NOT_FOUND = 404
private const val HTTP_CONFLICT = 409
private const val HTTP_PRECONDITION_FAILED = 412
private const val HTTP_UNPROCESSABLE_ENTITY = 422
private const val HTTP_TOO_MANY_REQUESTS = 429
private const val HTTP_INTERNAL_SERVER_ERROR = 500
private const val HTTP_NOT_IMPLEMENTED = 501
private const val HTTP_SERVICE_UNAVAILABLE = 503

/**
 * Default REST error renderer.
 *
 * Produces responses with standard JSON error envelope and appropriate HTTP status
 * derived from the error's [ErrorCategory].
 */
@JsExportCompat
class DefaultRestErrorRenderer : HttpErrorRenderer {
    private val json =
        Json {
            encodeDefaults = false
            ignoreUnknownKeys = true
        }

    override fun render(
        error: IdkErrorType,
        request: GenericHttpRequest?,
    ): GenericHttpResponse {
        val status = errorHttpStatus(error)
        val details =
            error.meta
                .filterValues { it != null }
                .filterKeys { it != ACCEPTED_PENDING_META }
                .mapValues { it.value.toString() }
                .ifEmpty { emptyMap() }
        if (status == HTTP_ACCEPTED) {
            return GenericHttpResponse(
                statusCode = status,
                headers = mapOf("Content-Type" to "application/json"),
                body = json.encodeToString(RestAcceptedPendingBody(error.code, error.message.defaultMessage, details)),
            )
        }
        val body =
            RestErrorBody(
                error =
                    RestErrorDetail(
                        code = error.code,
                        message = error.message.defaultMessage,
                        category = error.category,
                        details = details,
                    ),
            )
        val headers =
            buildMap {
                put("Content-Type", "application/json")
                error.retryAfter?.let { retryAfter ->
                    put("Retry-After", retryAfter.inWholeSeconds.coerceAtLeast(1).toString())
                }
                error.meta["WWW-Authenticate"]
                    ?.toString()
                    ?.takeIf { it.isNotBlank() && '\r' !in it && '\n' !in it }
                    ?.let { wwwAuth ->
                        put("WWW-Authenticate", wwwAuth)
                    }
            }
        return GenericHttpResponse(
            statusCode = status,
            headers = headers,
            body = json.encodeToString(body),
        )
    }
}
