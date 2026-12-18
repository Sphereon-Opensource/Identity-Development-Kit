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

package com.sphereon.openid.oid4vp.holder.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.openid.oid4vp.holder.HolderDeliveryErrorCodes
import com.sphereon.openid.oid4vp.holder.SubmissionResult
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.request.forms.submitForm
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.isSuccess
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

private val PROTOCOL_REFUSAL_CODES = setOf("invalid_request", "access_denied", "invalid_presentation", "invalid_vp_token")

/** One command invocation, including any fallback from encrypting an OAuth error to posting it directly. */
internal class AuthorizationResponsePost(
    private val factory: HttpClientFactory,
    private val logger: SessionLogService,
) {
    var started: Boolean = false
        private set

    suspend fun post(
        responseUri: String,
        formParameters: Parameters,
        failureCode: String,
    ): IdkResult<SubmissionResult, IdkError> {
        val client = factory.createClient(responseSubmissionOptions())
        try {
            started = true
            val response = try {
                client.submitForm(url = responseUri, formParameters = formParameters)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                return Err(
                    IdkError.fromString(
                        message = "Failed to submit authorization response: ${failure.message}",
                        code = if (failure.failedToConnect()) HolderDeliveryErrorCodes.NOT_SENT else failureCode,
                        exception = failure,
                    ),
                )
            }
            val body = response.readResponseBody()
            if (response.status.isSuccess()) {
                val redirectUri = body?.string("redirect_uri")
                logger.info("Authorization response submitted successfully")
                return Ok(SubmissionResult.Success(redirectUri = redirectUri, responseBody = body))
            }
            val error = response.status.submissionError(body)
            logger.error("Authorization response submission failed: ${error.error} - ${error.errorDescription}")
            return Ok(error)
        } finally {
            client.close()
        }
    }

    private suspend fun HttpResponse.readResponseBody(): JsonObject? {
        val text = bodyAsText()
        if (text.isBlank()) {
            return null
        }
        return try {
            Json.parseToJsonElement(text) as? JsonObject
        } catch (failure: IllegalArgumentException) {
            // The HTTP status still determines the outcome when the optional JSON body is malformed.
            logger.debug("Could not parse authorization response body: ${failure.message}")
            null
        }
    }
}

private fun JsonObject.string(key: String): String? = (get(key) as? JsonPrimitive)?.contentOrNull

private fun HttpStatusCode.submissionError(body: JsonObject?): SubmissionResult.Error {
    val detail = body?.get("error") as? JsonObject
    val code = body?.string("error") ?: detail?.string("code") ?: "http_error_$value"
    val errorDescription = body?.string("error_description") ?: detail?.string("message") ?: "HTTP $value: $description"
    // The REST renderer also uses this code for unrelated argument errors. Only this validation
    // message is emitted by the direct-post verifier after it has evaluated the VP token.
    val invalidPresentation = code == IdkError.ILLEGAL_ARGUMENT_ERROR().code &&
        detail?.string("category") == ErrorCategory.VALIDATION.name &&
        detail.string("message")?.startsWith("VP token validation failed: ") == true
    val refused = this == HttpStatusCode.BadRequest && (code in PROTOCOL_REFUSAL_CODES || invalidPresentation)
    return SubmissionResult.Error(code, errorDescription, protocolRefusal = refused)
}

/** The engine-specific DNS and socket exceptions have no common Kotlin type. */
private fun Throwable.failedToConnect(): Boolean =
    generateSequence(this) { it.cause }.take(8).any { cause ->
        cause is ConnectTimeoutException || when (cause::class.simpleName) {
            "ConnectException", "UnknownHostException", "UnresolvedAddressException", "NoRouteToHostException" -> true
            "SocketTimeoutException" -> cause.message?.startsWith("connect timed out", ignoreCase = true) == true
            else -> false
        }
    }
