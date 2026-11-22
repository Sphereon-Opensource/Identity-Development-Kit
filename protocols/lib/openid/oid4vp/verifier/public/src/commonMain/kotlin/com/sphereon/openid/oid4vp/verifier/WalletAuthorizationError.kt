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

package com.sphereon.openid.oid4vp.verifier

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType

/**
 * An Authorization Error Response the wallet sent to the response endpoint instead of a presentation, for example
 * `access_denied` when the holder declined (OpenID4VP 1.0 §8.5, RFC 6749 §4.1.2.1).
 *
 * [ParseAuthorizationResponseCommand] returns it as the error source of its failed result, so callers that only parse
 * keep failing on it, while the direct_post handler reads it with `IdkError.sourceAs<WalletAuthorizationError>()` and
 * records the wallet's answer on the session. The [code] is the wire `error` value.
 *
 * @property error The `error` parameter, a value from RFC 6749 §4.1.2.1 or OpenID4VP 1.0 §8.5.
 * @property errorDescription The optional `error_description` parameter.
 * @property errorUri The optional `error_uri` parameter.
 * @property state The `state` the wallet echoed from the authorization request.
 */
data class WalletAuthorizationError(
    val error: String,
    val errorDescription: String? = null,
    val errorUri: String? = null,
    val state: String? = null,
) : IdkErrorType {
    override val code: String get() = error
    override val message: IdkError.Message
        get() =
            IdkError.Message(
                i18nKey = "oid4vp.verifier.error.wallet_authorization_error",
                i18nParams = mapOf("error" to error),
                defaultMessage =
                    buildString {
                        append("Authorization response error: $error")
                        errorDescription?.let { append(" - $it") }
                        errorUri?.let { append(" (see: $it)") }
                    },
            )
    override val severity: IdkError.Severity get() = IdkError.Severity.WARNING
    override val exception: Throwable? get() = null
    override val causes: List<IdkErrorType> get() = emptyList()
    override val meta: Map<String, Any?> get() = emptyMap()

    fun toIdkError(): IdkError = IdkError.fromDTO(this)

    companion object {
        /** Longest `error` value accepted; OAuth error codes are short ASCII tokens. */
        const val MAX_ERROR_LENGTH: Int = 128

        /** Longest `error_description` value kept on the session. */
        const val MAX_DESCRIPTION_LENGTH: Int = 1024

        /**
         * Whether [value] uses only the characters RFC 6749 §4.1.2.1 allows in `error` and `error_description`:
         * printable ASCII except `"` and `\`.
         */
        fun isValidErrorText(value: String): Boolean =
            value.isNotEmpty() && value.all { it.code in 0x20..0x7E && it != '"' && it != '\\' }
    }
}
