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
 *
 */

package com.sphereon.core.api.error

import com.sphereon.core.compat.JsExportCompat

/**
 * Carries an [IdkErrorType] through code that reports failures by throwing. An HTTP adapter that maps exceptions
 * to responses renders it from the error's category and code, so a refusal stays a 403 and a missing resource a 404
 * instead of becoming an internal error.
 */
@JsExportCompat
class IdkErrorException(
    val error: IdkErrorType,
    cause: Throwable? = null,
) : RuntimeException(error.message.defaultMessage, cause ?: error.exception) {
    override fun toString(): String = "IdkErrorException(code='${error.code}', category=${error.category}, message=$message)"
}
