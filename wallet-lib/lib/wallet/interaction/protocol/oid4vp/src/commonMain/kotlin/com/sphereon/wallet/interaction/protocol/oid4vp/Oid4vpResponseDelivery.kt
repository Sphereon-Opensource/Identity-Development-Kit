/*
 * Copyright 2026 Sphereon International B.V.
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

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.error.IdkError

/** Timeouts raised while waiting for an answer, after the connection to the verifier was made and the response went out. */
private val UNANSWERED_TIMEOUTS = setOf("HttpRequestTimeoutException", "SocketTimeoutException")

/**
 * Whether a failed response submission timed out waiting for the verifier's answer. The response was
 * sent, so the verifier may have received it. A timeout while connecting is not one: nothing left the wallet.
 */
internal fun IdkError.isUnansweredAfterSending(): Boolean =
    generateSequence(exception) { it.cause }.take(8).any { failure ->
        val name = failure::class.simpleName ?: return@any false
        name in UNANSWERED_TIMEOUTS && failure.message?.contains("connect", ignoreCase = true) != true
    }
