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
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// Same simple names as the HTTP client's timeouts; only the name is compared.
private class HttpRequestTimeoutException(message: String) : Exception(message)
private class SocketTimeoutException(message: String) : Exception(message)
private class ConnectTimeoutException(message: String) : Exception(message)

class Oid4vpResponseDeliveryTest {
    private fun submissionFailed(exception: Exception) =
        IdkError.fromString(message = "Failed to submit authorization response", code = "SUBMISSION_FAILED", exception = exception)

    @Test
    fun aRequestTimeoutAfterSendingLeavesTheDeliveryUnconfirmed() {
        assertTrue(submissionFailed(HttpRequestTimeoutException("Request timeout has expired [request_timeout=30000 ms]")).isUnansweredAfterSending())
    }

    @Test
    fun aReadTimeoutWrappedInAnotherFailureLeavesTheDeliveryUnconfirmed() {
        val wrapped = IllegalStateException("submission", SocketTimeoutException("Socket timeout has expired [socket_timeout=30000] ms"))
        assertTrue(submissionFailed(wrapped).isUnansweredAfterSending())
    }

    @Test
    fun aConnectTimeoutMeansNothingWasSent() {
        assertFalse(submissionFailed(ConnectTimeoutException("Connect timeout has expired")).isUnansweredAfterSending())
        assertFalse(submissionFailed(SocketTimeoutException("connect timed out")).isUnansweredAfterSending())
    }

    @Test
    fun otherFailuresAreNotDeliveryQuestions() {
        assertFalse(submissionFailed(IllegalArgumentException("refused")).isUnansweredAfterSending())
        assertFalse(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "no exception").isUnansweredAfterSending())
    }
}
