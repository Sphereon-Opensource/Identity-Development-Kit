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

package com.sphereon.openid.oid4vci.issuer.store

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError

/**
 * Whether [status] ends the issuance: a credential was issued or deferred, the session completed, expired or failed.
 * A final status is never replaced by a status transition outside the credential request itself, with two exceptions:
 * the wallet's notification about an issued or deferred session completes it on `credential_accepted`
 * ([completeReceivedCredential]) and fails it on `credential_failure` ([failReceivedCredential]).
 */
fun IssuanceSessionStatus.isFinal(): Boolean = ordinal >= IssuanceSessionStatus.CREDENTIAL_ISSUED.ordinal

/**
 * Moves the issuance session [sessionId] forward to [status] when it is still before [status] and not final. A session
 * is never moved backwards, and a final status ([isFinal]) is never overwritten, so a session that already failed,
 * expired or issued its credential keeps that status.
 *
 * Returns the stored session when it moved, null when the session does not exist or did not move.
 */
suspend fun CredentialIssuanceSessionStore.advanceStatus(
    sessionId: String,
    status: IssuanceSessionStatus,
): IdkResult<IssuanceSession?, IdkError> {
    val current = get(sessionId).let { if (it.isErr) return Err(it.error) else it.value } ?: return Ok(null)
    if (current.status.isFinal() || current.status.ordinal >= status.ordinal) return Ok(null)
    return update(current.copy(status = status)).let { if (it.isErr) Err(it.error) else Ok(it.value) }
}

/**
 * Moves the issuance session [sessionId] from [IssuanceSessionStatus.CREDENTIAL_ISSUED] or
 * [IssuanceSessionStatus.DEFERRED] to [IssuanceSessionStatus.FAILED] with
 * [IssuanceFailureCause.WALLET_REPORTED_FAILURE], when the wallet reported with a `credential_failure` notification that
 * it did not store the credential it received. This is the one transition out of a final status: the issuer sent the
 * credential, but the issuance did not succeed. A session in any other status keeps it.
 *
 * Returns the stored session when it moved, null when the session does not exist or did not move.
 */
suspend fun CredentialIssuanceSessionStore.failReceivedCredential(
    sessionId: String,
): IdkResult<IssuanceSession?, IdkError> {
    val current = get(sessionId).let { if (it.isErr) return Err(it.error) else it.value } ?: return Ok(null)
    if (current.status != IssuanceSessionStatus.CREDENTIAL_ISSUED && current.status != IssuanceSessionStatus.DEFERRED) return Ok(null)
    return update(current.copy(status = IssuanceSessionStatus.FAILED, failureCause = IssuanceFailureCause.WALLET_REPORTED_FAILURE))
        .let { if (it.isErr) Err(it.error) else Ok(it.value) }
}

/**
 * Moves the issuance session [sessionId] from [IssuanceSessionStatus.CREDENTIAL_ISSUED] or
 * [IssuanceSessionStatus.DEFERRED] to [IssuanceSessionStatus.COMPLETED], when the wallet reported with a
 * `credential_accepted` notification that it stored the credential. A session in any other status keeps it.
 *
 * Returns the stored session when it moved, null when the session does not exist or did not move.
 */
suspend fun CredentialIssuanceSessionStore.completeReceivedCredential(
    sessionId: String,
): IdkResult<IssuanceSession?, IdkError> {
    val current = get(sessionId).let { if (it.isErr) return Err(it.error) else it.value } ?: return Ok(null)
    if (current.status != IssuanceSessionStatus.CREDENTIAL_ISSUED && current.status != IssuanceSessionStatus.DEFERRED) return Ok(null)
    return update(current.copy(status = IssuanceSessionStatus.COMPLETED)).let { if (it.isErr) Err(it.error) else Ok(it.value) }
}

/**
 * Moves the issuance session [sessionId] to [IssuanceSessionStatus.FAILED] with [cause], under the same rules as
 * [advanceStatus]: a session that already reached a final status keeps it and its cause.
 *
 * Returns the stored session when it moved, null when the session does not exist or did not move.
 */
suspend fun CredentialIssuanceSessionStore.failWithCause(
    sessionId: String,
    cause: IssuanceFailureCause,
): IdkResult<IssuanceSession?, IdkError> {
    val current = get(sessionId).let { if (it.isErr) return Err(it.error) else it.value } ?: return Ok(null)
    if (current.status.isFinal()) return Ok(null)
    return update(current.copy(status = IssuanceSessionStatus.FAILED, failureCause = cause)).let { if (it.isErr) Err(it.error) else Ok(it.value) }
}
