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

package com.sphereon.statuslist.spi

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.pagination.Page
import com.sphereon.statuslist.AllocateEntryArgs
import com.sphereon.statuslist.CreateStatusListArgs
import com.sphereon.statuslist.EntryRef
import com.sphereon.statuslist.ListStatusListsArgs
import com.sphereon.statuslist.RenewDueStatusListTokensArgs
import com.sphereon.statuslist.RenewDueStatusListTokensResult
import com.sphereon.statuslist.StatusListEntry
import com.sphereon.statuslist.StatusListEntryHistoryRecord
import com.sphereon.statuslist.StatusListRef
import com.sphereon.statuslist.StatusListResult
import com.sphereon.statuslist.StatusListSummary
import com.sphereon.statuslist.StatusListToken
import com.sphereon.statuslist.UpdateEntryStatusArgs

/**
 * Persistence + management SPI for status lists, mirroring the SSI-SDK TypeScript driver.
 *
 * An in-memory implementation ships in `:lib-statuslist-impl`; durable Postgres/MySQL
 * implementations ship in EDK and replace it via DI. The SPI is spec-agnostic — the bit codec,
 * signing, and per-spec encoding live behind it.
 *
 * **Correlation ids / business keys.** A list carries a required, unique `correlationId`; an
 * entry carries an optional `entryCorrelationId` (plus `credentialId`/`credentialHash`), so an
 * operator can revoke "the credential for order #1234" without knowing its bit index.
 */
interface StatusListDriver {
    suspend fun createStatusList(args: CreateStatusListArgs): IdkResult<StatusListResult, IdkError>

    /**
     * Reconcile the mutable definition of an existing list and re-sign its current bitset.
     *
     * Implementations must preserve the list id, all allocated entries, and every encoded status
     * bit. Structural fields (correlation id, spec, proof format, purposes, bit width, length, and
     * public URI) are immutable once credentials can reference the list. The default keeps custom
     * drivers source-compatible; durable/reference drivers override it to apply mutable changes.
     */
    suspend fun refreshStatusListDefinition(args: CreateStatusListArgs): IdkResult<StatusListResult, IdkError> {
        val existing = getStatusList(StatusListRef(correlationId = args.correlationId))
        return existing.getOrElse { return com.sphereon.core.api.Err(it) }
            ?.let { com.sphereon.core.api.Ok(it) }
            ?: createStatusList(args)
    }

    /** Returns null when no list matches [ref]. */
    suspend fun getStatusList(ref: StatusListRef): IdkResult<StatusListResult?, IdkError>

    suspend fun listStatusLists(args: ListStatusListsArgs): IdkResult<Page<StatusListSummary>, IdkError>

    suspend fun deleteStatusList(ref: StatusListRef): IdkResult<Boolean, IdkError>

    /**
     * Reserve and persist an entry. Defaults to a **random unused index** (see [AllocateEntryArgs]);
     * fails with [com.sphereon.statuslist.StatusListErrors.listExhausted] when no free index remains.
     */
    suspend fun allocateEntry(args: AllocateEntryArgs): IdkResult<StatusListEntry, IdkError>

    /**
     * Permanently release a pre-sign reservation and clear its status bit.
     *
     * The operation is idempotent: it returns `Ok(false)` when the entry is already absent. A
     * driver MUST remove the persisted entry and publish the resulting bitset; resetting the value
     * to [com.sphereon.statuslist.StatusValues.VALID] while retaining the row is not cancellation,
     * because it would continue to consume capacity and remain revocable by stale references.
     */
    suspend fun releaseEntry(entry: EntryRef): IdkResult<Boolean, IdkError>

    /** Set the status value of an entry (revoke / suspend / reactivate) and re-sign the list. */
    suspend fun updateEntryStatus(args: UpdateEntryStatusArgs): IdkResult<StatusListEntry, IdkError>

    /**
     * Bind an allocated entry to an issued credential's id and/or hash (the post-sign half of the
     * reserve/bind issuance flow — the credential hash is only known after signing). Enables later
     * revocation by credentialId.
     */
    suspend fun bindCredential(
        entry: EntryRef,
        credentialId: String?,
        credentialHash: String?,
    ): IdkResult<StatusListEntry, IdkError>

    /** Returns null when no entry matches [ref]. */
    suspend fun getEntry(ref: EntryRef): IdkResult<StatusListEntry?, IdkError>

    /**
     * The stored, signed, hostable token projection reflecting the last persisted bit state; null
     * when [ref] is unknown. Implementations refresh this projection during create/status mutation
     * paths and must not re-sign on read, because public hosting reads can be anonymous.
     *
     * When [StatusListRef.atTime] is non-null, returns the archived signed snapshot whose validity
     * window covers that timestamp if `historicalResolutionEnabled = true` on the list, fails with
     * [com.sphereon.statuslist.StatusListErrors.historicalResolutionNotSupported] (HTTP 501) when
     * historical resolution is disabled, or fails with
     * [com.sphereon.statuslist.StatusListErrors.historicalTimeNotFound] (HTTP 404) when no snapshot
     * covers the requested timestamp.
     */
    suspend fun getStatusListToken(ref: StatusListRef): IdkResult<StatusListToken?, IdkError>

    /**
     * Re-sign the session tenant's hosted lists whose token is due for renewal
     * ([com.sphereon.statuslist.StatusListTokenRenewal.dueAt]) over their current bits, with a new `iat`, at most
     * [RenewDueStatusListTokensArgs.limit] of them. This is the issuer-side writer that keeps a token with a `ttl` fresh
     * while its bits do not change; it never runs on a public read. A list a status mutation re-signed in between is
     * no longer due and is left alone, so concurrent callers renew a list at most once per window.
     *
     * Drivers that persist signed tokens must implement it. The default refuses, so a deployment whose driver cannot
     * renew sees that in the renewal worker instead of serving tokens that silently go stale.
     */
    suspend fun renewDueStatusListTokens(args: RenewDueStatusListTokensArgs): IdkResult<RenewDueStatusListTokensResult, IdkError> =
        com.sphereon.core.api.Err(
            IdkError.UNSUPPORTED_OPERATION_ERROR(operation = "statuslist.token.renew-due", reason = "This status list driver does not renew status list tokens"),
        )

    /**
     * Returns the immutable timestamped status-transition history for [ref] ordered newest-first.
     * Drivers that do not track entry history return an empty list by default.
     */
    suspend fun listEntryHistory(ref: EntryRef): IdkResult<List<StatusListEntryHistoryRecord>, IdkError> =
        com.sphereon.core.api.Ok(emptyList())
}
