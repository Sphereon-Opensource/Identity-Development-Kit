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

package com.sphereon.openid.oid4vci.issuer.impl.store

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Multibinds

/**
 * Server-only, fixed-namespace maintenance capability. It never signs or re-executes a deferred
 * request. The owner namespace must have been fenced only after external old-writer and signer
 * quiescence; this capability does not perform or prove that cutover prerequisite.
 */
interface DeferredCredentialLegacyMigration {
    /**
     * Classifies legacy rows in the tenant's `oid4vci.deferred` namespace. PENDING, ISSUING,
     * malformed, expired, oversized, unpinned, or otherwise ambiguous entries are preserved for
     * review. READY can be adopted only when the trusted server validator is uniquely configured
     * and validates its stored response. With no validator, READY is preserved for review too.
     */
    suspend fun migrateFencedLegacyEntries(
        pageSize: Int = 64,
        maxRawValueBytes: Int = 1_048_576,
    ): IdkResult<LegacyDeferredMigrationReport, IdkError>
}

/** Trusted server-side verifier for an already stored READY response; it must never sign. */
fun interface DeferredCredentialLegacyReadyResponseValidator {
    /**
     * Validate the original response and bind it to this exact READY entry, including its issuer
     * session, tenant, credential configuration, identity/pin and expiry. A false result preserves
     * the source for review. Implementations must use existing cryptographic verification owners.
     */
    suspend fun validates(entry: DeferredCredentialEntry): Boolean
}

/** The app may intentionally have no validator, in which case legacy READY entries are review-only. */
@ContributesTo(SessionScope::class)
interface DeferredCredentialLegacyReadyResponseValidatorBindings {
    @Multibinds(allowEmpty = true)
    val deferredCredentialLegacyReadyResponseValidators: Set<DeferredCredentialLegacyReadyResponseValidator>
}

data class LegacyDeferredMigrationReport(
    val archivedForReview: Int,
    val adoptedReady: Int,
)
