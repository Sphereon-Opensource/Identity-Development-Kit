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

package com.sphereon.openid.oid4vci.issuer.lifecycle

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding

/**
 * Tells the issuer that an approval or an external signal decided the deferred credentials of one pipeline session.
 *
 * A signal never signs. [credentialReady] releases the session's pending deferred entries that await a release
 * (they stay PENDING with a release time), so the wallet's next call to the deferred credential endpoint signs inside
 * that call's validated holder token. [credentialDenied] marks the pending entries FAILED, so that call is denied.
 * Entries that are not pending are left as they are.
 */
interface DeferredIssuanceSignal {
    /** Releases every pending, unexpired deferred entry of [correlationId] that awaits a release, for signing. */
    suspend fun credentialReady(correlationId: String): IdkResult<Unit, IdkError>

    /** Marks every pending, unexpired deferred entry of [correlationId] as failed. */
    suspend fun credentialDenied(correlationId: String): IdkResult<Unit, IdkError>
}

/**
 * Exposes [DeferredIssuanceSignal] as an optional graph accessor, so consumers that declare a
 * `DeferredIssuanceSignal? = null` constructor parameter resolve cleanly. The issuer implementation adds the
 * nullable binding, which overrides this default whenever it is on the classpath.
 */
@ContributesTo(SessionScope::class)
interface DeferredIssuanceSignalOptionalProvider {
    @OptionalBinding
    val optionalDeferredIssuanceSignal: DeferredIssuanceSignal? get() = null
}
