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

package com.sphereon.oauth2.server.authorization.storage

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlin.time.Instant

/**
 * Optional Continuous Access Evaluation (CAE) SPI supplying an account-level revocation
 * watermark instant (for example, the latest identity-assurance revocation or quarantine
 * watermark from the account store).
 *
 * On every refresh-token grant exchange, if this provider returns a non-null watermark `W`
 * and the refresh token's `issuedAt <= W` (or its original `authTime <= W`), the refresh
 * exchange is rejected with `invalid_grant` (and the refresh token is revoked) — even if an
 * outbound revocation delivery was delayed.
 *
 * Returning an error causes the caller to fail closed rather than minting new tokens.
 */
fun interface SubjectRevocationWatermarkProvider {
    suspend fun revocationWatermark(
        tenantId: String?,
        subject: String,
    ): IdkResult<Instant?, IdkError>
}

/**
 * Optional Metro graph key for [SubjectRevocationWatermarkProvider]. Consumers inject
 * `SubjectRevocationWatermarkProvider? = null`; deployments that wire an implementation
 * contribute both `binding<SubjectRevocationWatermarkProvider>()` and
 * `binding<SubjectRevocationWatermarkProvider?>()`.
 */
@ContributesTo(SessionScope::class)
interface SubjectRevocationWatermarkProviderOptionalProvider {
    @OptionalBinding
    val optionalSubjectRevocationWatermarkProvider: SubjectRevocationWatermarkProvider? get() = null
}
