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

package com.sphereon.oauth2.server.authorization.stepup

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlin.time.Instant

/**
 * Outcome of evaluating whether an authenticated subject satisfies an OAuth2 `/authorize`
 * `required_identity_assurance` requirement (and optional `idv_purpose`).
 */
sealed interface IdentityAssuranceEvaluation {
    /** The subject holds active, non-expired identity assurance meeting the requirement. */
    data class Satisfied(
        val achievedLevel: String,
        val achievedAt: Instant? = null,
    ) : IdentityAssuranceEvaluation

    /**
     * The subject does not satisfy the required identity assurance (no active record, lower
     * level, expired, revoked, quarantined, or unrecognized requirement).
     */
    data class Unsatisfied(
        val reason: String,
        val achievedLevel: String? = null,
    ) : IdentityAssuranceEvaluation
}

/**
 * Optional SPI consulted during `/authorize` (for an active login session) and
 * `/authorize/callback` (after interactive login / IDV completes) to check whether the
 * authenticated subject currently satisfies `required_identity_assurance`.
 *
 * Implementations MUST fail closed: unrecognized levels, quarantined accounts, revoked
 * records, missing tenant context, or storage failures must never return
 * [IdentityAssuranceEvaluation.Satisfied].
 */
fun interface IdentityAssuranceStepUpEvaluator {
    suspend fun evaluate(
        tenantId: String?,
        subject: String,
        requiredIdentityAssurance: String,
        idvPurpose: String?,
        at: Instant,
    ): IdkResult<IdentityAssuranceEvaluation, IdkError>
}

/**
 * Optional Metro graph key for [IdentityAssuranceStepUpEvaluator]. Consumers inject
 * `IdentityAssuranceStepUpEvaluator? = null`; deployments that wire an implementation
 * contribute both `binding<IdentityAssuranceStepUpEvaluator>()` and
 * `binding<IdentityAssuranceStepUpEvaluator?>()`.
 */
@ContributesTo(SessionScope::class)
interface IdentityAssuranceStepUpEvaluatorOptionalProvider {
    @OptionalBinding
    val optionalIdentityAssuranceStepUpEvaluator: IdentityAssuranceStepUpEvaluator? get() = null
}
