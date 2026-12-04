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

package com.sphereon.crypto.core.agility

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.JsExportCompat
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName
import kotlin.time.Instant

/** Policy disposition of an algorithm for a specific purpose. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPolicyStatus", exact = true)
enum class AlgorithmPolicyStatus {
    ALLOWED,
    DEPRECATED,
    FORBIDDEN,
}

/** Well-known generic cryptographic purposes supported by [AlgorithmPolicy]. */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPurposes", exact = true)
object AlgorithmPurposes {
    const val SIGN: String = "sign"
    const val VERIFY: String = "verify"
    const val ENCRYPT: String = "encrypt"
    const val KEY_AGREEMENT: String = "key_agreement"
    const val CERTIFICATE_ISSUANCE: String = "certificate_issuance"
    const val KEY_GENERATION: String = "key_generation"
    const val KEY_IMPORT: String = "key_import"
    const val MAC: String = "mac"
    const val KEM: String = "kem"
    const val ANY: String = "*"

    @JvmStatic
    val genericPurposes: Set<String> =
        setOf(
            SIGN,
            VERIFY,
            ENCRYPT,
            KEY_AGREEMENT,
            CERTIFICATE_ISSUANCE,
            KEY_GENERATION,
            KEY_IMPORT,
            MAC,
            KEM,
            ANY,
        )
}

/** Typed error codes emitted by algorithm policy enforcement and validation. */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPolicyErrorCodes", exact = true)
object AlgorithmPolicyErrorCodes {
    const val ALGORITHM_FORBIDDEN: String = "CRYPTO_ALGORITHM_FORBIDDEN"
    const val KEY_SIZE_BELOW_MINIMUM: String = "CRYPTO_KEY_SIZE_BELOW_MINIMUM"
    const val VERIFICATION_ALGORITHM_NOT_ACCEPTED: String = "CRYPTO_VERIFICATION_ALGORITHM_NOT_ACCEPTED"
    const val INVALID_POLICY: String = "CRYPTO_ALGORITHM_POLICY_INVALID"

    @JvmStatic
    fun forbiddenError(
        algorithmId: String,
        purpose: String,
        reason: String? = null,
    ): IdkError =
        IdkError.fromString(
            message =
                buildString {
                    append("Algorithm '$algorithmId' is forbidden for purpose '$purpose'")
                    if (!reason.isNullOrBlank()) {
                        append(": ")
                        append(reason)
                    }
                },
            code = ALGORITHM_FORBIDDEN,
            category = ErrorCategory.FORBIDDEN,
        )

    @JvmStatic
    fun keySizeTooSmallError(
        algorithmId: String,
        purpose: String,
        actualKeySizeBits: Int,
        minKeySizeBits: Int,
    ): IdkError =
        IdkError.fromString(
            message = "Key size $actualKeySizeBits bits for algorithm '$algorithmId' (purpose '$purpose') is below policy minimum of $minKeySizeBits bits",
            code = KEY_SIZE_BELOW_MINIMUM,
            category = ErrorCategory.FORBIDDEN,
        )

    @JvmStatic
    fun verificationNotAcceptedError(
        algorithmId: String,
        reason: String? = null,
    ): IdkError =
        IdkError.fromString(
            message =
                buildString {
                    append("Algorithm '$algorithmId' is not accepted for signature verification")
                    if (!reason.isNullOrBlank()) {
                        append(": ")
                        append(reason)
                    }
                },
            code = VERIFICATION_ALGORITHM_NOT_ACCEPTED,
            category = ErrorCategory.FORBIDDEN,
        )

    @JvmStatic
    fun invalidPolicyError(message: String): IdkError =
        IdkError.fromString(
            message = message,
            code = INVALID_POLICY,
            category = ErrorCategory.VALIDATION,
        )
}

/**
 * Single policy rule governing one algorithm (or algorithm family) for one purpose.
 *
 * @property purpose Either a generic purpose from [AlgorithmPurposes] or a product key role identifier.
 * @property algorithmId Canonical [AlgorithmDescriptor.id], an [AlgorithmFamily] name (e.g. `"RSA"`), or `"*"`.
 * @property status Policy disposition: [AlgorithmPolicyStatus.ALLOWED], [AlgorithmPolicyStatus.DEPRECATED], or [AlgorithmPolicyStatus.FORBIDDEN].
 * @property minKeySizeBits Optional minimum key size in bits required when this rule matches.
 * @property sunsetDate Optional ISO-8601 date (`YYYY-MM-DD`) by which a deprecated algorithm must be retired.
 * @property reason Optional human-readable rationale included in audit records and refusal errors.
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPolicyRule", exact = true)
data class AlgorithmPolicyRule
    @JvmOverloads
    constructor(
        val purpose: String,
        val algorithmId: String,
        val status: AlgorithmPolicyStatus,
        val minKeySizeBits: Int? = null,
        val sunsetDate: String? = null,
        val reason: String? = null,
    )

/**
 * Tenant-scoped cryptographic algorithm policy.
 *
 * Verification uses a dedicated [verificationAcceptList] (and [defaultVerifyStatus] /
 * [enforceVerificationAcceptList]) so forbidding an algorithm for signing, key generation, or
 * certificate issuance does not break verification of previously issued signatures unless
 * verification policy explicitly rejects it.
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPolicy", exact = true)
data class AlgorithmPolicy
    @JvmOverloads
    constructor(
        val tenantId: String,
        val rules: List<AlgorithmPolicyRule> = emptyList(),
        val verificationAcceptList: List<AlgorithmPolicyRule> = emptyList(),
        val defaultStatus: AlgorithmPolicyStatus = AlgorithmPolicyStatus.ALLOWED,
        val defaultVerifyStatus: AlgorithmPolicyStatus = AlgorithmPolicyStatus.ALLOWED,
        val enforceVerificationAcceptList: Boolean = false,
        val updatedAt: Instant? = null,
        val version: Long = 1L,
    ) {
        companion object {
            @JvmStatic
            fun permissive(tenantId: String): AlgorithmPolicy = AlgorithmPolicy(tenantId = tenantId)
        }
    }

/** Input to [AlgorithmPolicyService.evaluate] and [AlgorithmPolicyService.enforce]. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPolicyEvaluationRequest", exact = true)
data class AlgorithmPolicyEvaluationRequest
    @JvmOverloads
    constructor(
        val tenantId: String,
        val purpose: String,
        val algorithmId: String,
        val keySizeBits: Int? = null,
        val operation: String? = null,
        val providerId: String? = null,
        val keyAlias: String? = null,
        val secondaryPurpose: String? = null,
    )

/** Deterministic result of evaluating an [AlgorithmPolicyEvaluationRequest] against an [AlgorithmPolicy]. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPolicyDecision", exact = true)
data class AlgorithmPolicyDecision
    @JvmOverloads
    constructor(
        val status: AlgorithmPolicyStatus,
        val algorithmId: String,
        val purpose: String,
        val minKeySizeBits: Int? = null,
        val actualKeySizeBits: Int? = null,
        val sunsetDate: String? = null,
        val reason: String? = null,
        val errorCode: String? = null,
        val matchedRule: AlgorithmPolicyRule? = null,
    )

/**
 * Pure, deterministic evaluator for [AlgorithmPolicy].
 *
 * Specificity order for non-verification purposes:
 * 1. Exact `(purpose, exact algorithmId)`
 * 2. Exact `(purpose, algorithm family)`
 * 3. Exact `(purpose, "*")`
 * 4. Wildcard `("*", exact algorithmId)`
 * 5. Wildcard `("*", algorithm family)`
 * 6. Wildcard `("*", "*")`
 * 7. [AlgorithmPolicy.defaultStatus]
 *
 * When a [AlgorithmPolicyEvaluationRequest.secondaryPurpose] is supplied (for example a specific
 * product key role plus generic `key_generation` or `sign`), both purposes are evaluated and the
 * stricter disposition wins (`FORBIDDEN` > `DEPRECATED` > `ALLOWED`), with the largest
 * `minKeySizeBits` applied.
 */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("AlgorithmPolicyEvaluator", exact = true)
object AlgorithmPolicyEvaluator {
    private val isoDateRegex = Regex("""^\d{4}-\d{2}-\d{2}$""")

    @JvmStatic
    fun validatePolicy(
        policy: AlgorithmPolicy,
        allowedPurposes: Set<String>? = null,
    ): IdkError? {
        if (policy.tenantId.isBlank()) {
            return AlgorithmPolicyErrorCodes.invalidPolicyError("Policy tenantId must not be blank")
        }
        if (policy.rules.size + policy.verificationAcceptList.size > 1000) {
            return AlgorithmPolicyErrorCodes.invalidPolicyError("Policy cannot contain more than 1000 total rules")
        }
        fun validateList(
            listName: String,
            list: List<AlgorithmPolicyRule>,
        ): IdkError? {
            val seen = HashSet<Pair<String, String>>(list.size)
            for (rule in list) {
                if (rule.purpose.isBlank()) {
                    return AlgorithmPolicyErrorCodes.invalidPolicyError("Policy rule purpose must not be blank")
                }
                if (allowedPurposes != null && rule.purpose !in allowedPurposes) {
                    return AlgorithmPolicyErrorCodes.invalidPolicyError("Unknown algorithm policy purpose '${rule.purpose}'")
                }
                if (rule.algorithmId.isBlank()) {
                    return AlgorithmPolicyErrorCodes.invalidPolicyError("Policy rule algorithmId must not be blank")
                }
                val key = rule.purpose.trim().lowercase() to rule.algorithmId.trim().lowercase()
                if (!seen.add(key)) {
                    return AlgorithmPolicyErrorCodes.invalidPolicyError(
                        "Duplicate policy rule in $listName for purpose '${rule.purpose}' and algorithmId '${rule.algorithmId}'",
                    )
                }
                if (rule.minKeySizeBits != null && rule.minKeySizeBits <= 0) {
                    return AlgorithmPolicyErrorCodes.invalidPolicyError("Policy rule minKeySizeBits must be positive")
                }
                if (rule.sunsetDate != null && !isoDateRegex.matches(rule.sunsetDate)) {
                    return AlgorithmPolicyErrorCodes.invalidPolicyError(
                        "Policy rule sunsetDate '${rule.sunsetDate}' must use ISO-8601 YYYY-MM-DD format",
                    )
                }
            }
            return null
        }
        validateList("rules", policy.rules)?.let { return it }
        validateList("verificationAcceptList", policy.verificationAcceptList)?.let { return it }
        return null
    }

    @JvmStatic
    fun evaluate(
        policy: AlgorithmPolicy,
        request: AlgorithmPolicyEvaluationRequest,
    ): AlgorithmPolicyDecision {
        val primary = evaluateSinglePurpose(policy, request.purpose, request.algorithmId, request.keySizeBits)
        val secondaryPurpose = request.secondaryPurpose?.takeIf { it.isNotBlank() && it != request.purpose }
            ?: return primary
        val secondary = evaluateSinglePurpose(policy, secondaryPurpose, request.algorithmId, request.keySizeBits)
        return mergeDecisions(primary, secondary)
    }

    @JvmStatic
    fun toRefusalError(decision: AlgorithmPolicyDecision): IdkError =
        when (decision.errorCode) {
            AlgorithmPolicyErrorCodes.KEY_SIZE_BELOW_MINIMUM ->
                AlgorithmPolicyErrorCodes.keySizeTooSmallError(
                    algorithmId = decision.algorithmId,
                    purpose = decision.purpose,
                    actualKeySizeBits = decision.actualKeySizeBits ?: 0,
                    minKeySizeBits = decision.minKeySizeBits ?: 0,
                )
            AlgorithmPolicyErrorCodes.VERIFICATION_ALGORITHM_NOT_ACCEPTED ->
                AlgorithmPolicyErrorCodes.verificationNotAcceptedError(
                    algorithmId = decision.algorithmId,
                    reason = decision.reason,
                )
            else ->
                AlgorithmPolicyErrorCodes.forbiddenError(
                    algorithmId = decision.algorithmId,
                    purpose = decision.purpose,
                    reason = decision.reason,
                )
        }

    private fun evaluateSinglePurpose(
        policy: AlgorithmPolicy,
        purpose: String,
        rawAlgorithmId: String,
        observedKeySizeBits: Int?,
    ): AlgorithmPolicyDecision {
        val descriptor = AlgorithmCatalog.resolve(rawAlgorithmId)
        val canonicalId = descriptor?.id ?: rawAlgorithmId.trim()
        val familyName = descriptor?.family?.name
        val effectiveKeyBits = observedKeySizeBits ?: descriptor?.keySizeBits

        if (purpose.equals(AlgorithmPurposes.VERIFY, ignoreCase = true)) {
            return evaluateVerification(policy, canonicalId, rawAlgorithmId, familyName, effectiveKeyBits)
        }

        val matched =
            findBestRule(policy.rules, purpose, canonicalId, rawAlgorithmId, familyName)
                ?: findBestRule(policy.rules, AlgorithmPurposes.ANY, canonicalId, rawAlgorithmId, familyName)

        val baseStatus = matched?.status ?: policy.defaultStatus
        return finalizeDecision(
            canonicalId = canonicalId,
            purpose = purpose,
            baseStatus = baseStatus,
            matched = matched,
            effectiveKeyBits = effectiveKeyBits,
            isVerify = false,
        )
    }

    private fun evaluateVerification(
        policy: AlgorithmPolicy,
        canonicalId: String,
        rawAlgorithmId: String,
        familyName: String?,
        effectiveKeyBits: Int?,
    ): AlgorithmPolicyDecision {
        // 1. Dedicated verification accept list takes highest precedence.
        val acceptMatch =
            findBestRule(policy.verificationAcceptList, AlgorithmPurposes.VERIFY, canonicalId, rawAlgorithmId, familyName)
                ?: findBestRule(policy.verificationAcceptList, AlgorithmPurposes.ANY, canonicalId, rawAlgorithmId, familyName)
                ?: findBestRuleIgnoringPurpose(policy.verificationAcceptList, canonicalId, rawAlgorithmId, familyName)

        if (acceptMatch != null) {
            return finalizeDecision(
                canonicalId = canonicalId,
                purpose = AlgorithmPurposes.VERIFY,
                baseStatus = acceptMatch.status,
                matched = acceptMatch,
                effectiveKeyBits = effectiveKeyBits,
                isVerify = true,
            )
        }

        if (policy.enforceVerificationAcceptList) {
            return AlgorithmPolicyDecision(
                status = AlgorithmPolicyStatus.FORBIDDEN,
                algorithmId = canonicalId,
                purpose = AlgorithmPurposes.VERIFY,
                actualKeySizeBits = effectiveKeyBits,
                reason = "Algorithm '$canonicalId' is not present in the tenant verification accept list",
                errorCode = AlgorithmPolicyErrorCodes.VERIFICATION_ALGORITHM_NOT_ACCEPTED,
            )
        }

        // 2. Explicit verify-purpose rules (never inherit sign/generate/wildcard-forbid into verify).
        val verifyRule = findBestRule(policy.rules, AlgorithmPurposes.VERIFY, canonicalId, rawAlgorithmId, familyName)
        val baseStatus = verifyRule?.status ?: policy.defaultVerifyStatus
        return finalizeDecision(
            canonicalId = canonicalId,
            purpose = AlgorithmPurposes.VERIFY,
            baseStatus = baseStatus,
            matched = verifyRule,
            effectiveKeyBits = effectiveKeyBits,
            isVerify = true,
        )
    }

    private fun finalizeDecision(
        canonicalId: String,
        purpose: String,
        baseStatus: AlgorithmPolicyStatus,
        matched: AlgorithmPolicyRule?,
        effectiveKeyBits: Int?,
        isVerify: Boolean,
    ): AlgorithmPolicyDecision {
        if (baseStatus == AlgorithmPolicyStatus.FORBIDDEN) {
            val code =
                if (isVerify) {
                    AlgorithmPolicyErrorCodes.VERIFICATION_ALGORITHM_NOT_ACCEPTED
                } else {
                    AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN
                }
            return AlgorithmPolicyDecision(
                status = AlgorithmPolicyStatus.FORBIDDEN,
                algorithmId = canonicalId,
                purpose = purpose,
                minKeySizeBits = matched?.minKeySizeBits,
                actualKeySizeBits = effectiveKeyBits,
                sunsetDate = matched?.sunsetDate,
                reason = matched?.reason ?: "Forbidden by algorithm policy",
                errorCode = code,
                matchedRule = matched,
            )
        }

        val minBits = matched?.minKeySizeBits
        if (minBits != null && effectiveKeyBits != null && effectiveKeyBits < minBits) {
            return AlgorithmPolicyDecision(
                status = AlgorithmPolicyStatus.FORBIDDEN,
                algorithmId = canonicalId,
                purpose = purpose,
                minKeySizeBits = minBits,
                actualKeySizeBits = effectiveKeyBits,
                sunsetDate = matched.sunsetDate,
                reason = "Key size $effectiveKeyBits bits is below the required minimum of $minBits bits",
                errorCode = AlgorithmPolicyErrorCodes.KEY_SIZE_BELOW_MINIMUM,
                matchedRule = matched,
            )
        }

        return AlgorithmPolicyDecision(
            status = baseStatus,
            algorithmId = canonicalId,
            purpose = purpose,
            minKeySizeBits = minBits,
            actualKeySizeBits = effectiveKeyBits,
            sunsetDate = matched?.sunsetDate,
            reason = matched?.reason,
            errorCode = null,
            matchedRule = matched,
        )
    }

    private fun findBestRule(
        rules: List<AlgorithmPolicyRule>,
        purpose: String,
        canonicalId: String,
        rawAlgorithmId: String,
        familyName: String?,
    ): AlgorithmPolicyRule? {
        val scoped = rules.filter { it.purpose.equals(purpose, ignoreCase = true) }
        return findBestRuleIgnoringPurpose(scoped, canonicalId, rawAlgorithmId, familyName)
    }

    private fun findBestRuleIgnoringPurpose(
        rules: List<AlgorithmPolicyRule>,
        canonicalId: String,
        rawAlgorithmId: String,
        familyName: String?,
    ): AlgorithmPolicyRule? {
        // Exact descriptor id or alias match
        rules.firstOrNull {
            it.algorithmId.equals(canonicalId, ignoreCase = true) ||
                it.algorithmId.equals(rawAlgorithmId, ignoreCase = true) ||
                AlgorithmCatalog.resolve(it.algorithmId)?.id.equals(canonicalId, ignoreCase = true)
        }?.let { return it }

        // Algorithm family match (e.g. "RSA", "ECDSA", "ML_DSA")
        if (familyName != null) {
            rules.firstOrNull {
                it.algorithmId.equals(familyName, ignoreCase = true) ||
                    it.algorithmId.replace('-', '_').equals(familyName, ignoreCase = true)
            }?.let { return it }
        }

        // Wildcard algorithm match
        return rules.firstOrNull { it.algorithmId == AlgorithmPurposes.ANY }
    }

    private fun mergeDecisions(
        first: AlgorithmPolicyDecision,
        second: AlgorithmPolicyDecision,
    ): AlgorithmPolicyDecision {
        val rankFirst = severityRank(first.status)
        val rankSecond = severityRank(second.status)
        return when {
            rankSecond > rankFirst -> second
            rankFirst > rankSecond -> first
            else -> {
                val maxMinBits =
                    when {
                        first.minKeySizeBits != null && second.minKeySizeBits != null ->
                            maxOf(first.minKeySizeBits, second.minKeySizeBits)
                        else -> first.minKeySizeBits ?: second.minKeySizeBits
                    }
                if (maxMinBits != first.minKeySizeBits) first.copy(minKeySizeBits = maxMinBits) else first
            }
        }
    }

    private fun severityRank(status: AlgorithmPolicyStatus): Int =
        when (status) {
            AlgorithmPolicyStatus.ALLOWED -> 0
            AlgorithmPolicyStatus.DEPRECATED -> 1
            AlgorithmPolicyStatus.FORBIDDEN -> 2
        }
}

/**
 * Audit sink notified when a deprecated algorithm is used or a forbidden algorithm is refused.
 *
 * The default binding logs structured warnings; enterprise deployments replace it with an
 * audit-log-backed binding via Metro.
 */
interface AlgorithmPolicyAuditSink {
    suspend fun recordDeprecatedUse(
        request: AlgorithmPolicyEvaluationRequest,
        decision: AlgorithmPolicyDecision,
    )

    suspend fun recordPolicyRefusal(
        request: AlgorithmPolicyEvaluationRequest,
        decision: AlgorithmPolicyDecision,
        errorCode: String,
    )
}

/**
 * Evaluates and enforces cryptographic algorithm policy per tenant and purpose.
 *
 * Ships with a permissive default binding so IDK stays usable without an external policy store.
 * Enterprise deployments replace it with a tenant-configured PostgreSQL-backed binding via Metro.
 */
interface AlgorithmPolicyService {
    /** Returns the effective [AlgorithmPolicy] for [tenantId]. */
    suspend fun getPolicy(tenantId: String): IdkResult<AlgorithmPolicy, IdkError>

    /** Evaluates [request] without recording audit events or converting refusals into errors. */
    suspend fun evaluate(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError>

    /**
     * Evaluates and enforces [request].
     *
     * - [AlgorithmPolicyStatus.ALLOWED]: returns [Ok] with the decision.
     * - [AlgorithmPolicyStatus.DEPRECATED]: emits a warning and audit event, then returns [Ok].
     * - [AlgorithmPolicyStatus.FORBIDDEN]: emits an audit refusal event and returns [Err] with a
     *   typed [IdkError] using [AlgorithmPolicyErrorCodes]. Never silently downgrades.
     */
    suspend fun enforce(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError>

    @ContributesTo(AppScope::class)
    interface Graph {
        val algorithmPolicyService: AlgorithmPolicyService
    }
}

/**
 * Administrative contract for reading and persisting tenant cryptographic algorithm policies.
 */
interface AlgorithmPolicyManagementService {
    suspend fun getPolicy(tenantId: String): IdkResult<AlgorithmPolicy, IdkError>

    suspend fun putPolicy(
        tenantId: String,
        policy: AlgorithmPolicy,
    ): IdkResult<AlgorithmPolicy, IdkError>

    suspend fun deletePolicy(tenantId: String): IdkResult<Boolean, IdkError>

    @ContributesTo(AppScope::class)
    interface Graph {
        val algorithmPolicyManagementService: AlgorithmPolicyManagementService
    }
}
