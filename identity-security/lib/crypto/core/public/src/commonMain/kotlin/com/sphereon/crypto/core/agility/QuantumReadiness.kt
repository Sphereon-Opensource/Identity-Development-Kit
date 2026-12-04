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

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.js.JsStatic
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/** Quantum-readiness verdict assigned to a cryptographic asset or algorithm. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("QuantumReadinessVerdict", exact = true)
enum class QuantumReadinessVerdict {
    READY,
    NOT_READY,
    NOT_APPLICABLE,
    UNKNOWN,
}

/**
 * Declarative data rule specifying the quantum-readiness verdict for an [AlgorithmFamily].
 *
 * Rules are held as versioned data in [QuantumReadinessRuleset] so policy reports and audits can
 * cite the exact ruleset version that produced each verdict.
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("QuantumReadinessRule", exact = true)
data class QuantumReadinessRule
    @JvmOverloads
    constructor(
        val family: AlgorithmFamily,
        val verdictWhenMet: QuantumReadinessVerdict,
        val verdictWhenBelowThreshold: QuantumReadinessVerdict = QuantumReadinessVerdict.NOT_READY,
        val minKeySizeBits: Int? = null,
        val minDigestBits: Int? = null,
        val delegateToPostQuantumComponent: Boolean = false,
        val rationale: String,
        val standardReference: String,
    )

/** Result of evaluating an algorithm or asset against a [QuantumReadinessRuleset]. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("QuantumReadinessAssessment", exact = true)
data class QuantumReadinessAssessment
    @JvmOverloads
    constructor(
        val verdict: QuantumReadinessVerdict,
        val rulesetVersion: String,
        val reason: String,
    )

/**
 * Versioned data ruleset governing quantum-readiness verdicts.
 *
 * Rules:
 * - ML-KEM, ML-DSA, SLH-DSA, LMS, and XMSS are [QuantumReadinessVerdict.READY].
 * - RSA and elliptic-curve algorithms (ECDSA, EdDSA, ECDH, XDH) are [QuantumReadinessVerdict.NOT_READY] at any size.
 * - AES requires at least 256-bit keys.
 * - Cryptographic hashes (and HMAC digests) require at least 384-bit digests.
 * - Hybrids inherit the verdict of their post-quantum component.
 * - Direct pass-through modes (e.g. JWE `dir`) are [QuantumReadinessVerdict.NOT_APPLICABLE].
 * - Unrecognized or incomplete algorithms evaluate to [QuantumReadinessVerdict.UNKNOWN].
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("QuantumReadinessRuleset", exact = true)
data class QuantumReadinessRuleset(
    val version: String,
    val rules: List<QuantumReadinessRule>,
) {
    /** Evaluates a descriptor (and optional observed key size) against this ruleset. */
    @JvmOverloads
    fun evaluate(
        descriptor: AlgorithmDescriptor?,
        observedKeySizeBits: Int? = null,
        descriptorResolver: (String) -> AlgorithmDescriptor? = { AlgorithmCatalog.resolve(it) },
    ): QuantumReadinessAssessment = evaluateInternal(descriptor, observedKeySizeBits, descriptorResolver, emptySet())

    private fun evaluateInternal(
        descriptor: AlgorithmDescriptor?,
        observedKeySizeBits: Int?,
        descriptorResolver: (String) -> AlgorithmDescriptor?,
        visitedIds: Set<String>,
    ): QuantumReadinessAssessment {
        if (descriptor == null) {
            return QuantumReadinessAssessment(
                verdict = QuantumReadinessVerdict.UNKNOWN,
                rulesetVersion = version,
                reason = "Algorithm could not be identified in the catalog",
            )
        }
        val rule =
            rules.firstOrNull { it.family == descriptor.family }
                ?: return QuantumReadinessAssessment(
                    verdict = QuantumReadinessVerdict.UNKNOWN,
                    rulesetVersion = version,
                    reason = "No quantum-readiness rule defined for family ${descriptor.family}",
                )

        if (rule.delegateToPostQuantumComponent) {
            val pqId = descriptor.postQuantumComponentId
            if (pqId.isNullOrBlank() || pqId in visitedIds) {
                return QuantumReadinessAssessment(
                    verdict = QuantumReadinessVerdict.UNKNOWN,
                    rulesetVersion = version,
                    reason = "Hybrid algorithm ${descriptor.id} does not declare a valid post-quantum component",
                )
            }
            val pqDescriptor = descriptorResolver(pqId)
            val pqAssessment = evaluateInternal(pqDescriptor, null, descriptorResolver, visitedIds + descriptor.id)
            return QuantumReadinessAssessment(
                verdict = pqAssessment.verdict,
                rulesetVersion = version,
                reason = "Hybrid ${descriptor.id} inherits verdict from post-quantum component $pqId: ${pqAssessment.reason}",
            )
        }

        if (rule.minKeySizeBits != null) {
            val effectiveKeyBits = observedKeySizeBits ?: descriptor.keySizeBits
            if (effectiveKeyBits == null) {
                return QuantumReadinessAssessment(
                    verdict = QuantumReadinessVerdict.UNKNOWN,
                    rulesetVersion = version,
                    reason = "${descriptor.id} requires at least ${rule.minKeySizeBits}-bit key, but key size is unknown",
                )
            }
            if (effectiveKeyBits < rule.minKeySizeBits) {
                return QuantumReadinessAssessment(
                    verdict = rule.verdictWhenBelowThreshold,
                    rulesetVersion = version,
                    reason = "${descriptor.id} key size ($effectiveKeyBits bits) is below the ${rule.minKeySizeBits}-bit quantum-safe minimum",
                )
            }
        }

        if (rule.minDigestBits != null) {
            val effectiveDigestBits = descriptor.digestBits
            if (effectiveDigestBits == null) {
                return QuantumReadinessAssessment(
                    verdict = QuantumReadinessVerdict.UNKNOWN,
                    rulesetVersion = version,
                    reason = "${descriptor.id} requires at least a ${rule.minDigestBits}-bit digest, but digest size is unknown",
                )
            }
            if (effectiveDigestBits < rule.minDigestBits) {
                return QuantumReadinessAssessment(
                    verdict = rule.verdictWhenBelowThreshold,
                    rulesetVersion = version,
                    reason = "${descriptor.id} digest size ($effectiveDigestBits bits) is below the ${rule.minDigestBits}-bit quantum-safe minimum",
                )
            }
        }

        return QuantumReadinessAssessment(
            verdict = rule.verdictWhenMet,
            rulesetVersion = version,
            reason = rule.rationale,
        )
    }

    companion object {
        const val CURRENT_VERSION: String = "2026.1"

        @JsStatic
        @JvmStatic
        val CURRENT: QuantumReadinessRuleset =
            QuantumReadinessRuleset(
                version = CURRENT_VERSION,
                rules =
                    listOf(
                        QuantumReadinessRule(
                            family = AlgorithmFamily.ML_KEM,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            rationale = "ML-KEM is a NIST-standardized post-quantum KEM",
                            standardReference = "FIPS 203",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.ML_DSA,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            rationale = "ML-DSA is a NIST-standardized post-quantum signature algorithm",
                            standardReference = "FIPS 204",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.SLH_DSA,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            rationale = "SLH-DSA is a NIST-standardized stateless hash-based post-quantum signature algorithm",
                            standardReference = "FIPS 205",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.LMS,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            rationale = "LMS is a NIST-approved stateful hash-based post-quantum signature algorithm",
                            standardReference = "NIST SP 800-208",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.XMSS,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            rationale = "XMSS is a NIST-approved stateful hash-based post-quantum signature algorithm",
                            standardReference = "NIST SP 800-208",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.RSA,
                            verdictWhenMet = QuantumReadinessVerdict.NOT_READY,
                            rationale = "RSA is vulnerable to Shor's algorithm at any key size",
                            standardReference = "NIST IR 8547",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.ECDSA,
                            verdictWhenMet = QuantumReadinessVerdict.NOT_READY,
                            rationale = "Elliptic-curve digital signatures (ECDSA) are vulnerable to Shor's algorithm at any curve size",
                            standardReference = "NIST IR 8547",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.EDDSA,
                            verdictWhenMet = QuantumReadinessVerdict.NOT_READY,
                            rationale = "Elliptic-curve digital signatures (EdDSA) are vulnerable to Shor's algorithm at any curve size",
                            standardReference = "NIST IR 8547",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.ECDH,
                            verdictWhenMet = QuantumReadinessVerdict.NOT_READY,
                            rationale = "Elliptic-curve Diffie-Hellman (ECDH) is vulnerable to Shor's algorithm at any curve size",
                            standardReference = "NIST IR 8547",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.XDH,
                            verdictWhenMet = QuantumReadinessVerdict.NOT_READY,
                            rationale = "Elliptic-curve Diffie-Hellman (X25519/X448) is vulnerable to Shor's algorithm at any curve size",
                            standardReference = "NIST IR 8547",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.AES,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            verdictWhenBelowThreshold = QuantumReadinessVerdict.NOT_READY,
                            minKeySizeBits = 256,
                            rationale = "AES with 256-bit keys provides sufficient post-quantum symmetric security",
                            standardReference = "FIPS 197 / CNSA 2.0",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.CHACHA20_POLY1305,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            verdictWhenBelowThreshold = QuantumReadinessVerdict.NOT_READY,
                            minKeySizeBits = 256,
                            rationale = "ChaCha20-Poly1305 uses 256-bit keys providing sufficient post-quantum symmetric security",
                            standardReference = "RFC 8439",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.SHA2,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            verdictWhenBelowThreshold = QuantumReadinessVerdict.NOT_READY,
                            minDigestBits = 384,
                            rationale = "SHA-2 hashes of 384 bits or more meet post-quantum collision resistance targets",
                            standardReference = "FIPS 180-4 / CNSA 2.0",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.SHA3,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            verdictWhenBelowThreshold = QuantumReadinessVerdict.NOT_READY,
                            minDigestBits = 384,
                            rationale = "SHA-3 hashes of 384 bits or more meet post-quantum collision resistance targets",
                            standardReference = "FIPS 202 / CNSA 2.0",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.HMAC,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            verdictWhenBelowThreshold = QuantumReadinessVerdict.NOT_READY,
                            minDigestBits = 384,
                            rationale = "HMAC with a 384-bit or larger hash function meets post-quantum security targets",
                            standardReference = "RFC 2104 / CNSA 2.0",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.PBES2,
                            verdictWhenMet = QuantumReadinessVerdict.READY,
                            verdictWhenBelowThreshold = QuantumReadinessVerdict.NOT_READY,
                            minKeySizeBits = 256,
                            minDigestBits = 384,
                            rationale = "PBES2 requires at least a 256-bit wrap key and a 384-bit hash",
                            standardReference = "RFC 7518 Section 4.8",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.DIRECT,
                            verdictWhenMet = QuantumReadinessVerdict.NOT_APPLICABLE,
                            rationale = "Direct key mode carries no standalone cryptographic algorithm; readiness depends on the content cipher",
                            standardReference = "RFC 7518 Section 4.5",
                        ),
                        QuantumReadinessRule(
                            family = AlgorithmFamily.HYBRID,
                            verdictWhenMet = QuantumReadinessVerdict.UNKNOWN,
                            delegateToPostQuantumComponent = true,
                            rationale = "Hybrid algorithms inherit the quantum-readiness verdict of their post-quantum component",
                            standardReference = "NIST PQC Transition Guidance",
                        ),
                    ),
            )
    }
}
