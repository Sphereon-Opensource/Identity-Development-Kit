/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.core.agility

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/**
 * Explicit per-tenant opt-in controls for advertising post-quantum and draft composite signing
 * algorithms in OID4VCI, OID4VP, HAIP, and OpenID Federation metadata.
 *
 * Both flags default to `false` so deployments preserve classical interoperability defaults until
 * relying parties, EUDI ARF v3.x, or ECCG ACM v3.0 require PQ advertisement.
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("ProtocolAlgorithmAdvertisementOptions", exact = true)
data class ProtocolAlgorithmAdvertisementOptions
    @JvmOverloads
    constructor(
        val advertisePostQuantum: Boolean = false,
        val advertiseDraftComposite: Boolean = false,
        val honorExplicitPolicyPqAllowRules: Boolean = true,
    )

/**
 * Policy-driven resolver for signing algorithms advertised in protocol metadata (OID4VCI, OID4VP,
 * HAIP, and OpenID Federation).
 *
 * Filters classical baselines against [AlgorithmPolicy] (excluding `FORBIDDEN` algorithms) and
 * appends IANA-registered ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) only when explicitly
 * opted in via [ProtocolAlgorithmAdvertisementOptions.advertisePostQuantum] or an explicit tenant
 * `ALLOWED` rule for an ML-DSA algorithm. Draft composite identifiers (`draft-ietf-jose-pq-composite-sigs-07`)
 * are emitted only when [ProtocolAlgorithmAdvertisementOptions.advertiseDraftComposite] is `true`.
 */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("ProtocolAlgorithmAdvertisement", exact = true)
object ProtocolAlgorithmAdvertisement {
    val DEFAULT_CLASSICAL_JOSE: List<JwaAlgorithm> =
        listOf(JwaAlgorithm.ES256, JwaAlgorithm.ES384, JwaAlgorithm.ES512, JwaAlgorithm.EdDSA)

    val HAIP_CLASSICAL_JOSE: List<JwaAlgorithm> =
        listOf(JwaAlgorithm.ES256, JwaAlgorithm.ES384, JwaAlgorithm.ES512)

    val FEDERATION_CLASSICAL_JOSE: List<JwaAlgorithm> =
        listOf(JwaAlgorithm.ES256, JwaAlgorithm.ES384, JwaAlgorithm.ES512, JwaAlgorithm.RS256, JwaAlgorithm.EdDSA)

    val STANDARD_PQ_JOSE: List<JwaAlgorithm> =
        listOf(JwaAlgorithm.ML_DSA_44, JwaAlgorithm.ML_DSA_65, JwaAlgorithm.ML_DSA_87)

    val DEFAULT_CLASSICAL_COSE: List<CoseAlgorithm> =
        listOf(CoseAlgorithm.ES256, CoseAlgorithm.ES384, CoseAlgorithm.ES512)

    val STANDARD_PQ_COSE: List<CoseAlgorithm> =
        listOf(CoseAlgorithm.ML_DSA_44, CoseAlgorithm.ML_DSA_65, CoseAlgorithm.ML_DSA_87)

    @JvmStatic
    @JvmOverloads
    fun resolveJoseSigningAlgorithms(
        policy: AlgorithmPolicy,
        purpose: String = AlgorithmPurposes.SIGN,
        classicalBaseline: List<JwaAlgorithm> = DEFAULT_CLASSICAL_JOSE,
        options: ProtocolAlgorithmAdvertisementOptions = ProtocolAlgorithmAdvertisementOptions(),
    ): List<JwaAlgorithm> {
        val result = mutableListOf<JwaAlgorithm>()
        for (alg in classicalBaseline) {
            if (isAllowedByPolicy(policy, purpose, alg.value)) {
                result.add(alg)
            }
        }
        val includePq =
            options.advertisePostQuantum ||
                (options.honorExplicitPolicyPqAllowRules && hasExplicitPqAllowRule(policy, purpose))
        if (includePq) {
            for (pqAlg in STANDARD_PQ_JOSE) {
                if (pqAlg !in result && isAllowedByPolicy(policy, purpose, pqAlg.value)) {
                    result.add(pqAlg)
                }
            }
        }
        return result
    }

    @JvmStatic
    @JvmOverloads
    fun resolveJoseSigningAlgorithmNames(
        policy: AlgorithmPolicy,
        purpose: String = AlgorithmPurposes.SIGN,
        classicalBaseline: List<JwaAlgorithm> = DEFAULT_CLASSICAL_JOSE,
        options: ProtocolAlgorithmAdvertisementOptions = ProtocolAlgorithmAdvertisementOptions(),
    ): List<String> {
        val names = resolveJoseSigningAlgorithms(policy, purpose, classicalBaseline, options).map { it.value }.toMutableList()
        if (options.advertiseDraftComposite) {
            for (comp in CompositeSignatureAlgorithm.entries) {
                if (comp.draftJoseAlg !in names && isAllowedByPolicy(policy, purpose, comp.identifier)) {
                    names.add(comp.draftJoseAlg)
                }
            }
        }
        return names
    }

    @JvmStatic
    @JvmOverloads
    fun resolveCoseSigningAlgorithms(
        policy: AlgorithmPolicy,
        purpose: String = AlgorithmPurposes.SIGN,
        classicalBaseline: List<CoseAlgorithm> = DEFAULT_CLASSICAL_COSE,
        options: ProtocolAlgorithmAdvertisementOptions = ProtocolAlgorithmAdvertisementOptions(),
    ): List<CoseAlgorithm> {
        val result = mutableListOf<CoseAlgorithm>()
        for (alg in classicalBaseline) {
            if (isAllowedByPolicy(policy, purpose, alg.id)) {
                result.add(alg)
            }
        }
        val includePq =
            options.advertisePostQuantum ||
                (options.honorExplicitPolicyPqAllowRules && hasExplicitPqAllowRule(policy, purpose))
        if (includePq) {
            for (pqAlg in STANDARD_PQ_COSE) {
                if (pqAlg !in result && isAllowedByPolicy(policy, purpose, pqAlg.id)) {
                    result.add(pqAlg)
                }
            }
        }
        return result
    }

    @JvmStatic
    @JvmOverloads
    fun resolveHaipSigningAlgorithms(
        policy: AlgorithmPolicy,
        options: ProtocolAlgorithmAdvertisementOptions = ProtocolAlgorithmAdvertisementOptions(),
    ): List<JwaAlgorithm> =
        resolveJoseSigningAlgorithms(
            policy = policy,
            purpose = AlgorithmPurposes.SIGN,
            classicalBaseline = HAIP_CLASSICAL_JOSE,
            options = options,
        )

    @JvmStatic
    @JvmOverloads
    fun resolveOpenIdFederationSigningAlgorithms(
        policy: AlgorithmPolicy,
        options: ProtocolAlgorithmAdvertisementOptions = ProtocolAlgorithmAdvertisementOptions(),
    ): List<String> =
        resolveJoseSigningAlgorithmNames(
            policy = policy,
            purpose = AlgorithmPurposes.SIGN,
            classicalBaseline = FEDERATION_CLASSICAL_JOSE,
            options = options,
        )

    private fun isAllowedByPolicy(
        policy: AlgorithmPolicy,
        purpose: String,
        algorithmId: String,
    ): Boolean {
        val decision =
            AlgorithmPolicyEvaluator.evaluate(
                policy,
                AlgorithmPolicyEvaluationRequest(
                    tenantId = policy.tenantId,
                    purpose = purpose,
                    algorithmId = algorithmId,
                ),
            )
        return decision.status != AlgorithmPolicyStatus.FORBIDDEN
    }

    private fun hasExplicitPqAllowRule(
        policy: AlgorithmPolicy,
        purpose: String,
    ): Boolean =
        policy.rules.any { rule ->
            rule.status == AlgorithmPolicyStatus.ALLOWED &&
                (rule.purpose == purpose || rule.purpose == AlgorithmPurposes.ANY) &&
                (
                    rule.algorithmId.startsWith("ML-DSA", ignoreCase = true) ||
                        rule.algorithmId.equals(AlgorithmFamily.ML_DSA.name, ignoreCase = true)
                )
        }
}
