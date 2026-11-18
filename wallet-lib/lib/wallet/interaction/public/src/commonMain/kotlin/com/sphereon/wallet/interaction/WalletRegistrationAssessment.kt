/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.wallet.interaction

import com.sphereon.trust.eudi.wrp.WrpOverAskingEvaluator
import com.sphereon.trust.eudi.wrp.WrpOverAskingResult
import com.sphereon.trust.eudi.wrp.WrpRegisteredCredential
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential
import kotlinx.serialization.json.JsonElement
import kotlin.time.Instant

/**
 * The registration assessment of one request: per requirement, whether it stays within an accepted registration
 * certificate (ARF RPRC_21, TS 119 475 Table 9) and the registered intended use it is asked under.
 */
data class WalletRegistrationAssessment(
    val byRequirement: Map<String, WalletRequirementRegistration>,
    val purposeByRequirement: Map<String, WalletRegisteredPurpose>,
    /** The intended use that covers every requirement, when one does. */
    val requestPurpose: WalletRegisteredPurpose?,
    /**
     * The claim paths a requirement may disclose under its registration: the requested paths without the excess, or
     * the registered paths for a whole-credential request. Null keeps the requirement as requested; an empty list
     * drops it.
     */
    val registeredSubsetByRequirement: Map<String, List<List<JsonElement>>?>,
    val evidence: WalletRelyingPartyEvidence?,
) {
    /** Some requirement asks for more than an accepted registration covers. */
    val overAsking: Boolean get() = byRequirement.values.any { it.outcome == WalletRegistrationOutcome.OUTSIDE_REGISTRATION }

    /** No registration certificate was accepted: none was presented, or none verified. */
    val registrationMissing: Boolean get() = evidence?.acceptedRegistrations.isNullOrEmpty()

    /** A registration certificate was presented but did not verify. */
    val registrationInvalid: Boolean get() = evidence?.registrationInvalid == true

    /** The counterparty acts in the EUDI Wallet ecosystem; see [WalletRelyingPartyEvidence.eudiContext]. */
    val eudiContext: Boolean get() = evidence?.eudiContext == true

    /**
     * What the wallet provider [policy] decides for this request at [now]. Outside the EUDI Wallet ecosystem the
     * registration rules do not apply and the request proceeds.
     */
    fun decide(
        policy: WalletRelyingPartyPolicy,
        now: Instant,
    ): WalletRegistrationDecision =
        when {
            !eudiContext -> WalletRegistrationDecision.PROCEED
            registrationMissing && policy.registrationMandatory(now) -> WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED
            overAsking && policy.overAsking == WalletOverAskingPolicy.REJECT -> WalletRegistrationDecision.REJECT_OVER_ASKING
            overAsking && policy.overAsking == WalletOverAskingPolicy.DISCLOSE_REGISTERED_SUBSET -> WalletRegistrationDecision.DISCLOSE_REGISTERED_SUBSET
            overAsking || registrationInvalid -> WalletRegistrationDecision.WARN_AND_APPROVE
            else -> WalletRegistrationDecision.PROCEED
        }

    companion object {
        /**
         * Assesses [requested] (keyed by requirement id) against the accepted registration certificates of [evidence].
         * Without any accepted registration every requirement is [WalletRegistrationOutcome.NO_REGISTRATION].
         */
        fun assess(
            evidence: WalletRelyingPartyEvidence?,
            requested: Map<String, WrpRequestedCredential>,
            evaluator: WrpOverAskingEvaluator,
        ): WalletRegistrationAssessment {
            val accepted = evidence?.acceptedRegistrations.orEmpty()
            val byRequirement = linkedMapOf<String, WalletRequirementRegistration>()
            val purposes = linkedMapOf<String, WalletRegisteredPurpose>()
            val subsets = linkedMapOf<String, List<List<JsonElement>>?>()
            val coveringRegistrations = linkedMapOf<String, Set<Int>>()
            for ((requirementId, credential) in requested) {
                if (accepted.isEmpty()) {
                    byRequirement[requirementId] = WalletRequirementRegistration(WalletRegistrationOutcome.NO_REGISTRATION)
                    subsets[requirementId] = null
                    continue
                }
                val results =
                    accepted.map { registration ->
                        evaluator.evaluate(listOf(credential), registration.registeredCredentials.map { it.toWrp() }).results.single()
                    }
                coveringRegistrations[requirementId] = results.indices.filter { results[it].covered }.toSet()
                val coveringIndex = results.indexOfFirst { it.covered }
                if (coveringIndex >= 0) {
                    val registration = accepted[coveringIndex]
                    byRequirement[requirementId] =
                        WalletRequirementRegistration(
                            outcome = WalletRegistrationOutcome.WITHIN_REGISTRATION,
                            intendedUseIdentifier = registration.intendedUseIdentifier,
                        )
                    registration.registeredPurpose()?.let { purposes[requirementId] = it }
                    subsets[requirementId] = null
                    continue
                }
                val bestIndex = results.indices.minWith(compareBy<Int>({ results[it].unmatchedCredential }, { results[it].excessClaimPaths.size }))
                val best = results[bestIndex]
                val registration = accepted[bestIndex].takeUnless { best.unmatchedCredential }
                byRequirement[requirementId] =
                    WalletRequirementRegistration(
                        outcome = WalletRegistrationOutcome.OUTSIDE_REGISTRATION,
                        excessClaimPaths = best.excessClaimPaths,
                        unmatchedCredential = best.unmatchedCredential,
                        intendedUseIdentifier = registration?.intendedUseIdentifier,
                    )
                registration?.registeredPurpose()?.let { purposes[requirementId] = it }
                subsets[requirementId] = best.registeredSubset(credential)
            }
            val requestPurpose =
                accepted.indices
                    .firstOrNull { index -> requested.isNotEmpty() && coveringRegistrations.size == requested.size && coveringRegistrations.values.all { index in it } }
                    ?.let { accepted[it].registeredPurpose() }
            return WalletRegistrationAssessment(byRequirement, purposes, requestPurpose, subsets, evidence)
        }

        private fun WrpOverAskingResult.registeredSubset(requested: WrpRequestedCredential): List<List<JsonElement>> =
            when {
                unmatchedCredential -> emptyList()
                requested.claimPaths.isEmpty() -> matchedRegistrations.flatMap { it.claimPaths }.distinct()
                else -> requested.claimPaths.filterNot { it in excessClaimPaths }
            }
    }
}

/** What the wallet does with a request after its registration assessment. */
enum class WalletRegistrationDecision {
    PROCEED,
    WARN_AND_APPROVE,
    DISCLOSE_REGISTERED_SUBSET,
    REJECT_OVER_ASKING,
    REJECT_REGISTRATION_REQUIRED,
}

/** The registered intended use of an accepted registration certificate, when it names one with a purpose. */
fun WalletRegistrationCertificateEvidence.registeredPurpose(): WalletRegisteredPurpose? {
    val identifier = intendedUseIdentifier?.takeIf(String::isNotBlank) ?: return null
    if (!accepted || purpose.isEmpty()) return null
    val authority = signerName?.takeIf(String::isNotBlank) ?: registryUri?.takeIf(String::isNotBlank) ?: return null
    return WalletRegisteredPurpose(
        intendedUseIdentifier = identifier,
        purpose = purpose,
        source =
            WalletAttributeSource(
                kind = WalletAttributeSourceKind.ACCESS_CERTIFICATE,
                authority = authority,
                authorityIdentifier = registryUri,
            ),
    )
}

/** This registered credential as the over-asking evaluator reads it. */
fun WalletRegisteredCredential.toWrp(): WrpRegisteredCredential =
    WrpRegisteredCredential(format = format, vctValues = vctValues, doctype = doctype, claimPaths = claimPaths)

/** A registered credential of a registration certificate as wallet evidence. */
fun WrpRegisteredCredential.toWallet(): WalletRegisteredCredential =
    WalletRegisteredCredential(format = format, vctValues = vctValues, doctype = doctype, claimPaths = claimPaths)

/**
 * Applies [assessment] to this selection request: each requirement gets its registration outcome and registered
 * purpose, and the request its overall purpose. With [registeredSubset] the requirements are narrowed to what is
 * registered and requirements without anything registered are removed.
 */
fun WalletCredentialSelectionRequest.withRegistration(
    assessment: WalletRegistrationAssessment,
    policy: WalletOverAskingPolicy,
    registeredSubset: Boolean,
): WalletCredentialSelectionRequest {
    val updated =
        requirements.mapNotNull { requirement ->
            val registration = assessment.byRequirement[requirement.id]
            val withRegistration =
                requirement.copy(
                    registration = registration,
                    purpose = assessment.purposeByRequirement[requirement.id] ?: requirement.purpose,
                )
            val subset = assessment.registeredSubsetByRequirement[requirement.id]
            when {
                !registeredSubset || registration == null || registration.outcome != WalletRegistrationOutcome.OUTSIDE_REGISTRATION || subset == null ->
                    withRegistration
                subset.isEmpty() -> null
                else ->
                    withRegistration.copy(
                        requiredClaimPaths = subset,
                        requestedClaims = withRegistration.requestedClaims.filter { it.path in subset },
                        registration = registration.copy(outcome = WalletRegistrationOutcome.WITHIN_REGISTRATION, excessClaimPaths = emptyList()),
                    )
            }
        }
    val keptIds = updated.map { it.id }.toSet()
    return copy(
        requirements = updated,
        purpose = assessment.requestPurpose ?: purpose,
        overAskingPolicy = policy,
        registeredSubsetApplied = registeredSubset && assessment.overAsking,
        credentialSets =
            if (keptIds.size == requirements.size) {
                credentialSets
            } else {
                credentialSets.map { set ->
                    set.copy(options = set.options.map { option -> option.copy(requirementIds = option.requirementIds.filter { it in keptIds }) }.filter { it.requirementIds.isNotEmpty() })
                }.filter { it.options.isNotEmpty() }
            },
    )
}
