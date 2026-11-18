/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.encodeTo
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpOverAskingEvaluator
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

class WalletRegistrationAssessmentTest {
    private val evaluator = DefaultWrpOverAskingEvaluator()
    private val before = Instant.parse("2027-01-01T00:00:00Z")
    private val after = Instant.parse("2028-08-11T00:00:01Z")

    private fun path(vararg segments: String) = segments.map { JsonPrimitive(it) }

    private fun requested(vararg claims: String) =
        WrpRequestedCredential(format = "dc+sd-jwt", vctValues = listOf("urn:pid"), claimPaths = claims.map { path(it) }, id = "pid")

    private fun registration(
        accepted: Boolean = true,
        intendedUse: String = "use-1",
        vararg claims: String,
    ) = WalletRegistrationCertificateEvidence(
        accepted = accepted,
        intendedUseIdentifier = intendedUse,
        purpose = listOf(WalletMultiLangString("en", "Purpose $intendedUse")),
        registryUri = "https://registrar.example",
        signerName = "Provider",
        registeredCredentials = listOf(WalletRegisteredCredential("dc+sd-jwt", listOf("urn:pid"), claimPaths = claims.map { path(it) })),
    )

    private fun assess(
        vararg registrations: WalletRegistrationCertificateEvidence,
        request: WrpRequestedCredential = requested("given_name", "birthdate"),
    ) = WalletRegistrationAssessment.assess(WalletRelyingPartyEvidence(registrationCertificates = registrations.toList()), mapOf("pid" to request), evaluator)

    @Test
    fun aCoveredRequirementIsWithinItsRegistrationWithTheRegisteredPurpose() {
        val assessment = assess(registration(claims = arrayOf("given_name", "birthdate")))

        assertEquals(WalletRegistrationOutcome.WITHIN_REGISTRATION, assessment.byRequirement.getValue("pid").outcome)
        val purpose = assessment.purposeByRequirement.getValue("pid")
        assertEquals("use-1", purpose.intendedUseIdentifier)
        assertEquals(WalletAttributeSourceKind.ACCESS_CERTIFICATE, purpose.source.kind)
        assertEquals("Provider", purpose.source.authority)
        assertEquals("use-1", assessment.requestPurpose?.intendedUseIdentifier)
        assertEquals(WalletRegistrationDecision.PROCEED, assessment.decide(WalletRelyingPartyPolicy.default, before))
    }

    @Test
    fun theCoveringIntendedUseIsChosenAmongSeveralRegistrations() {
        val assessment = assess(registration(intendedUse = "narrow", claims = arrayOf("given_name")), registration(intendedUse = "wide", claims = arrayOf("given_name", "birthdate")))

        assertEquals("wide", assessment.byRequirement.getValue("pid").intendedUseIdentifier)
        assertFalse(assessment.overAsking)
    }

    @Test
    fun excessClaimsAreReportedAndDecidedPerPolicy() {
        val assessment = assess(registration(claims = arrayOf("given_name")))
        val result = assessment.byRequirement.getValue("pid")

        assertEquals(WalletRegistrationOutcome.OUTSIDE_REGISTRATION, result.outcome)
        assertEquals(listOf(path("birthdate")), result.excessClaimPaths)
        assertFalse(result.unmatchedCredential)
        assertEquals(listOf(path("given_name")), assessment.registeredSubsetByRequirement.getValue("pid"))
        assertTrue(assessment.overAsking)
        assertNull(assessment.requestPurpose)
        assertEquals(WalletRegistrationDecision.WARN_AND_APPROVE, assessment.decide(WalletRelyingPartyPolicy.default, before))
        assertEquals(WalletRegistrationDecision.REJECT_OVER_ASKING, assessment.decide(WalletRelyingPartyPolicy(overAsking = WalletOverAskingPolicy.REJECT), before))
        assertEquals(
            WalletRegistrationDecision.DISCLOSE_REGISTERED_SUBSET,
            assessment.decide(WalletRelyingPartyPolicy(overAsking = WalletOverAskingPolicy.DISCLOSE_REGISTERED_SUBSET), before),
        )
    }

    @Test
    fun anUnregisteredCredentialTypeHasAnEmptySubset() {
        val assessment = assess(registration(claims = arrayOf("given_name")), request = WrpRequestedCredential("dc+sd-jwt", listOf("urn:other"), claimPaths = listOf(path("x")), id = "pid"))
        val result = assessment.byRequirement.getValue("pid")

        assertTrue(result.unmatchedCredential)
        assertEquals(emptyList(), assessment.registeredSubsetByRequirement.getValue("pid"))
        assertNull(assessment.purposeByRequirement["pid"])
    }

    @Test
    fun aWholeCredentialRequestNarrowsToTheRegisteredClaims() {
        val assessment = assess(registration(claims = arrayOf("given_name")), request = requested())

        assertEquals(WalletRegistrationOutcome.OUTSIDE_REGISTRATION, assessment.byRequirement.getValue("pid").outcome)
        assertEquals(listOf(path("given_name")), assessment.registeredSubsetByRequirement.getValue("pid"))
    }

    @Test
    fun noAcceptedRegistrationWarnsBeforeTheMandatoryDateAndRefusesAfter() {
        val invalid = assess(registration(accepted = false, claims = arrayOf("given_name", "birthdate")))
        assertEquals(WalletRegistrationOutcome.NO_REGISTRATION, invalid.byRequirement.getValue("pid").outcome)
        assertTrue(invalid.registrationInvalid)
        assertEquals(WalletRegistrationDecision.WARN_AND_APPROVE, invalid.decide(WalletRelyingPartyPolicy.default, before))
        assertEquals(WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED, invalid.decide(WalletRelyingPartyPolicy.default, after))
        assertEquals(WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED, invalid.decide(WalletRelyingPartyPolicy.weBuild, before))

        val accessOnly =
            WalletRegistrationAssessment.assess(
                WalletRelyingPartyEvidence(accessCertificate = WalletAccessCertificateEvidence(chainTrust = WalletRelyingPartyCheckStatus.PASSED)),
                mapOf("pid" to requested("given_name")),
                evaluator,
            )
        assertTrue(accessOnly.eudiContext)
        assertEquals(WalletRegistrationDecision.PROCEED, accessOnly.decide(WalletRelyingPartyPolicy.default, before))
        assertEquals(WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED, accessOnly.decide(WalletRelyingPartyPolicy.default, after))
        assertEquals(
            WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED,
            accessOnly.decide(WalletRelyingPartyPolicy(registrationRequirement = WalletRegistrationCertificateRequirement.REQUIRED), before),
        )
    }

    @Test
    fun registrationRulesNeverApplyOutsideTheEudiWalletEcosystem() {
        val required = WalletRelyingPartyPolicy(registrationRequirement = WalletRegistrationCertificateRequirement.REQUIRED)
        // No relying-party certificates at all, as with a DIIP verifier under OpenID Federation.
        val absent = WalletRegistrationAssessment.assess(null, mapOf("pid" to requested("given_name")), evaluator)
        // An X.509 client identifier whose chain is not an admitted access certificate.
        val plainX509 =
            WalletRegistrationAssessment.assess(
                WalletRelyingPartyEvidence(accessCertificate = WalletAccessCertificateEvidence(chainTrust = WalletRelyingPartyCheckStatus.FAILED)),
                mapOf("pid" to requested("given_name")),
                evaluator,
            )
        for (assessment in listOf(absent, plainX509)) {
            assertFalse(assessment.eudiContext)
            for (policy in listOf(WalletRelyingPartyPolicy.default, WalletRelyingPartyPolicy.weBuild, required)) {
                assertEquals(WalletRegistrationDecision.PROCEED, assessment.decide(policy, before))
                assertEquals(WalletRegistrationDecision.PROCEED, assessment.decide(policy, after))
            }
        }
    }

    @Test
    fun theRegisteredSubsetNarrowsAndDropsRequirements() {
        val selection =
            WalletCredentialSelectionRequest(
                requirements =
                    listOf(
                        WalletCredentialRequirement(id = "pid", requiredClaimPaths = listOf(path("given_name"), path("birthdate"))),
                        WalletCredentialRequirement(id = "other", requiredClaimPaths = listOf(path("x"))),
                    ),
                satisfiable = true,
                credentialSets =
                    listOf(WalletCredentialSetRequirement("set", true, listOf(WalletCredentialSetOption(listOf("pid", "other"), true)))),
            )
        val assessment =
            WalletRegistrationAssessment.assess(
                WalletRelyingPartyEvidence(registrationCertificates = listOf(registration(claims = arrayOf("given_name")))),
                mapOf("pid" to requested("given_name", "birthdate"), "other" to WrpRequestedCredential("dc+sd-jwt", listOf("urn:other"), claimPaths = listOf(path("x")), id = "other")),
                evaluator,
            )

        val narrowed = selection.withRegistration(assessment, WalletOverAskingPolicy.DISCLOSE_REGISTERED_SUBSET, registeredSubset = true)

        assertEquals(listOf("pid"), narrowed.requirements.map { it.id })
        assertEquals(listOf(path("given_name")), narrowed.requirements.single().requiredClaimPaths)
        assertTrue(narrowed.registeredSubsetApplied)
        assertEquals(listOf(listOf("pid")), narrowed.credentialSets.single().options.map { it.requirementIds })

        val warned = selection.withRegistration(assessment, WalletOverAskingPolicy.WARN_AND_APPROVE, registeredSubset = false)
        assertEquals(2, warned.requirements.size)
        assertEquals(WalletRegistrationOutcome.OUTSIDE_REGISTRATION, warned.requirements.first().registration?.outcome)
    }

    @Test
    fun businessWalletElementBindingIsCheckedAgainstTheRequest() {
        fun b64(json: String) = json.encodeToByteArray().encodeTo(Encoding.BASE64URL).trimEnd('=')
        val issuer = "${b64("""{"alg":"ES256"}""")}.${b64("""{"vct":"ebwoid","_sd":[]}""")}.sig"
        val disclosureId = b64("""["salt","id","LEINL-12345"]""")
        val disclosureName = b64("""["salt2","name","Example BV"]""")
        val kb = "${b64("""{"typ":"kb+jwt","alg":"ES256"}""")}.${b64("""{"nonce":"n-1","aud":"x509_hash:abc","sd_hash":"h"}""")}.sig"
        val element = WalletVerifierInfoElement(WalletBusinessWalletElements.FORMAT_EBWOID, JsonPrimitive("$issuer~$disclosureId~$disclosureName~$kb"))

        val bound = WalletBusinessWalletElements.read(element, "n-1", "x509_hash:abc")
        assertEquals(WalletRelyingPartyCheckStatus.NOT_EVALUATED, bound.binding)
        assertEquals("LEINL-12345", bound.organizationIdentifier)
        assertEquals("Example BV", bound.organizationName)

        val replayed = WalletBusinessWalletElements.read(element, "other-nonce", "x509_hash:abc")
        assertEquals(WalletRelyingPartyCheckStatus.FAILED, replayed.binding)
        assertTrue("business_wallet_key_binding_nonce_mismatch" in replayed.diagnostics)

        val object_ = WalletVerifierInfoElement(WalletBusinessWalletElements.FORMAT_WALLET_UNIT, buildJsonObject { put("a", buildJsonArray { }) })
        assertEquals(WalletRelyingPartyCheckStatus.FAILED, WalletBusinessWalletElements.read(object_, "n-1", "x509_hash:abc").binding)
    }
}
