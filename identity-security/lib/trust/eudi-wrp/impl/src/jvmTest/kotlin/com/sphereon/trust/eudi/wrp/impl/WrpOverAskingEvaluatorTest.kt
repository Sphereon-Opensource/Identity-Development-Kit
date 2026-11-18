/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.trust.eudi.wrp.WrpClaimPaths.of as path
import com.sphereon.trust.eudi.wrp.WrpJson
import com.sphereon.trust.eudi.wrp.WrpRegisteredCredential
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WrpOverAskingEvaluatorTest {
    private val evaluator = DefaultWrpOverAskingEvaluator()
    private val pid = listOf("urn:eudi:pid:1")
    private val mdocPid = "eu.europa.ec.eudi.pid.1"

    private val registered =
        listOf(
            WrpRegisteredCredential("dc+sd-jwt", vctValues = pid, claimPaths = listOf(path("given_name"), path("address", "country"), path("nationalities", null))),
            WrpRegisteredCredential("mso_mdoc", doctype = mdocPid, claimPaths = listOf(path(mdocPid, "age_over_18"))),
        )

    @Test
    fun requestWithinRegistrationIsCovered() {
        val result =
            evaluator.evaluate(
                listOf(
                    WrpRequestedCredential("dc+sd-jwt", vctValues = pid, claimPaths = listOf(path("given_name"), path("address", "country"))),
                    WrpRequestedCredential("mso_mdoc", doctype = mdocPid, claimPaths = listOf(path(mdocPid, "age_over_18"))),
                ),
                registered,
            )
        assertTrue(result.withinRegistration)
        assertTrue(result.results.all { it.excessClaimPaths.isEmpty() && !it.unmatchedCredential })
    }

    @Test
    fun extraClaimIsExcess() {
        val result =
            evaluator.evaluate(
                listOf(WrpRequestedCredential("dc+sd-jwt", vctValues = pid, claimPaths = listOf(path("given_name"), path("family_name"), path("address", "street")))),
                registered,
            )
        val one = result.results.single()
        assertFalse(one.covered)
        assertEquals(listOf(path("family_name"), path("address", "street")), one.excessClaimPaths)
    }

    @Test
    fun nullInRegisteredPathMatchesAnyElement() {
        val result = evaluator.evaluate(listOf(WrpRequestedCredential("dc+sd-jwt", vctValues = pid, claimPaths = listOf(path("nationalities", 0), path("nationalities", null)))), registered)
        assertTrue(result.withinRegistration)
        // A wildcard in the request is not covered by a concrete registered element, and lengths must match.
        val wider = evaluator.evaluate(listOf(WrpRequestedCredential("dc+sd-jwt", vctValues = pid, claimPaths = listOf(path(null, "country"), path("nationalities")))), registered)
        assertEquals(2, wider.results.single().excessClaimPaths.size)
    }

    @Test
    fun formatAliasesMatch() {
        val result = evaluator.evaluate(listOf(WrpRequestedCredential("vc+sd-jwt", vctValues = pid, claimPaths = listOf(path("given_name")))), registered)
        assertTrue(result.withinRegistration)
    }

    @Test
    fun unregisteredCredentialTypeIsUnmatched() {
        val result =
            evaluator.evaluate(
                listOf(
                    WrpRequestedCredential("dc+sd-jwt", vctValues = listOf("urn:other"), claimPaths = listOf(path("given_name"))),
                    WrpRequestedCredential("mso_mdoc", doctype = "org.iso.18013.5.1.mDL", claimPaths = listOf(path("org.iso.18013.5.1", "portrait"))),
                    WrpRequestedCredential("jwt_vc_json", claimPaths = listOf(path("x"))),
                ),
                registered,
            )
        assertTrue(result.results.all { it.unmatchedCredential && !it.covered })
        assertFalse(result.withinRegistration)
    }

    @Test
    fun wholeCredentialRequestNeedsWholeCredentialRegistration() {
        val whole = WrpRequestedCredential("dc+sd-jwt", vctValues = pid)
        val notCovered = evaluator.evaluate(listOf(whole), registered).results.single()
        assertFalse(notCovered.covered)
        assertFalse(notCovered.unmatchedCredential)
        assertTrue(notCovered.excessClaimPaths.isEmpty())

        val wholeRegistration = listOf(WrpRegisteredCredential("dc+sd-jwt", vctValues = pid))
        assertTrue(evaluator.evaluate(listOf(whole), wholeRegistration).withinRegistration)
        // A whole-credential registration also covers specific claims.
        assertTrue(evaluator.evaluate(listOf(WrpRequestedCredential("dc+sd-jwt", vctValues = pid, claimPaths = listOf(path("birthdate")))), wholeRegistration).withinRegistration)
    }

    @Test
    fun registrationWithoutVctMatchesAnySdJwtType() {
        val anyType = listOf(WrpRegisteredCredential("dc+sd-jwt", claimPaths = listOf(path("email"))))
        assertTrue(evaluator.evaluate(listOf(WrpRequestedCredential("dc+sd-jwt", vctValues = listOf("urn:x"), claimPaths = listOf(path("email")))), anyType).withinRegistration)
        // A request naming several types must have all of them registered.
        val partial = listOf(WrpRegisteredCredential("dc+sd-jwt", vctValues = listOf("urn:a"), claimPaths = listOf(path("email"))))
        assertFalse(evaluator.evaluate(listOf(WrpRequestedCredential("dc+sd-jwt", vctValues = listOf("urn:a", "urn:b"), claimPaths = listOf(path("email")))), partial).withinRegistration)
    }

    @Test
    fun registrationsFromTheAnnexCCertificateApply() {
        val certificate = WrpRegistrationCertificate.fromJsonObject(WrpJson.parseToJsonElement(ANNEX_C_PAYLOAD_JSON).jsonObject)
        val fromCert = WrpRegisteredCredential.fromAll(certificate.credentials)
        val result =
            evaluator.evaluate(
                listOf(
                    WrpRequestedCredential("dc+sd-jwt", vctValues = listOf("urn:eudi:pid:de:1"), claimPaths = listOf(path("age_equal_or_over", "18"))),
                    WrpRequestedCredential("mso_mdoc", doctype = "eu.europa.ec.eudi.pid.1", claimPaths = listOf(path("eu.europa.ec.eudi.pid.1", "age_over_18"), path("eu.europa.ec.eudi.pid.1", "family_name"))),
                ),
                fromCert,
            )
        assertTrue(result.results[0].covered)
        assertEquals(listOf(path("eu.europa.ec.eudi.pid.1", "family_name")), result.results[1].excessClaimPaths)
        // A numeric path element is not the same as the string "18".
        assertFalse(evaluator.evaluate(listOf(WrpRequestedCredential("dc+sd-jwt", vctValues = listOf("urn:eudi:pid:de:1"), claimPaths = listOf(path("age_equal_or_over", 18)))), fromCert).withinRegistration)
    }
}
