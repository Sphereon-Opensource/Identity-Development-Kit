/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateProfileSpec
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateRequirements as Req
import com.sphereon.trust.eudi.wrp.WrpIdentifier
import com.sphereon.trust.eudi.wrp.WrpIssueSeverity
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpSubjectAttribute
import com.sphereon.trust.eudi.wrp.WrpSubjectKind
import com.sphereon.trust.eudi.wrp.impl.der.Der
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class WrpAccessCertificateTest {
    private val parser = DefaultWrpAccessCertificateParser()
    private val profile = DefaultWrpAccessCertificateProfile()

    private val legalSpec =
        WrpAccessCertificateProfileSpec(
            subjectKind = WrpSubjectKind.LEGAL_PERSON,
            identifier = "NTRNL-12345678",
            commonName = "Example Shop",
            country = "NL",
            organizationName = "Example Shop B.V.",
            organizationalUnits = listOf("age-check-service"),
            uris = listOf("https://shop.example/support"),
            emails = listOf("support@shop.example"),
            phones = listOf("+31201234567"),
            dnsNames = listOf("verifier.shop.example"),
            cpsUri = "https://ca.example/cps",
        )

    private val naturalSpec =
        WrpAccessCertificateProfileSpec(
            subjectKind = WrpSubjectKind.NATURAL_PERSON,
            identifier = "TINNL-123456789",
            commonName = "Jan Jansen Advies",
            country = "NL",
            givenName = "Jan",
            surname = "Jansen",
            emails = listOf("jan@example.org"),
            cpsUri = "https://ca.example/cps",
        )

    private suspend fun issue(
        spec: WrpAccessCertificateProfileSpec,
        subjectOverride: ByteArray? = null,
        extensions: List<X509CertificateExtensionSpec>? = null,
        selfSigned: Boolean = false,
    ): Certificate {
        val caKey = TestPki.newKey()
        val leafKey = TestPki.newKey()
        val subject = subjectOverride ?: profile.subjectDer(spec).getOrThrow()
        val exts = extensions ?: profile.extensions(spec).getOrThrow()
        return TestPki.certificate(
            subjectName = subject,
            issuerName = if (selfSigned) subject else TestPki.cn("Test Access CA"),
            subjectSpki = leafKey.spkiDer(),
            signer = if (selfSigned) leafKey else caKey,
            extensions = exts,
        )
    }

    @Test
    fun legalPersonCertificateParsesEveryProfileField() =
        runTest {
            val cert = issue(legalSpec)
            val wrpac = parser.parse(cert).getOrThrow()
            assertEquals(WrpSubjectKind.LEGAL_PERSON, wrpac.subjectKind)
            assertEquals(WrpIdentifier("NTRNL-12345678", "NTR", "NL", "12345678"), wrpac.identifier)
            assertEquals("Example Shop", wrpac.commonName)
            assertEquals("Example Shop B.V.", wrpac.organizationName)
            assertEquals("NL", wrpac.country)
            assertEquals(listOf("age-check-service"), wrpac.organizationalUnits)
            assertEquals("age-check-service", wrpac.serviceIdentifier)
            assertEquals(listOf("https://shop.example/support"), wrpac.uris)
            assertEquals(listOf("support@shop.example"), wrpac.emails)
            assertEquals(listOf("+31201234567"), wrpac.phones)
            assertEquals(listOf("verifier.shop.example"), wrpac.dnsNames)
            assertEquals(listOf(WrpOids.POLICY_NCP_L), wrpac.policyOids)
            assertEquals("https://ca.example/cps", wrpac.cpsUri)
            assertFalse(wrpac.qualified)
            assertFalse(wrpac.isCa)
            assertEquals(true, wrpac.digitalSignatureKeyUsage)
            assertFalse(wrpac.selfIssued)
            assertEquals(emptyList(), parser.validateProfile(cert, Clock.System.now()))
        }

    @Test
    fun naturalPersonCertificateParsesSerialNumberAndNames() =
        runTest {
            val cert = issue(naturalSpec)
            val wrpac = parser.parse(cert).getOrThrow()
            assertEquals(WrpSubjectKind.NATURAL_PERSON, wrpac.subjectKind)
            assertEquals("TINNL-123456789", wrpac.identifier?.raw)
            assertEquals("Jan", wrpac.givenName)
            assertEquals("Jansen", wrpac.surname)
            assertEquals(listOf(WrpOids.POLICY_NCP_N), wrpac.policyOids)
            assertEquals(emptyList(), parser.validateProfile(cert, Clock.System.now()))
        }

    @Test
    fun qualifiedPolicyMarksTheCertificateQualified() =
        runTest {
            val cert = issue(legalSpec.copy(policyOids = listOf(WrpOids.POLICY_QCP_L)))
            assertTrue(parser.parse(cert).getOrThrow().qualified)
        }

    @Test
    fun missingOrganizationIdentifierIsReported() =
        runTest {
            val subject =
                TestPki.name(
                    WrpSubjectAttribute(WrpOids.COUNTRY_NAME, "C", "NL", printable = true),
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_NAME, "O", "Example Shop B.V."),
                    WrpSubjectAttribute(WrpOids.COMMON_NAME, "CN", "Example Shop"),
                )
            val issues = parser.validateProfile(issue(legalSpec, subjectOverride = subject), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.ORGANIZATION_IDENTIFIER }, issues.toString())
        }

    @Test
    fun malformedOrganizationIdentifierIsReported() =
        runTest {
            val subject =
                TestPki.name(
                    WrpSubjectAttribute(WrpOids.COUNTRY_NAME, "C", "NL", printable = true),
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_NAME, "O", "Example Shop B.V."),
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_IDENTIFIER, "organizationIdentifier", "12345678"),
                    WrpSubjectAttribute(WrpOids.COMMON_NAME, "CN", "Example Shop"),
                )
            val issues = parser.validateProfile(issue(legalSpec, subjectOverride = subject), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.ORGANIZATION_IDENTIFIER }, issues.toString())
        }

    @Test
    fun greekCountryCodeInOrganizationIdentifierIsReported() =
        runTest {
            val subject =
                TestPki.name(
                    WrpSubjectAttribute(WrpOids.COUNTRY_NAME, "C", "GR", printable = true),
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_NAME, "O", "Example AE"),
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_IDENTIFIER, "organizationIdentifier", "VATGR-123456789"),
                    WrpSubjectAttribute(WrpOids.COMMON_NAME, "CN", "Example"),
                )
            val issues = parser.validateProfile(issue(legalSpec, subjectOverride = subject), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.ORGANIZATION_IDENTIFIER && it.message.contains("EL") }, issues.toString())
        }

    @Test
    fun missingCommonNameIsAWarningAndMissingLegalNameAnError() =
        runTest {
            val subject =
                TestPki.name(
                    WrpSubjectAttribute(WrpOids.COUNTRY_NAME, "C", "NL", printable = true),
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_IDENTIFIER, "organizationIdentifier", "NTRNL-12345678"),
                )
            val issues = parser.validateProfile(issue(legalSpec, subjectOverride = subject), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.COMMON_NAME && it.severity == WrpIssueSeverity.WARNING }, issues.toString())
            assertTrue(issues.any { it.requirementId == Req.LEGAL_PERSON_ATTRIBUTES && it.field == "organizationName" }, issues.toString())
        }

    @Test
    fun missingCountryIsReported() =
        runTest {
            val subject =
                TestPki.name(
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_NAME, "O", "Example Shop B.V."),
                    WrpSubjectAttribute(WrpOids.ORGANIZATION_IDENTIFIER, "organizationIdentifier", "NTRNL-12345678"),
                    WrpSubjectAttribute(WrpOids.COMMON_NAME, "CN", "Example Shop"),
                )
            val issues = parser.validateProfile(issue(legalSpec, subjectOverride = subject), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.LEGAL_PERSON_ATTRIBUTES && it.field == "countryName" }, issues.toString())
        }

    @Test
    fun naturalPersonWithoutNamesOrSerialIsReported() =
        runTest {
            val subject =
                TestPki.name(
                    WrpSubjectAttribute(WrpOids.COUNTRY_NAME, "C", "NL", printable = true),
                    WrpSubjectAttribute(WrpOids.SERIAL_NUMBER, "serialNumber", "plain", printable = true),
                    WrpSubjectAttribute(WrpOids.GIVEN_NAME, "GN", "Jan"),
                    WrpSubjectAttribute(WrpOids.COMMON_NAME, "CN", "Jan"),
                )
            val issues = parser.validateProfile(issue(naturalSpec, subjectOverride = subject), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.SERIAL_NUMBER }, issues.toString())
            assertTrue(issues.any { it.requirementId == Req.NATURAL_PERSON_ATTRIBUTES }, issues.toString())
        }

    @Test
    fun missingPolicyIsReported() =
        runTest {
            val exts = profile.extensions(legalSpec).getOrThrow().filterNot { it.oid == WrpOids.EXT_CERTIFICATE_POLICIES }
            val issues = parser.validateProfile(issue(legalSpec, extensions = exts), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.POLICY }, issues.toString())
            assertTrue(issues.any { it.requirementId == Req.CPS_URI }, issues.toString())
        }

    @Test
    fun foreignPolicyWithoutCpsIsReported() =
        runTest {
            val policies = Der.sequence(Der.sequence(Der.oid("1.2.3.4.5")))
            val exts =
                profile.extensions(legalSpec).getOrThrow().filterNot { it.oid == WrpOids.EXT_CERTIFICATE_POLICIES } +
                    X509CertificateExtensionSpec(WrpOids.EXT_CERTIFICATE_POLICIES, false, policies)
            val issues = parser.validateProfile(issue(legalSpec, extensions = exts), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.POLICY }, issues.toString())
            assertTrue(issues.any { it.requirementId == Req.CPS_URI }, issues.toString())
        }

    @Test
    fun missingContactIsReported() =
        runTest {
            val exts = profile.extensions(legalSpec).getOrThrow().filterNot { it.oid == WrpOids.EXT_SUBJECT_ALT_NAME }
            val issues = parser.validateProfile(issue(legalSpec, extensions = exts), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.CONTACT }, issues.toString())
        }

    @Test
    fun caFlagIsReported() =
        runTest {
            val exts =
                profile.extensions(legalSpec).getOrThrow().filterNot { it.oid == WrpOids.EXT_BASIC_CONSTRAINTS } +
                    X509CertificateExtensionSpec(WrpOids.EXT_BASIC_CONSTRAINTS, true, Der.sequence(Der.boolean(true)))
            val issues = parser.validateProfile(issue(legalSpec, extensions = exts), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.NOT_CA }, issues.toString())
        }

    @Test
    fun missingDigitalSignatureKeyUsageIsReported() =
        runTest {
            val withoutKu = profile.extensions(legalSpec).getOrThrow().filterNot { it.oid == WrpOids.EXT_KEY_USAGE }
            assertTrue(parser.validateProfile(issue(legalSpec, extensions = withoutKu), Clock.System.now()).any { it.requirementId == Req.DIGITAL_SIGNATURE })
            val keyAgreementOnly = withoutKu + X509CertificateExtensionSpec(WrpOids.EXT_KEY_USAGE, true, Der.namedBits(4))
            assertTrue(parser.validateProfile(issue(legalSpec, extensions = keyAgreementOnly), Clock.System.now()).any { it.requirementId == Req.DIGITAL_SIGNATURE })
        }

    @Test
    fun selfSignedCertificateIsReported() =
        runTest {
            val issues = parser.validateProfile(issue(legalSpec, selfSigned = true), Clock.System.now())
            assertTrue(issues.any { it.requirementId == Req.NOT_SELF_SIGNED }, issues.toString())
        }

    @Test
    fun expiredCertificateIsReported() =
        runTest {
            val issues = parser.validateProfile(issue(legalSpec), Clock.System.now() + 400.days)
            assertTrue(issues.any { it.requirementId == Req.VALIDITY }, issues.toString())
        }

    @Test
    fun undecodableCertificateFailsParsing() {
        val bogus = Certificate(der = byteArrayOf(1, 2, 3), fingerPrint = "x", issuerDN = "", subjectDN = "", notBefore = Clock.System.now(), notAfter = Clock.System.now())
        assertTrue(parser.parse(bogus).isErr)
        assertEquals("WRPAC-DECODE", parser.validateProfile(bogus, Clock.System.now()).single().requirementId)
    }

    @Test
    fun profileBuilderRejectsInvalidData() {
        val issues =
            profile.validate(
                legalSpec.copy(identifier = "12345678", country = "Netherlands", uris = emptyList(), emails = emptyList(), phones = emptyList(), cpsUri = " "),
            )
        val ids = issues.map { it.requirementId }.toSet()
        assertTrue(Req.ORGANIZATION_IDENTIFIER in ids)
        assertTrue(Req.LEGAL_PERSON_ATTRIBUTES in ids)
        assertTrue(Req.CONTACT in ids)
        assertTrue(Req.CPS_URI in ids)
        assertTrue(profile.subjectRdns(legalSpec.copy(identifier = "x")).isErr)
        assertTrue(profile.extensions(legalSpec.copy(emails = emptyList(), uris = emptyList(), phones = emptyList())).isErr)
        assertTrue(profile.validate(naturalSpec.copy(givenName = null)).any { it.requirementId == Req.NATURAL_PERSON_ATTRIBUTES })
    }

    @Test
    fun profileBuilderEmitsSubjectInIssuanceOrder() {
        val rdns = profile.subjectRdns(legalSpec).getOrThrow()
        assertEquals(listOf("C", "O", "OU", "organizationIdentifier", "CN"), rdns.map { it.shortName })
        val extensions = profile.extensions(legalSpec).getOrThrow()
        assertEquals(
            listOf(WrpOids.EXT_CERTIFICATE_POLICIES, WrpOids.EXT_SUBJECT_ALT_NAME, WrpOids.EXT_KEY_USAGE, WrpOids.EXT_BASIC_CONSTRAINTS),
            extensions.map { it.oid },
        )
        assertTrue(extensions.single { it.oid == WrpOids.EXT_KEY_USAGE }.critical)
        assertNotNull(profile.subjectDer(legalSpec).getOrNull())
    }

    @Test
    fun identifierParsingHandlesSemanticNationalAndPlainForms() {
        assertEquals(WrpIdentifier("LEIXG-529900T8BM49AURSDO55", "LEI", "XG", "529900T8BM49AURSDO55"), WrpIdentifier.parse("LEIXG-529900T8BM49AURSDO55"))
        assertEquals(WrpIdentifier("NL:KVK-1", null, "NL", "KVK-1"), WrpIdentifier.parse("NL:KVK-1"))
        assertFalse(WrpIdentifier.parse("abc").isSemantic)
    }
}
