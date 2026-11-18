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
 *
 */

@file:OptIn(ExperimentalStdlibApi::class)

package com.sphereon.crypto.kms

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.Pkcs10CsrAttribute
import at.asitplus.awesn1.crypto.pki.X509Certificate
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.serialization.DER
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.generic.X509DistinguishedNameElements
import com.sphereon.crypto.core.kms.CertificateAuthorityService
import com.sphereon.crypto.core.kms.CertificateService
import com.sphereon.crypto.core.kms.IssuedCertificateStoreErrorCodes
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.kms.X509CertificateIssuanceRequest
import com.sphereon.crypto.core.kms.X509CrlRequest
import com.sphereon.crypto.core.kms.X509CsrIssuanceRequest
import com.sphereon.crypto.core.kms.X509IssuedCertificate
import com.sphereon.crypto.core.kms.X509IssuerSpec
import com.sphereon.crypto.core.kms.X509RevocationRequest
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.core.testutil.createCryptoTestAppGraph
import com.sphereon.crypto.core.x509.CrlReason
import com.sphereon.crypto.core.x509.CsrExtensionMode
import com.sphereon.crypto.core.x509.KeyUsageFlag
import com.sphereon.crypto.core.x509.X509BasicConstraintsSpec
import com.sphereon.crypto.core.x509.X509CertificatePolicySpec
import com.sphereon.crypto.core.x509.X509CertificateProfile
import com.sphereon.crypto.core.x509.X509ExtendedKeyUsageOids
import com.sphereon.crypto.core.x509.X509ExtensionEncoder
import com.sphereon.crypto.core.x509.X509ExtensionOids
import com.sphereon.crypto.core.x509.X509GeneralNameSpec
import com.sphereon.crypto.core.x509.X509NameAttribute
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.decodeFromByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours

class CertificateAuthorityServiceImplTest {
    private lateinit var keyManagerService: KeyManagerService
    private lateinit var certificateService: CertificateService
    private lateinit var authority: CertificateAuthorityService

    private val app = createCryptoTestAppGraph(this)
    private val session =
        app.userContextManager
            .getAnonymous()
            .sessionContextManager
            .createOrGetFromId("certificate-authority-test", principalType = com.sphereon.di.context.PrincipalType.USER)

    private val now = Clock.System.now()

    @BeforeTest
    fun setUp() {
        val config = SoftwareKmsProviderConfig(id = "ca-test-provider", cryptographyProvider = CryptographyProvider.Default.name)
        app as SoftwareKmsProviderFactoryImpl.Graph
        val provider = app.softwareKmsProvider.create(config, session.asCoreApiServiceGraph().serviceExecution)
        keyManagerService = session.graph.asKeyManagerServiceGraph().keyManagerService
        keyManagerService.registerProvider(provider, makeDefaultKms = true)
        certificateService = session.graph.asCertificateServiceGraph().certificateService
        authority = (session.graph as CertificateAuthorityService.Graph).certificateAuthorityService
    }

    @Test
    fun issuesASelfSignedCaAndALeafWithTheProfileExtensions() =
        runTest {
            val ca = createCa()
            val caX509 = x509(ca.certificate.certificate.der)
            assertContentEquals(caX509.tbsCertificate.subjectName.toTypedArray(), caX509.tbsCertificate.issuerName.toTypedArray())
            assertNotNull(extension(caX509, X509ExtensionOids.BASIC_CONSTRAINTS)).also { assertTrue(it.critical) }
            assertContentEquals(
                X509ExtensionEncoder.encodeKeyUsage(setOf(KeyUsageFlag.KEY_CERT_SIGN, KeyUsageFlag.CRL_SIGN)),
                assertNotNull(extension(caX509, X509ExtensionOids.KEY_USAGE)).value,
            )
            // A self-signed certificate's authority key identifier is its own subject key identifier.
            assertContentEquals(keyIdentifier(caX509, X509ExtensionOids.SUBJECT_KEY_IDENTIFIER), keyIdentifier(caX509, X509ExtensionOids.AUTHORITY_KEY_IDENTIFIER))

            val leaf = issueLeaf(ca)
            val leafX509 = x509(leaf.certificate.der)
            assertContentEquals(caX509.tbsCertificate.subjectName.toTypedArray(), leafX509.tbsCertificate.issuerName.toTypedArray())
            assertContentEquals(keyIdentifier(caX509, X509ExtensionOids.SUBJECT_KEY_IDENTIFIER), keyIdentifier(leafX509, X509ExtensionOids.AUTHORITY_KEY_IDENTIFIER))
            listOf(
                X509ExtensionOids.SUBJECT_KEY_IDENTIFIER,
                X509ExtensionOids.AUTHORITY_KEY_IDENTIFIER,
                X509ExtensionOids.KEY_USAGE,
                X509ExtensionOids.EXTENDED_KEY_USAGE,
                X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME,
                X509ExtensionOids.CERTIFICATE_POLICIES,
                X509ExtensionOids.CRL_DISTRIBUTION_POINTS,
                X509ExtensionOids.AUTHORITY_INFORMATION_ACCESS,
                RAW_EXTENSION_OID,
            ).forEach { oid -> assertNotNull(extension(leafX509, oid), "missing extension $oid") }
            assertNull(extension(leafX509, X509ExtensionOids.BASIC_CONSTRAINTS))
            val san = assertNotNull(leaf.certificate.subjectAlternativeNames)
            assertEquals(listOf("https://rp.example.com"), san.uris)
            assertEquals(listOf("info@rp.example.com"), san.emails)
            assertEquals(listOf("rp.example.com"), san.dnsNames)
            assertTrue(leaf.certificate.subjectDN.contains("Example Relying Party"))
            assertEquals(leaf.record.serialNumberHex, leaf.serialNumberHex)
        }

    @Test
    fun allocatesRandomPositiveSerialNumbersThatAreUniquePerCa() =
        runTest {
            val ca = createCa()
            val serials = (1..5).map { issueLeaf(ca).serialNumberHex }
            assertEquals(serials.size, serials.toSet().size)
            serials.forEach { serial ->
                val bytes = serial.hexToByteArray()
                assertEquals(CertificateAuthorityServiceImpl.SERIAL_NUMBER_OCTETS, bytes.size)
                assertTrue(bytes[0] in 1..0x7F, "serial must be positive without a leading zero octet")
            }

            val explicit = issueLeaf(ca, serialNumber = byteArrayOf(0x01, 0x02))
            assertEquals("0102", explicit.serialNumberHex)
            val duplicate = authority.issue(leafRequest(ca, serialNumber = byteArrayOf(0x00, 0x01, 0x02)))
            assertTrue(duplicate.isErr)
            assertEquals(IssuedCertificateStoreErrorCodes.SERIAL_CONFLICT, duplicate.error.code)
        }

    @Test
    fun rejectsDuplicateExtensionOidsAndInvalidValidity() =
        runTest {
            val ca = createCa()
            val duplicate =
                authority.issue(
                    leafRequest(
                        ca,
                        profile =
                            X509CertificateProfile(
                                keyUsage = setOf(KeyUsageFlag.DIGITAL_SIGNATURE),
                                extensions = listOf(X509CertificateExtensionSpec(X509ExtensionOids.KEY_USAGE, true, byteArrayOf(3, 2, 7, 0x80.toByte()))),
                            ),
                    ),
                )
            assertTrue(duplicate.isErr)
            assertEquals("ILLEGAL_ARGUMENT_ERROR", duplicate.error.code)

            val inverted = authority.issue(leafRequest(ca).copy(notBefore = now + 1.days, notAfter = now))
            assertTrue(inverted.isErr)
            assertEquals("ILLEGAL_ARGUMENT_ERROR", inverted.error.code)
        }

    @Test
    fun csrIssuanceVerifiesProofOfPossessionAndOnlyCopiesAllowedExtensions() =
        runTest {
            val ca = createCa()
            val subjectKey = keyManagerService.generateKey(alg = SignatureAlgorithm.ECDSA_SHA256).joseToManagedKeyInfo(KeyVisibility.PRIVATE)
            val requestedSan = X509ExtensionEncoder.encodeGeneralNames(listOf(X509GeneralNameSpec.dns("requested.example.com")))
            val requestedEku = X509ExtensionEncoder.encodeExtendedKeyUsage(listOf(X509ExtendedKeyUsageOids.SERVER_AUTH))
            val csr =
                certificateService.generateCSR(
                    subjectKeyInfo = subjectKey,
                    distinguishedNameElements = X509DistinguishedNameElements(commonName = "CSR Subject", country = "NL"),
                    attributes =
                        listOf(
                            Pkcs10CsrAttribute.ExtensionRequest(
                                listOf(
                                    X509CertificateExtension(ObjectIdentifier(X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME), false, requestedSan),
                                    X509CertificateExtension(ObjectIdentifier(X509ExtensionOids.EXTENDED_KEY_USAGE), false, requestedEku),
                                ),
                            ),
                        ),
                )

            val ignored = authority.issueFromCsr(csrRequest(ca, csr.der)).value
            val ignoredX509 = x509(ignored.certificate.der)
            assertNull(extension(ignoredX509, X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME))
            assertNull(extension(ignoredX509, X509ExtensionOids.EXTENDED_KEY_USAGE))
            assertTrue(ignored.certificate.subjectDN.contains("CSR Subject"))

            val listed =
                authority
                    .issueFromCsr(
                        csrRequest(ca, csr.der).copy(
                            csrExtensionMode = CsrExtensionMode.ALLOW_LISTED,
                            allowedCsrExtensionOids = setOf(X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME),
                        ),
                    ).value
            val listedX509 = x509(listed.certificate.der)
            assertContentEquals(requestedSan, assertNotNull(extension(listedX509, X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME)).value)
            assertNull(extension(listedX509, X509ExtensionOids.EXTENDED_KEY_USAGE))

            // The profile wins over a requested extension with the same OID.
            val profileSan = listOf(X509GeneralNameSpec.uri("https://profile.example.com"))
            val profiled =
                authority
                    .issueFromCsr(
                        csrRequest(ca, csr.der).copy(
                            csrExtensionMode = CsrExtensionMode.ALLOW_ALL,
                            profile = X509CertificateProfile(subjectAlternativeNames = profileSan),
                            subject = listOf(X509NameAttribute("CN", "Override Subject")),
                        ),
                    ).value
            val profiledX509 = x509(profiled.certificate.der)
            assertContentEquals(
                X509ExtensionEncoder.encodeGeneralNames(profileSan),
                assertNotNull(extension(profiledX509, X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME)).value,
            )
            assertNotNull(extension(profiledX509, X509ExtensionOids.EXTENDED_KEY_USAGE))
            assertTrue(profiled.certificate.subjectDN.contains("Override Subject"))

            val tampered = csr.der.copyOf().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 0x01).toByte() }
            val rejected = authority.issueFromCsr(csrRequest(ca, tampered))
            assertTrue(rejected.isErr)
            assertEquals("ILLEGAL_ARGUMENT_ERROR", rejected.error.code)
        }

    @Test
    fun revocationsAppearOnCrlsWithIncreasingCrlNumbers() =
        runTest {
            val ca = createCa()
            val first = issueLeaf(ca)
            val second = issueLeaf(ca)
            val issuerSpec = X509IssuerSpec(keyInfo = ca.keyInfo, certificate = ca.certificate.certificate)

            val empty = authority.currentCrl(X509CrlRequest(issuerSpec)).value
            assertEquals(1, empty.crlNumber)
            assertEquals(empty.thisUpdate + 7.days, empty.nextUpdate)
            // Nothing changed: the stored CRL is served again.
            assertEquals(1, authority.currentCrl(X509CrlRequest(issuerSpec)).value.crlNumber)

            val revoked =
                authority
                    .revoke(X509RevocationRequest(ca.keyInfo, first.serialNumberHex.uppercase(), CrlReason.KEY_COMPROMISE, invalidityDate = now - 1.hours))
                    .value
            assertTrue(revoked.revoked)
            assertEquals(CrlReason.KEY_COMPROMISE, revoked.revocation?.reason)

            val withRevocation = authority.currentCrl(X509CrlRequest(issuerSpec)).value
            assertEquals(2, withRevocation.crlNumber)
            assertNotEquals(empty.der.toHexString(), withRevocation.der.toHexString())
            assertTrue(withRevocation.der.toHexString().contains(first.serialNumberHex))
            assertFalse(withRevocation.der.toHexString().contains(second.serialNumberHex))

            val again = authority.revoke(X509RevocationRequest(ca.keyInfo, first.serialNumberHex, CrlReason.SUPERSEDED))
            assertTrue(again.isErr)
            assertEquals(IssuedCertificateStoreErrorCodes.ALREADY_REVOKED, again.error.code)

            assertTrue(authority.revoke(X509RevocationRequest(ca.keyInfo, second.serialNumberHex, CrlReason.CERTIFICATE_HOLD)).isOk)
            val final = authority.revoke(X509RevocationRequest(ca.keyInfo, second.serialNumberHex, CrlReason.CESSATION_OF_OPERATION))
            assertEquals(CrlReason.CESSATION_OF_OPERATION, final.value.revocation?.reason)

            val unknown = authority.revoke(X509RevocationRequest(ca.keyInfo, "0badc0de", CrlReason.KEY_COMPROMISE))
            assertTrue(unknown.isErr)
            assertEquals("NOT_FOUND_ERROR", unknown.error.code)

            assertEquals(2, authority.listIssued(ca.keyInfo, revokedOnly = true).value.size)
            val forced = authority.generateCrl(X509CrlRequest(issuerSpec)).value
            assertTrue(forced.crlNumber > withRevocation.crlNumber)
            // Without an explicit issuer certificate the issuer name comes from the issued certificates.
            val implicit = authority.generateCrl(X509CrlRequest(X509IssuerSpec(keyInfo = ca.keyInfo))).value
            assertTrue(implicit.crlNumber > forced.crlNumber)
        }

    @Test
    fun encodesKeyUsageAsMinimalNamedBitString() {
        assertEquals("03020780", X509ExtensionEncoder.encodeKeyUsage(setOf(KeyUsageFlag.DIGITAL_SIGNATURE)).toHexString())
        assertEquals("03020106", X509ExtensionEncoder.encodeKeyUsage(setOf(KeyUsageFlag.KEY_CERT_SIGN, KeyUsageFlag.CRL_SIGN)).toHexString())
        assertEquals("0303070080", X509ExtensionEncoder.encodeKeyUsage(setOf(KeyUsageFlag.DECIPHER_ONLY)).toHexString())
    }

    @Test
    fun parsesIpAddressesForGeneralNames() {
        assertEquals("c0000201", X509ExtensionEncoder.parseIpAddress("192.0.2.1").toHexString())
        assertEquals("20010db8000000000000000000000001", X509ExtensionEncoder.parseIpAddress("2001:db8::1").toHexString())
        assertTrue(runCatching { X509ExtensionEncoder.parseIpAddress("300.1.1.1") }.isFailure)
    }

    @Test
    fun encodesOtherNameTelephoneNumberAsExplicitPrintableString() {
        val encoded = X509ExtensionEncoder.encodeGeneralNames(listOf(X509GeneralNameSpec.telephoneNumber("+31201234567"))).toHexString()
        // SEQUENCE { [0] { OID 2.5.4.20, [0] { PrintableString "+31201234567" } } }
        assertEquals("30" + "17" + "a0" + "15" + "0603550414" + "a0" + "0e" + "130c" + "+31201234567".encodeToByteArray().toHexString(), encoded)
    }

    // ---------------------------------------------------------------------------------------------

    private class Ca(
        val keyInfo: ManagedKeyInfoType<KeyType>,
        val certificate: X509IssuedCertificate,
    )

    private suspend fun createCa(): Ca {
        val caKey = keyManagerService.generateKey(alg = SignatureAlgorithm.ECDSA_SHA256).joseToManagedKeyInfo(KeyVisibility.PUBLIC)
        @Suppress("UNCHECKED_CAST")
        caKey as ManagedKeyInfoType<KeyType>
        val certificate =
            authority
                .issue(
                    X509CertificateIssuanceRequest(
                        issuer = X509IssuerSpec(keyInfo = caKey, selfSigned = true),
                        subjectPublicKey = caKey,
                        subject =
                            listOf(
                                X509NameAttribute("C", "NL"),
                                X509NameAttribute("O", "Example Trust Services"),
                                X509NameAttribute("organizationIdentifier", "NTRNL-90000001"),
                                X509NameAttribute("CN", "Example Issuing CA"),
                            ),
                        notBefore = now - 1.hours,
                        notAfter = now + 365.days,
                        profile =
                            X509CertificateProfile(
                                basicConstraints = X509BasicConstraintsSpec(ca = true, pathLength = 0),
                                keyUsage = setOf(KeyUsageFlag.KEY_CERT_SIGN, KeyUsageFlag.CRL_SIGN),
                            ),
                    ),
                ).value
        return Ca(caKey, certificate)
    }

    private suspend fun issueLeaf(
        ca: Ca,
        serialNumber: ByteArray? = null,
    ): X509IssuedCertificate = authority.issue(leafRequest(ca, serialNumber)).value

    private suspend fun leafRequest(
        ca: Ca,
        serialNumber: ByteArray? = null,
        profile: X509CertificateProfile = leafProfile(),
    ): X509CertificateIssuanceRequest {
        val subjectKey = keyManagerService.generateKey(alg = SignatureAlgorithm.ECDSA_SHA256).joseToManagedKeyInfo(KeyVisibility.PUBLIC)
        @Suppress("UNCHECKED_CAST")
        return X509CertificateIssuanceRequest(
            issuer = X509IssuerSpec(keyInfo = ca.keyInfo, certificate = ca.certificate.certificate),
            subjectPublicKey = subjectKey as ManagedKeyInfoType<KeyType>,
            subject =
                listOf(
                    X509NameAttribute("C", "NL"),
                    X509NameAttribute("O", "Example Relying Party B.V."),
                    X509NameAttribute("organizationIdentifier", "VATNL-123456789B01"),
                    X509NameAttribute("OU", "service-0001"),
                    X509NameAttribute("CN", "Example Relying Party"),
                ),
            notBefore = now,
            notAfter = now + 90.days,
            profile = profile,
            serialNumber = serialNumber,
        )
    }

    private fun leafProfile() =
        X509CertificateProfile(
            keyUsage = setOf(KeyUsageFlag.DIGITAL_SIGNATURE),
            extendedKeyUsages = listOf(X509ExtendedKeyUsageOids.CLIENT_AUTH),
            subjectAlternativeNames =
                listOf(
                    X509GeneralNameSpec.uri("https://rp.example.com"),
                    X509GeneralNameSpec.email("info@rp.example.com"),
                    X509GeneralNameSpec.telephoneNumber("+31201234567"),
                    X509GeneralNameSpec.dns("rp.example.com"),
                ),
            certificatePolicies = listOf(X509CertificatePolicySpec(POLICY_OID, listOf(CPS_URI))),
            crlDistributionPointUris = listOf(CRL_URI),
            caIssuersUris = listOf("https://ca.example.com/ca.cer"),
            extensions = listOf(X509CertificateExtensionSpec(RAW_EXTENSION_OID, false, byteArrayOf(0x05, 0x00))),
        )

    private fun csrRequest(
        ca: Ca,
        der: ByteArray,
    ) = X509CsrIssuanceRequest(
        issuer = X509IssuerSpec(keyInfo = ca.keyInfo, certificate = ca.certificate.certificate),
        csrDer = der,
        notBefore = now,
        notAfter = now + 30.days,
    )

    private fun x509(der: ByteArray): X509Certificate = DER.decodeFromByteArray(der)

    private fun extension(
        certificate: X509Certificate,
        oid: String,
    ): X509CertificateExtension? = certificate.tbsCertificate.extensions?.firstOrNull { it.oid.toString() == oid }

    private fun keyIdentifier(
        certificate: X509Certificate,
        oid: String,
    ): ByteArray {
        val value = Asn1Element.parse(assertNotNull(extension(certificate, oid)).value)
        return if (oid == X509ExtensionOids.SUBJECT_KEY_IDENTIFIER) {
            value.asPrimitive().content
        } else {
            value.asSequence().children.first().asPrimitive().content
        }
    }

    private companion object {
        const val POLICY_OID = "1.3.6.1.4.1.99999.1.1"
        const val CPS_URI = "https://ca.example.com/cps"
        const val CRL_URI = "https://ca.example.com/ca.crl"
        const val RAW_EXTENSION_OID = "1.3.6.1.4.1.99999.2.1"
    }
}
