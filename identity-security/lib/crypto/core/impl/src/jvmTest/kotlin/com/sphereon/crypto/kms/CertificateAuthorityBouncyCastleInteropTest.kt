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

package com.sphereon.crypto.kms

import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.kms.CertificateAuthorityService
import com.sphereon.crypto.core.kms.KeyManagerService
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
import com.sphereon.crypto.core.x509.X509GeneralNameSpec
import com.sphereon.crypto.core.x509.X509NameAttribute
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DERIA5String
import org.bouncycastle.asn1.DERPrintableString
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.CRLNumber
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.PolicyQualifierId
import org.bouncycastle.asn1.x509.PolicyQualifierInfo
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.X509CRLHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import javax.security.auth.x500.X500Principal
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours

/**
 * Cross-checks issued certificates and CRLs with the JDK and BouncyCastle parsers.
 */
class CertificateAuthorityBouncyCastleInteropTest {
    private lateinit var keyManagerService: KeyManagerService
    private lateinit var authority: CertificateAuthorityService

    private val app = createCryptoTestAppGraph(this)
    private val session =
        app.userContextManager
            .getAnonymous()
            .sessionContextManager
            .createOrGetFromId("certificate-authority-interop", principalType = com.sphereon.di.context.PrincipalType.USER)
    private val now = Clock.System.now()
    private val factory = CertificateFactory.getInstance("X.509")

    @BeforeTest
    fun setUp() {
        val config = SoftwareKmsProviderConfig(id = "ca-interop-provider", cryptographyProvider = CryptographyProvider.Default.name)
        app as SoftwareKmsProviderFactoryImpl.Graph
        val provider = app.softwareKmsProvider.create(config, session.asCoreApiServiceGraph().serviceExecution)
        keyManagerService = session.graph.asKeyManagerServiceGraph().keyManagerService
        keyManagerService.registerProvider(provider, makeDefaultKms = true)
        authority = (session.graph as CertificateAuthorityService.Graph).certificateAuthorityService
    }

    @Test
    fun certificatesParseWithTheJdkAndBouncyCastle() =
        runTest {
            val (caKey, ca) = createCa()
            val caCert = jdkCertificate(ca)
            caCert.verify(caCert.publicKey)
            assertEquals(0, caCert.basicConstraints)
            assertTrue(caCert.keyUsage[5] && caCert.keyUsage[6])
            val caSubject = X500Name.getInstance(caCert.subjectX500Principal.encoded)
            assertEquals("NTRNL-90000001", caSubject.getRDNs(BCStyle.ORGANIZATION_IDENTIFIER).single().first.value.toString())

            val leaf = issueLeaf(caKey, ca)
            val leafCert = jdkCertificate(leaf)
            leafCert.verify(caCert.publicKey)
            assertEquals(caCert.subjectX500Principal, leafCert.issuerX500Principal)
            assertEquals(-1, leafCert.basicConstraints)
            assertTrue(leafCert.keyUsage[0])
            assertEquals(BigInteger(1, leaf.serialNumberHex.hexToBytes()), leafCert.serialNumber)
            assertEquals(20, leafCert.serialNumber.toByteArray().size)

            val subject = X500Name.getInstance(leafCert.subjectX500Principal.encoded)
            assertEquals(
                listOf(BCStyle.C, BCStyle.O, BCStyle.ORGANIZATION_IDENTIFIER, BCStyle.SERIALNUMBER, BCStyle.GIVENNAME, BCStyle.SURNAME, BCStyle.OU, BCStyle.CN),
                subject.rdNs.map { it.first.type },
            )
            assertTrue(subject.getRDNs(BCStyle.C).single().first.value is DERPrintableString)
            assertTrue(subject.getRDNs(BCStyle.SERIALNUMBER).single().first.value is DERPrintableString)
            assertTrue(subject.getRDNs(BCStyle.ORGANIZATION_IDENTIFIER).single().first.value is DERUTF8String)
            assertEquals("VATNL-123456789B01", subject.getRDNs(BCStyle.ORGANIZATION_IDENTIFIER).single().first.value.toString())

            val holder = JcaX509CertificateHolder(leafCert)
            val policies = CertificatePolicies.fromExtensions(holder.extensions)
            val policy = policies.policyInformation.single()
            assertEquals(POLICY_OID, policy.policyIdentifier.id)
            val qualifier = PolicyQualifierInfo.getInstance(policy.policyQualifiers.getObjectAt(0))
            assertEquals(PolicyQualifierId.id_qt_cps, qualifier.policyQualifierId)
            assertEquals(CPS_URI, DERIA5String.getInstance(qualifier.qualifier).string)

            val names = GeneralNames.fromExtensions(holder.extensions, Extension.subjectAlternativeName).names
            assertEquals("https://rp.example.com", DERIA5String.getInstance(names.single { it.tagNo == GeneralName.uniformResourceIdentifier }.name).string)
            assertEquals("info@rp.example.com", DERIA5String.getInstance(names.single { it.tagNo == GeneralName.rfc822Name }.name).string)
            val otherName = ASN1Sequence.getInstance(names.single { it.tagNo == GeneralName.otherName }.name)
            assertEquals(ASN1ObjectIdentifier("2.5.4.20"), otherName.getObjectAt(0))
            val tagged = ASN1TaggedObject.getInstance(otherName.getObjectAt(1))
            assertEquals(0, tagged.tagNo)
            assertEquals("+31201234567", DERPrintableString.getInstance(tagged.explicitBaseObject).string)
            assertEquals(
                listOf(byteArrayOf(192.toByte(), 0, 2, 1).toList()),
                names.filter { it.tagNo == GeneralName.iPAddress }.map { (it.name as org.bouncycastle.asn1.ASN1OctetString).octets.toList() },
            )
            // The JDK parser reads the same SAN entries.
            val jdkSan = leafCert.subjectAlternativeNames.map { it[0] as Int }
            assertTrue(jdkSan.containsAll(listOf(0, 1, 2, 6, 7)))

            assertTrue(ExtendedKeyUsage.fromExtensions(holder.extensions).hasKeyPurposeId(KeyPurposeId.id_kp_clientAuth))
            val distributionPoint = CRLDistPoint.fromExtensions(holder.extensions).distributionPoints.single()
            assertEquals(DistributionPointName.FULL_NAME, distributionPoint.distributionPoint.type)
            val crlName = GeneralNames.getInstance(distributionPoint.distributionPoint.name).names.single()
            assertEquals(CRL_URI, DERIA5String.getInstance(crlName.name).string)
            val aia = AuthorityInformationAccess.fromExtensions(holder.extensions).accessDescriptions.single()
            assertEquals(org.bouncycastle.asn1.x509.AccessDescription.id_ad_caIssuers, aia.accessMethod)
            assertEquals(CA_ISSUERS_URI, DERIA5String.getInstance(aia.accessLocation.name).string)

            val caSki = SubjectKeyIdentifier.fromExtensions(JcaX509CertificateHolder(caCert).extensions).keyIdentifier
            assertContentEquals(caSki, AuthorityKeyIdentifier.fromExtensions(holder.extensions).keyIdentifier)
        }

    @Test
    fun crlVerifiesAndListsRevokedCertificatesWithReasonAndNumber() =
        runTest {
            val (caKey, ca) = createCa()
            val caCert = jdkCertificate(ca)
            val revokedLeaf = issueLeaf(caKey, ca)
            val validLeaf = issueLeaf(caKey, ca)
            val invalidity = now - 2.hours
            assertTrue(authority.revoke(X509RevocationRequest(caKey, revokedLeaf.serialNumberHex, CrlReason.KEY_COMPROMISE, invalidityDate = invalidity)).isOk)
            val unspecified = issueLeaf(caKey, ca)
            assertTrue(authority.revoke(X509RevocationRequest(caKey, unspecified.serialNumberHex)).isOk)

            val issuerSpec = X509IssuerSpec(keyInfo = caKey, certificate = ca.certificate)
            val first = authority.generateCrl(X509CrlRequest(issuerSpec, validity = 1.days)).value
            val crl = factory.generateCRL(ByteArrayInputStream(first.der)) as X509CRL
            crl.verify(caCert.publicKey)
            assertEquals(2, crl.version)
            assertEquals(caCert.subjectX500Principal, crl.issuerX500Principal)
            assertEquals(first.thisUpdate.toEpochMilliseconds(), crl.thisUpdate.time)
            assertEquals((first.thisUpdate + 1.days).toEpochMilliseconds(), crl.nextUpdate.time)
            assertTrue(crl.isRevoked(jdkCertificate(revokedLeaf)))
            assertTrue(crl.isRevoked(jdkCertificate(unspecified)))
            assertTrue(!crl.isRevoked(jdkCertificate(validLeaf)))

            val entry = assertNotNull(crl.getRevokedCertificate(jdkCertificate(revokedLeaf).serialNumber))
            assertEquals(java.security.cert.CRLReason.KEY_COMPROMISE, entry.revocationReason)
            assertNull(crl.getRevokedCertificate(jdkCertificate(unspecified).serialNumber).revocationReason)

            val holder = X509CRLHolder(first.der)
            assertEquals(BigInteger.valueOf(first.crlNumber), CRLNumber.getInstance(holder.getExtension(Extension.cRLNumber).parsedValue).crlNumber)
            val caSki = SubjectKeyIdentifier.fromExtensions(JcaX509CertificateHolder(caCert).extensions).keyIdentifier
            assertContentEquals(caSki, AuthorityKeyIdentifier.fromExtensions(holder.extensions).keyIdentifier)
            val bcEntry = holder.getRevokedCertificate(jdkCertificate(revokedLeaf).serialNumber)
            val reason = CRLReason.getInstance(bcEntry.extensions.getExtension(Extension.reasonCode).parsedValue)
            assertEquals(BigInteger.valueOf(CRLReason.keyCompromise.toLong()), (reason.toASN1Primitive() as ASN1Enumerated).value)
            assertEquals(
                invalidity.epochSeconds * 1000,
                org.bouncycastle.asn1.ASN1GeneralizedTime.getInstance(bcEntry.extensions.getExtension(Extension.invalidityDate).parsedValue).date.time,
            )

            val second = authority.generateCrl(X509CrlRequest(issuerSpec)).value
            val secondHolder = X509CRLHolder(second.der)
            assertEquals(
                CRLNumber.getInstance(holder.getExtension(Extension.cRLNumber).parsedValue).crlNumber.add(BigInteger.ONE),
                CRLNumber.getInstance(secondHolder.getExtension(Extension.cRLNumber).parsedValue).crlNumber,
            )
        }

    @Test
    fun issuesFromThirdPartyCsrsAndHonoursAllowedExtensions() =
        runTest {
            val (caKey, ca) = createCa()
            val caCert = jdkCertificate(ca)
            for ((algorithm, signer) in listOf("EC" to "SHA256withECDSA", "RSA" to "SHA256withRSA")) {
                val keyPair =
                    KeyPairGenerator.getInstance(algorithm).apply {
                        if (algorithm == "EC") initialize(ECGenParameterSpec("secp256r1")) else initialize(2048)
                    }.generateKeyPair()
                val extensions =
                    ExtensionsGenerator().apply {
                        addExtension(
                            Extension.subjectAlternativeName,
                            false,
                            GeneralNames(GeneralName(GeneralName.dNSName, "csr.example.com")),
                        )
                    }.generate()
                val csr =
                    JcaPKCS10CertificationRequestBuilder(X500Principal("CN=Third Party $algorithm,O=Example,C=NL"), keyPair.public)
                        .addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions as ASN1Encodable)
                        .build(JcaContentSignerBuilder(signer).build(keyPair.private))
                val issued =
                    authority
                        .issueFromCsr(
                            X509CsrIssuanceRequest(
                                issuer = X509IssuerSpec(keyInfo = caKey, certificate = ca.certificate),
                                csrDer = csr.encoded,
                                notBefore = now,
                                notAfter = now + 30.days,
                                csrExtensionMode = CsrExtensionMode.ALLOW_LISTED,
                                allowedCsrExtensionOids = setOf(Extension.subjectAlternativeName.id),
                                profile = X509CertificateProfile(keyUsage = setOf(KeyUsageFlag.DIGITAL_SIGNATURE)),
                            ),
                        ).value
                val certificate = jdkCertificate(issued)
                certificate.verify(caCert.publicKey)
                assertContentEquals(keyPair.public.encoded, certificate.publicKey.encoded)
                assertEquals(X500Principal("CN=Third Party $algorithm,O=Example,C=NL"), certificate.subjectX500Principal)
                assertEquals(listOf("csr.example.com"), certificate.subjectAlternativeNames.map { it[1] as String })
            }
        }

    // ---------------------------------------------------------------------------------------------

    private suspend fun createCa(): Pair<ManagedKeyInfoType<KeyType>, X509IssuedCertificate> {
        @Suppress("UNCHECKED_CAST")
        val caKey =
            keyManagerService.generateKey(alg = SignatureAlgorithm.ECDSA_SHA256).joseToManagedKeyInfo(KeyVisibility.PUBLIC)
                as ManagedKeyInfoType<KeyType>
        val ca =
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
        return caKey to ca
    }

    private suspend fun issueLeaf(
        caKey: ManagedKeyInfoType<KeyType>,
        ca: X509IssuedCertificate,
    ): X509IssuedCertificate {
        @Suppress("UNCHECKED_CAST")
        val subjectKey =
            keyManagerService.generateKey(alg = SignatureAlgorithm.ECDSA_SHA256).joseToManagedKeyInfo(KeyVisibility.PUBLIC)
                as ManagedKeyInfoType<KeyType>
        return authority
            .issue(
                X509CertificateIssuanceRequest(
                    issuer = X509IssuerSpec(keyInfo = caKey, certificate = ca.certificate),
                    subjectPublicKey = subjectKey,
                    subject =
                        listOf(
                            X509NameAttribute("C", "NL"),
                            X509NameAttribute("O", "Example Relying Party B.V."),
                            X509NameAttribute("organizationIdentifier", "VATNL-123456789B01"),
                            X509NameAttribute("serialNumber", "PNONL-123456"),
                            X509NameAttribute("givenName", "Jane"),
                            X509NameAttribute("surname", "Doe"),
                            X509NameAttribute("OU", "service-0001"),
                            X509NameAttribute("CN", "Example Relying Party"),
                        ),
                    notBefore = now,
                    notAfter = now + 90.days,
                    profile =
                        X509CertificateProfile(
                            keyUsage = setOf(KeyUsageFlag.DIGITAL_SIGNATURE),
                            extendedKeyUsages = listOf(X509ExtendedKeyUsageOids.CLIENT_AUTH),
                            subjectAlternativeNames =
                                listOf(
                                    X509GeneralNameSpec.uri("https://rp.example.com"),
                                    X509GeneralNameSpec.email("info@rp.example.com"),
                                    X509GeneralNameSpec.telephoneNumber("+31201234567"),
                                    X509GeneralNameSpec.dns("rp.example.com"),
                                    X509GeneralNameSpec.ipAddress("192.0.2.1"),
                                ),
                            certificatePolicies = listOf(X509CertificatePolicySpec(POLICY_OID, listOf(CPS_URI))),
                            crlDistributionPointUris = listOf(CRL_URI),
                            caIssuersUris = listOf(CA_ISSUERS_URI),
                        ),
                ),
            ).value
    }

    private fun jdkCertificate(issued: X509IssuedCertificate): X509Certificate =
        factory.generateCertificate(ByteArrayInputStream(issued.certificate.der)) as X509Certificate

    private fun String.hexToBytes(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private companion object {
        const val POLICY_OID = "1.3.6.1.4.1.99999.1.1"
        const val CPS_URI = "https://ca.example.com/cps"
        const val CRL_URI = "https://ca.example.com/ca.crl"
        const val CA_ISSUERS_URI = "https://ca.example.com/ca.cer"
    }
}
