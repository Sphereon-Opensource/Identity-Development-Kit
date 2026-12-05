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

package com.sphereon.trust.etsi.ts119605

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.encodeTo
import com.sphereon.trust.core.resolver.ResolutionOptions
import com.sphereon.trust.core.resolver.TrustListData
import com.sphereon.trust.core.resolver.TrustListResolver
import com.sphereon.trust.etsi.lote.model.EudiWalletLoTEProfileConstraints
import com.sphereon.trust.etsi.lote.model.ListAndSchemeInformation
import com.sphereon.trust.etsi.lote.model.LoTE
import com.sphereon.trust.etsi.lote.model.LoTEMimeType
import com.sphereon.trust.etsi.lote.model.LoTEPostalAddress
import com.sphereon.trust.etsi.lote.model.LoTEProcessStatus
import com.sphereon.trust.etsi.lote.model.LoTEProcessSubStatus
import com.sphereon.trust.etsi.lote.model.LoTEProfileConstraints
import com.sphereon.trust.etsi.lote.model.LoTEQualifier
import com.sphereon.trust.etsi.lote.model.LoTEScopeResult
import com.sphereon.trust.etsi.lote.model.LoTEServiceDigitalIdentity
import com.sphereon.trust.etsi.lote.model.LoTEServiceInformation
import com.sphereon.trust.etsi.lote.model.LoTEServiceStatus
import com.sphereon.trust.etsi.lote.model.LoTEServiceType
import com.sphereon.trust.etsi.lote.model.LoTEStatusDeterminationUri
import com.sphereon.trust.etsi.lote.model.LoTEType
import com.sphereon.trust.etsi.lote.model.MultiLangString
import com.sphereon.trust.etsi.lote.model.MultiLangURI
import com.sphereon.trust.etsi.lote.model.OperatorAddress
import com.sphereon.trust.etsi.lote.model.OtherLoTEPointer
import com.sphereon.trust.etsi.lote.model.PidProviderResult
import com.sphereon.trust.etsi.lote.model.PkiObject
import com.sphereon.trust.etsi.lote.model.ServiceHistoryInstance
import com.sphereon.trust.etsi.lote.model.StatusCoherenceRule
import com.sphereon.trust.etsi.lote.model.TrustedEntity
import com.sphereon.trust.etsi.lote.model.TrustedEntityInformation
import com.sphereon.trust.etsi.lote.model.TrustedEntityService
import com.sphereon.trust.etsi.lote.model.WalletProviderResult
import com.sphereon.trust.etsi.lote.model.WrpacProviderResult
import com.sphereon.trust.etsi.lote.model.WrprcProviderResult
import com.sphereon.trust.etsi.lote.serialization.LoTEJson
import com.sphereon.trust.etsi.testutil.createJvmEtsiTestAppGraph
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Security
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * Conformance test suite for ETSI TS 119 605 V1.1.1 (2026-12):
 * Clauses 4.2, 4.3, 4.4, 4.5, 4.6, Annex A, Annex B.1, and Annex C.1–C.4.
 */
class Ts119605ConformanceTest {
    private val now = Instant.parse("2026-12-04T12:00:00Z")

    @BeforeTest
    fun setupProvider() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
    }

    private fun newGraph(hosted: Map<String, ByteArray> = emptyMap()): LoTEScopeConfirmationGraph {
        val resolver =
            object : TrustListResolver {
                override fun getId(): String = "in-memory-test"

                override fun supports(uri: String): Boolean = uri.startsWith("https://")

                override suspend fun resolve(uri: String, options: ResolutionOptions): TrustListData {
                    val bytes = hosted[uri] ?: throw IllegalStateException("Not found: $uri")
                    return TrustListData(
                        data = bytes,
                        contentType = LoTEMimeType.JOSE,
                        sourceUri = uri,
                        retrievedAt = now.toEpochMilliseconds(),
                    )
                }
            }
        val appGraph = createJvmEtsiTestAppGraph(this, trustListResolvers = setOf(resolver))
        val session =
            appGraph.userContextManager
                .getAnonymous()
                .sessionContextManager
                .createOrGetFromId("ts119605-${System.nanoTime()}", principalType = com.sphereon.di.context.PrincipalType.USER)
        return session.graph as LoTEScopeConfirmationGraph
    }

    // --- Clause 4.2: Authenticating a LoTE ---

    @Test
    fun testClause42ValidAndFinalLoTEWithoutNextUpdate() = runTest {
        val signer = generateCert(orgName = "EU List Signer", orgId = "VATEU-000001", isCa = false)
        val lote = buildSimpleLoTE(type = LoTEType.EU_PID_PROVIDERS, nextUpdate = null)
        val jws = signLoTECompactJws(lote, signer)
        val url = "https://ec.example/pid-final.jws"
        val graph = newGraph(mapOf(url to jws))

        val out =
            graph.loTEAuthenticationProcedure.authenticate(
                LoTEAuthenticationInput(
                    loTESigningCertificates = listOf(signer.cert.encoded.encodeTo(Encoding.BASE64)),
                    loTELocation = url,
                    now = now + 3650.days, // 10 years later: final LoTE (NextUpdate=null) must NOT expire!
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, out.status)
        assertEquals(null, out.subStatus)
        assertNotNull(out.authenticatedLoTE)
    }

    @Test
    fun testClause42FailureSubStatuses() = runTest {
        val trustedSigner = generateCert(orgName = "Trusted Signer", orgId = "VATEU-000001")
        val rogueSigner = generateCert(orgName = "Rogue Signer", orgId = "VATEU-999999")
        val trustedCertB64 = trustedSigner.cert.encoded.encodeTo(Encoding.BASE64)

        // 1. Unreachable -> TRY_LATER
        val graphEmpty = newGraph()
        val unreachable =
            graphEmpty.loTEAuthenticationProcedure.authenticate(
                LoTEAuthenticationInput(
                    loTESigningCertificates = listOf(trustedCertB64),
                    loTELocation = "https://ec.example/missing.jws",
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, unreachable.status)
        assertEquals(LoTEProcessSubStatus.TRY_LATER, unreachable.subStatus)

        // 2. Untrusted signer -> LOTE_SIGNER_NOT_AUTHENTICATED
        val validLoTE = buildSimpleLoTE(type = LoTEType.EU_PID_PROVIDERS, nextUpdate = now + 30.days)
        val rogueJws = signLoTECompactJws(validLoTE, rogueSigner)
        val untrusted =
            graphEmpty.loTEAuthenticationProcedure.authenticate(
                LoTEAuthenticationInput(
                    loTESigningCertificates = listOf(trustedCertB64),
                    loTELocation = "https://ec.example/rogue.jws",
                    preFetchedBytes = rogueJws,
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, untrusted.status)
        assertEquals(LoTEProcessSubStatus.LOTE_SIGNER_NOT_AUTHENTICATED, untrusted.subStatus)

        // 3. Tampered signature -> SIG_CRYPTO_FAILURE
        val goodJws = signLoTECompactJws(validLoTE, trustedSigner)
        val tampered = goodJws.copyOf().also { it[it.lastIndex - 2] = if (it[it.lastIndex - 2] == 'A'.code.toByte()) 'B'.code.toByte() else 'A'.code.toByte() }
        val sigFail =
            graphEmpty.loTEAuthenticationProcedure.authenticate(
                LoTEAuthenticationInput(
                    loTESigningCertificates = listOf(trustedCertB64),
                    loTELocation = "https://ec.example/tampered.jws",
                    preFetchedBytes = tampered,
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, sigFail.status)
        assertEquals(LoTEProcessSubStatus.SIG_CRYPTO_FAILURE, sigFail.subStatus)

        // 4. Expired -> LOTE_EXPIRED
        val expiredLoTE = buildSimpleLoTE(type = LoTEType.EU_PID_PROVIDERS, listIssue = now - 10.days, nextUpdate = now - 1.days)
        val expiredOut =
            graphEmpty.loTEAuthenticationProcedure.authenticate(
                LoTEAuthenticationInput(
                    loTESigningCertificates = listOf(trustedCertB64),
                    loTELocation = "https://ec.example/expired.jws",
                    preFetchedBytes = signLoTECompactJws(expiredLoTE, trustedSigner),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, expiredOut.status)
        assertEquals(LoTEProcessSubStatus.LOTE_EXPIRED, expiredOut.subStatus)

        // 5. Not yet valid -> LOTE_NOT_YET_VALID
        val futureLoTE = buildSimpleLoTE(type = LoTEType.EU_PID_PROVIDERS, listIssue = now + 2.days, nextUpdate = now + 30.days)
        val futureOut =
            graphEmpty.loTEAuthenticationProcedure.authenticate(
                LoTEAuthenticationInput(
                    loTESigningCertificates = listOf(trustedCertB64),
                    loTELocation = "https://ec.example/future.jws",
                    preFetchedBytes = signLoTECompactJws(futureLoTE, trustedSigner),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, futureOut.status)
        assertEquals(LoTEProcessSubStatus.LOTE_NOT_YET_VALID, futureOut.subStatus)
    }

    // --- Clause 4.3: LoLoTE Pointer Retrieval + Clause 4.6 LOLOTE_* mapping ---

    @Test
    fun testClause43LoLoTEPointerRetrievalAndDuplication() = runTest {
        val loloteSigner = generateCert(orgName = "EC LoLoTE Signer", orgId = "VATEU-100001")
        val targetSigner = generateCert(orgName = "NL List Signer", orgId = "VATNL-200001")
        val targetUrl = "https://nl.example/pid.jws"

        val pointer =
            OtherLoTEPointer(
                location = targetUrl,
                serviceDigitalIdentities =
                    listOf(
                        LoTEServiceDigitalIdentity(
                            x509Certificates = listOf(PkiObject(targetSigner.cert.encoded.encodeTo(Encoding.BASE64))),
                        ),
                    ),
                qualifiers =
                    listOf(
                        LoTEQualifier(
                            loTEType = LoTEType.EU_PID_PROVIDERS,
                            schemeOperatorName = listOf(MultiLangString("en", "NL")),
                            schemeTerritory = "NL",
                            mimeType = LoTEMimeType.JOSE,
                        ),
                    ),
            )

        val loloteSingle =
            buildSimpleLoTE(
                type = "http://uri.etsi.org/19602/LoTEType/EUListOfLists",
                nextUpdate = now + 30.days,
                pointers = listOf(pointer),
            )
        val loloteDup = loloteSingle.copy(listAndSchemeInformation = loloteSingle.listAndSchemeInformation.copy(pointersToOtherLoTE = listOf(pointer, pointer)))
        val loloteExpired = loloteSingle.copy(listAndSchemeInformation = loloteSingle.listAndSchemeInformation.copy(nextUpdate = now - 1.days))

        val graph = newGraph()
        val loloteCertB64 = loloteSigner.cert.encoded.encodeTo(Encoding.BASE64)

        // Unique pointer match
        val ok =
            graph.loLoTERetrievalProcedure.retrieve(
                LoLoTERetrievalInput(
                    loLoTELocation = "https://ec.example/lolote.jws",
                    loLoTESigningCertificates = listOf(loloteCertB64),
                    targetLoTEType = LoTEType.EU_PID_PROVIDERS,
                    targetSchemeTerritory = "NL",
                    targetMimeType = LoTEMimeType.JOSE,
                    preFetchedLoLoTEBytes = signLoTECompactJws(loloteSingle, loloteSigner),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, ok.status)
        assertEquals(targetUrl, ok.loTELocation)
        assertEquals(listOf(targetSigner.cert.encoded.encodeTo(Encoding.BASE64)), ok.loTECertsSet)

        // Missing pointer -> NO_LOTE_POINTER_FOUND
        val missing =
            graph.loLoTERetrievalProcedure.retrieve(
                LoLoTERetrievalInput(
                    loLoTELocation = "https://ec.example/lolote.jws",
                    loLoTESigningCertificates = listOf(loloteCertB64),
                    targetLoTEType = LoTEType.EU_WALLET_PROVIDERS,
                    targetSchemeTerritory = "NL",
                    targetMimeType = LoTEMimeType.JOSE,
                    preFetchedLoLoTEBytes = signLoTECompactJws(loloteSingle, loloteSigner),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, missing.status)
        assertEquals(LoTEProcessSubStatus.NO_LOTE_POINTER_FOUND, missing.subStatus)

        // Duplicate pointers -> LOTE_POINTER_DUPLICATION
        val dup =
            graph.loLoTERetrievalProcedure.retrieve(
                LoLoTERetrievalInput(
                    loLoTELocation = "https://ec.example/lolote.jws",
                    loLoTESigningCertificates = listOf(loloteCertB64),
                    targetLoTEType = LoTEType.EU_PID_PROVIDERS,
                    targetSchemeTerritory = "NL",
                    targetMimeType = LoTEMimeType.JOSE,
                    preFetchedLoLoTEBytes = signLoTECompactJws(loloteDup, loloteSigner),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, dup.status)
        assertEquals(LoTEProcessSubStatus.LOTE_POINTER_DUPLICATION, dup.subStatus)

        // PRO-4.6.4-04: Expired LoLoTE remapped to LOLOTE_EXPIRED + INDETERMINATE
        val scopeWithExpiredLoLoTE =
            graph.loTEScopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = targetSigner.cert.encoded,
                    targetSti = LoTEServiceType.PID_ISSUANCE,
                    loTEConstraints = EudiWalletLoTEProfileConstraints.pidProviders(schemeTerritory = "NL"),
                    loLoTEConstraints =
                        LoTEProfileConstraints(
                            loTEType = "http://uri.etsi.org/19602/LoTEType/EUListOfLists",
                            schemeTerritory = "EU",
                            loTESigningCertificates = listOf(loloteCertB64),
                            loTELocation = "https://ec.example/lolote.jws",
                        ),
                    preFetchedLoLoTEBytes = signLoTECompactJws(loloteExpired, loloteSigner),
                    now = now,
                ),
            )
        assertEquals(LoTEScopeResult.INDETERMINATE, scopeWithExpiredLoLoTE.scopeResult)
        assertEquals(LoTEProcessSubStatus.LOLOTE_EXPIRED, scopeWithExpiredLoLoTE.subStatus)
    }

    // --- Clause 4.4: Direct public key + subject DN rollover & prospective CA chain ---

    @Test
    fun testClause44PublicKeyRolloverAndProspectiveCaChainMatching() {
        val kp = generateEcKeyPair()
        val sdiCertV1 = generateCert(keyPair = kp, orgName = "Acme PID", orgId = "VATNL-123456789B01", serial = BigInteger.valueOf(101))
        val reissuedCertV2 = generateCert(keyPair = kp, orgName = "Acme PID", orgId = "VATNL-123456789B01", serial = BigInteger.valueOf(202))
        assertFalse(sdiCertV1.cert.encoded.contentEquals(reissuedCertV2.cert.encoded))

        val accessCa = generateCert(orgName = "EU Access CA", orgId = "VATDE-555555555", isCa = true)
        val rpLeaf = generateCert(orgName = "Relying Party", orgId = "VATDE-777777777", issuer = accessCa)

        val lote =
            buildSimpleLoTE(
                type = LoTEType.EU_PID_PROVIDERS,
                trustedEntities =
                    listOf(
                        buildEntity("Acme PID", "VATNL-123456789B01", LoTEServiceType.PID_ISSUANCE, listOf(sdiCertV1.cert)),
                        buildEntity("EU Access CA", "VATDE-555555555", LoTEServiceType.WRPAC_ISSUANCE, listOf(accessCa.cert)),
                    ),
            )

        // Direct match with DIFFERENT serial number (same public key + subject DN per RFC 5280 §6.1.1)
        val directMatch = TrustedEntityServiceMatcher.match(lote, reissuedCertV2.cert.encoded, targetSti = LoTEServiceType.PID_ISSUANCE)
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, directMatch.status)
        assertEquals(1, directMatch.matchingEntries.size)
        assertEquals(ServiceEntryMatchMode.DIRECT_PUBLIC_KEY_AND_SUBJECT, directMatch.matchingEntries.single().matchMode)

        // Prospective CA chain match (leaf issued by SDI Access CA)
        val caMatch = TrustedEntityServiceMatcher.match(lote, rpLeaf.cert.encoded, targetSti = LoTEServiceType.WRPAC_ISSUANCE)
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, caMatch.status)
        assertEquals(1, caMatch.matchingEntries.size)
        assertEquals(ServiceEntryMatchMode.PROSPECTIVE_CA_CHAIN, caMatch.matchingEntries.single().matchMode)

        // Wrong Target-Sti -> NO_MATCHING_TE_SERVICE
        val wrongSti = TrustedEntityServiceMatcher.match(lote, rpLeaf.cert.encoded, targetSti = LoTEServiceType.PID_ISSUANCE)
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, wrongSti.status)
        assertEquals(LoTEProcessSubStatus.NO_MATCHING_TE_SERVICE, wrongSti.subStatus)
    }

    // --- Clause 4.5: Implicit/Explicit Status, ServiceHistory & StatusCoherenceOnSti ---

    @Test
    fun testClause45StatusDeterminationHistoryAndCoherenceMatrix() {
        val cert = generateCert(orgName = "PubEAA Provider", orgId = "VATNL-444444444")
        val sdi = LoTEServiceDigitalIdentity(x509Certificates = listOf(PkiObject(cert.cert.encoded.encodeTo(Encoding.BASE64))))

        val serviceNotified =
            TrustedEntityService(
                serviceInformation =
                    LoTEServiceInformation(
                        serviceTypeIdentifier = LoTEServiceType.PUB_EAA_ISSUANCE,
                        serviceName = listOf(MultiLangString("en", "PubEAA 1")),
                        serviceDigitalIdentity = sdi,
                        serviceStatus = LoTEServiceStatus.NOTIFIED,
                        statusStartingTime = now - 5.days,
                    ),
                serviceHistory =
                    listOf(
                        ServiceHistoryInstance(
                            serviceTypeIdentifier = LoTEServiceType.PUB_EAA_ISSUANCE,
                            serviceName = listOf(MultiLangString("en", "PubEAA 1")),
                            serviceDigitalIdentity = sdi,
                            serviceStatus = LoTEServiceStatus.WITHDRAWN,
                            statusStartingTime = now - 20.days,
                        ),
                        ServiceHistoryInstance(
                            serviceTypeIdentifier = LoTEServiceType.PUB_EAA_ISSUANCE,
                            serviceName = listOf(MultiLangString("en", "PubEAA 1")),
                            serviceDigitalIdentity = sdi,
                            serviceStatus = LoTEServiceStatus.NOTIFIED,
                            statusStartingTime = now - 60.days,
                        ),
                    ),
            )
        val serviceWithdrawn =
            TrustedEntityService(
                serviceInformation =
                    LoTEServiceInformation(
                        serviceTypeIdentifier = LoTEServiceType.PUB_EAA_ISSUANCE,
                        serviceName = listOf(MultiLangString("en", "PubEAA 2")),
                        serviceDigitalIdentity = sdi,
                        serviceStatus = LoTEServiceStatus.WITHDRAWN,
                        statusStartingTime = now - 2.days,
                    ),
            )

        // 1. Implicit status (no target statuses, StatusStartingTimePresent = false) -> Annex A URI
        val implicit =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified),
                    statusStartingTimePresent = false,
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, implicit.status)
        assertEquals(listOf(LoTEStatusDeterminationUri.IMPLICIT_STATUS_APPLICABLE), implicit.teServiceStatuses)

        // 2. PRO-4.5.4-01: Missing Date-Time when StatusStartingTimePresent = true
        val noDate =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified),
                    statusStartingTimePresent = true,
                    dateTime = null,
                    now = now,
                ),
            )
        assertEquals(LoTEProcessSubStatus.NO_REQUIRED_DATE_TIME_PROVIDED, noDate.subStatus)

        // 3. PRO-4.5.4-02: Missing Target-TE-Service-Statuses when SupportedStatuses non-empty
        val noTarget =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified),
                    statusStartingTimePresent = true,
                    supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
                    dateTime = now,
                    targetStatuses = null,
                    now = now,
                ),
            )
        assertEquals(LoTEProcessSubStatus.NO_REQUIRED_TARGET_STATUSES_PROVIDED, noTarget.subStatus)

        // 4. Historical lookup in ServiceHistory (at now - 10 days -> WITHDRAWN; at now - 30 days -> NOTIFIED)
        val histWithdrawn =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified),
                    statusStartingTimePresent = true,
                    supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
                    historicalInformationPeriod = 365,
                    dateTime = now - 10.days,
                    targetStatuses = listOf(LoTEServiceStatus.NOTIFIED),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, histWithdrawn.status)
        assertEquals(LoTEProcessSubStatus.STATUS_NOT_APPLICABLE, histWithdrawn.subStatus)
        assertEquals(listOf(LoTEServiceStatus.WITHDRAWN), histWithdrawn.teServiceStatuses)

        val histNotified =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified),
                    statusStartingTimePresent = true,
                    supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
                    historicalInformationPeriod = 365,
                    dateTime = now - 30.days,
                    targetStatuses = listOf(LoTEServiceStatus.NOTIFIED),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, histNotified.status)
        assertEquals(listOf(LoTEServiceStatus.NOTIFIED), histNotified.teServiceStatuses)

        // 5. Multi-entry coherence matrix
        val conflictFail =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified, serviceWithdrawn),
                    statusStartingTimePresent = true,
                    supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
                    statusCoherenceOnSti = true,
                    dateTime = now,
                    targetStatuses = listOf(LoTEServiceStatus.NOTIFIED),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, conflictFail.status)
        assertEquals(LoTEProcessSubStatus.STATUS_CONFLICT, conflictFail.subStatus)

        val conflictWarn =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified, serviceWithdrawn),
                    statusStartingTimePresent = true,
                    supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
                    statusCoherenceOnSti = false,
                    dateTime = now,
                    targetStatuses = listOf(LoTEServiceStatus.NOTIFIED),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, conflictWarn.status)
        assertEquals(LoTEProcessSubStatus.WARNING_STATUS_CONFLICT, conflictWarn.subStatus)

        val dupWarn =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified, serviceNotified),
                    statusStartingTimePresent = true,
                    supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
                    statusCoherenceOnSti = true,
                    dateTime = now,
                    targetStatuses = listOf(LoTEServiceStatus.NOTIFIED),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, dupWarn.status)
        assertEquals(LoTEProcessSubStatus.WARNING_TE_SERVICE_DUPLICATION, dupWarn.subStatus)

        val dupInfo =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = listOf(serviceNotified, serviceNotified),
                    statusStartingTimePresent = true,
                    supportedStatuses = listOf(LoTEServiceStatus.NOTIFIED, LoTEServiceStatus.WITHDRAWN),
                    statusCoherenceOnSti = false,
                    dateTime = now,
                    targetStatuses = listOf(LoTEServiceStatus.NOTIFIED),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, dupInfo.status)
        assertEquals(LoTEProcessSubStatus.INFO_TE_SERVICE_DUPLICATION, dupInfo.subStatus)
    }

    // --- Clause 4.6 + SdiMatching (RFC 4514 exact case) + Critical Extensions + Annex B.1 + Annex C.1-C.4 ---

    @Test
    fun testAnnexCEudiProfilesSdiMatchingAndCriticalExtensions() = runTest {
        val listSigner = generateCert(orgName = "EU List Signer", orgId = "VATEU-000001")
        val listSignerB64 = listSigner.cert.encoded.encodeTo(Encoding.BASE64)

        val pidProvider = generateCert(orgName = "Dutch PID Authority", orgId = "NTRNL-12345678")
        val walletProvider = generateCert(orgName = "Wallet Solutions B.V.", orgId = "NTRNL-87654321")
        val wrprcCa = generateCert(orgName = "Registrar CA", orgId = "NTRDE-11111111", isCa = true)
        val wrprcLeaf = generateCert(orgName = "RP Registration", orgId = "NTRDE-22222222", issuer = wrprcCa)
        val wrpacCa = generateCert(orgName = "Access CA GmbH", orgId = "NTRDE-33333333", isCa = true)
        val wrpacLeaf = generateCert(orgName = "Relying Party Access", orgId = "NTRDE-44444444", issuer = wrpacCa)

        val graph = newGraph()

        // Annex C.1: PID Provider — exact match passes
        val pidLoTE =
            buildSimpleLoTE(
                type = LoTEType.EU_PID_PROVIDERS,
                trustedEntities =
                    listOf(
                        buildEntity("Dutch PID Authority", "NTRNL-12345678", LoTEServiceType.PID_ISSUANCE, listOf(pidProvider.cert)),
                    ),
            )
        val pidOk =
            graph.eudiWalletLoTEInterpreter.evaluatePidProvider(
                certDer = pidProvider.cert.encoded,
                loTESigningCertificates = listOf(listSignerB64),
                preFetchedLoTEBytes = signLoTECompactJws(pidLoTE, listSigner),
                now = now,
            )
        assertEquals(PidProviderResult.PID_PROVIDER, pidOk.verdict)
        assertEquals(LoTEScopeResult.CONFIRMED_IN_SCOPE, pidOk.scopeConfirmation.scopeResult)

        // Annex C.1: SdiMatching exact case mismatch -> SDI_CONSTRAINT_FAILURE + Not_PID_Provider
        val pidCaseMismatchLoTE =
            buildSimpleLoTE(
                type = LoTEType.EU_PID_PROVIDERS,
                trustedEntities =
                    listOf(
                        buildEntity("dutch pid authority", "NTRNL-12345678", LoTEServiceType.PID_ISSUANCE, listOf(pidProvider.cert)),
                    ),
            )
        val pidMismatch =
            graph.eudiWalletLoTEInterpreter.evaluatePidProvider(
                certDer = pidProvider.cert.encoded,
                loTESigningCertificates = listOf(listSignerB64),
                preFetchedLoTEBytes = signLoTECompactJws(pidCaseMismatchLoTE, listSigner),
                now = now,
            )
        assertEquals(PidProviderResult.NOT_PID_PROVIDER, pidMismatch.verdict)
        assertEquals(LoTEProcessSubStatus.SDI_CONSTRAINT_FAILURE, pidMismatch.scopeConfirmation.subStatus)

        // Annex C.2: Wallet Provider with built-in critical ServiceUniqueIdentifier extension -> Wallet_Provider
        val walletExt =
            buildJsonObject {
                put("critical", JsonPrimitive(true))
                put("ServiceUniqueIdentifier", JsonPrimitive("eu.wallet.solution.001"))
            }
        val walletLoTE =
            buildSimpleLoTE(
                type = LoTEType.EU_WALLET_PROVIDERS,
                trustedEntities =
                    listOf(
                        buildEntity(
                            "Wallet Solutions B.V.",
                            "NTRNL-87654321",
                            LoTEServiceType.WALLET_ISSUANCE,
                            listOf(walletProvider.cert),
                            serviceExtensions = listOf(walletExt),
                        ),
                    ),
            )
        val walletOk =
            graph.eudiWalletLoTEInterpreter.evaluateWalletProvider(
                certDer = walletProvider.cert.encoded,
                loTESigningCertificates = listOf(listSignerB64),
                preFetchedLoTEBytes = signLoTECompactJws(walletLoTE, listSigner),
                now = now,
            )
        assertEquals(WalletProviderResult.WALLET_PROVIDER, walletOk.verdict)

        // Unknown critical extension -> CRITICAL_EXTENSION_FAILURE + Indeterminate
        val unknownCritExt =
            buildJsonObject {
                put("critical", JsonPrimitive(true))
                put("UnknownPolicyExtension", JsonPrimitive("mandatory"))
            }
        val badExtLoTE =
            walletLoTE.copy(
                listAndSchemeInformation = walletLoTE.listAndSchemeInformation.copy(schemeExtensions = listOf(unknownCritExt)),
            )
        val walletBadExt =
            graph.eudiWalletLoTEInterpreter.evaluateWalletProvider(
                certDer = walletProvider.cert.encoded,
                loTESigningCertificates = listOf(listSignerB64),
                preFetchedLoTEBytes = signLoTECompactJws(badExtLoTE, listSigner),
                now = now,
            )
        assertEquals(WalletProviderResult.INDETERMINATE, walletBadExt.verdict)
        assertEquals(LoTEProcessSubStatus.CRITICAL_EXTENSION_FAILURE, walletBadExt.scopeConfirmation.subStatus)

        // Annex C.3: WRPRC Provider (CA-issued leaf chained to SDI Registrar CA)
        val wrprcLoTE =
            buildSimpleLoTE(
                type = LoTEType.EU_WRPRC_PROVIDERS,
                trustedEntities =
                    listOf(
                        buildEntity("Registrar CA", "NTRDE-11111111", LoTEServiceType.WRPRC_ISSUANCE, listOf(wrprcCa.cert)),
                    ),
            )
        val wrprcOk =
            graph.eudiWalletLoTEInterpreter.evaluateWrprcProvider(
                certDer = wrprcLeaf.cert.encoded,
                loTESigningCertificates = listOf(listSignerB64),
                preFetchedLoTEBytes = signLoTECompactJws(wrprcLoTE, listSigner),
                now = now,
            )
        assertEquals(WrprcProviderResult.WRPRC_PROVIDER, wrprcOk.verdict)

        // Annex C.4: WRPAC Provider (CA-issued leaf chained to SDI Access CA)
        val wrpacLoTE =
            buildSimpleLoTE(
                type = LoTEType.EU_WRPAC_PROVIDERS,
                trustedEntities =
                    listOf(
                        buildEntity("Access CA GmbH", "NTRDE-33333333", LoTEServiceType.WRPAC_ISSUANCE, listOf(wrpacCa.cert)),
                    ),
            )
        val wrpacOk =
            graph.eudiWalletLoTEInterpreter.evaluateWrpacProvider(
                certDer = wrpacLeaf.cert.encoded,
                loTESigningCertificates = listOf(listSignerB64),
                preFetchedLoTEBytes = signLoTECompactJws(wrpacLoTE, listSigner),
                now = now,
            )
        assertEquals(WrpacProviderResult.WRPAC_PROVIDER, wrpacOk.verdict)
    }

    @Test
    fun testAnnexB1HistoricalValidationWithPoeSetAndCertVd() = runTest {
        val ca = generateCert(orgName = "Historical CA", orgId = "VATNL-90000001", isCa = true, notBefore = now - 365.days, notAfter = now + 365.days)
        val expiredLeaf =
            generateCert(
                orgName = "Historical Leaf",
                orgId = "VATNL-90000002",
                issuer = ca,
                notBefore = now - 180.days,
                notAfter = now - 30.days,
            )
        val lote =
            buildSimpleLoTE(
                type = LoTEType.EU_WRPAC_PROVIDERS,
                listIssue = now - 120.days,
                nextUpdate = now + 30.days,
                trustedEntities =
                    listOf(
                        buildEntity("Historical CA", "VATNL-90000001", LoTEServiceType.WRPAC_ISSUANCE, listOf(ca.cert)),
                    ),
            )
        val graph = newGraph()
        val constraints = EudiWalletLoTEProfileConstraints.wrpacProviders()
        val historicalDate = now - 60.days

        // 1. Current validation fails (EXPIRED) when no Date-Time
        val currentFail =
            graph.loTEScopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = expiredLeaf.cert.encoded,
                    targetSti = LoTEServiceType.WRPAC_ISSUANCE,
                    loTEConstraints = constraints,
                    authenticatedPastLoTE = lote,
                    now = now,
                ),
            )
        assertEquals(LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE, currentFail.scopeResult)
        assertEquals(LoTEProcessSubStatus.EXPIRED, currentFail.subStatus)

        // 2. Date-Time without POE-Set / Cert-VD -> NO_REQUIRED_POE_SET_OR_CERT_VD_PROVIDED
        val missingPoe =
            graph.loTEScopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = expiredLeaf.cert.encoded,
                    targetSti = LoTEServiceType.WRPAC_ISSUANCE,
                    loTEConstraints = constraints,
                    authenticatedPastLoTE = lote,
                    dateTime = historicalDate,
                    now = now,
                ),
            )
        assertEquals(LoTEScopeResult.INDETERMINATE, missingPoe.scopeResult)
        assertEquals(LoTEProcessSubStatus.NO_REQUIRED_POE_SET_OR_CERT_VD_PROVIDED, missingPoe.subStatus)

        // 3. Historical validation with POE-Set & Cert-VD at valid Date-Time (now - 60d) -> CONFIRMED_IN_SCOPE
        val leafSerialHex = X509DerInspector.parseDer(expiredLeaf.cert.encoded).serialNumberHex
        val pastOk =
            graph.loTEScopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = expiredLeaf.cert.encoded,
                    targetSti = LoTEServiceType.WRPAC_ISSUANCE,
                    loTEConstraints = constraints,
                    authenticatedPastLoTE = lote,
                    dateTime = historicalDate,
                    poeSet = PoeSet(listOf(ProofOfExistence(leafSerialHex, historicalDate))),
                    certVd = CertificateValidationData(),
                    now = now,
                ),
            )
        assertEquals(LoTEScopeResult.CONFIRMED_IN_SCOPE, pastOk.scopeResult)
        assertEquals(LoTEProcessStatus.PROCESS_PASSED, pastOk.status)

        // 4. Historical Date-Time strictly AFTER cert notAfter (now - 10d > now - 30d) -> CERT_CHAIN_NOT_VALID_AT_DATE_TIME
        val tooLate =
            graph.loTEScopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = expiredLeaf.cert.encoded,
                    targetSti = LoTEServiceType.WRPAC_ISSUANCE,
                    loTEConstraints = constraints,
                    authenticatedPastLoTE = lote,
                    dateTime = now - 10.days,
                    poeSet = PoeSet(listOf(ProofOfExistence(leafSerialHex, now - 10.days))),
                    certVd = CertificateValidationData(),
                    now = now,
                ),
            )
        assertEquals(LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE, tooLate.scopeResult)
        assertEquals(LoTEProcessSubStatus.CERT_CHAIN_NOT_VALID_AT_DATE_TIME, tooLate.subStatus)

        // 5. Revoked before Date-Time in Cert-VD -> REVOKED_NO_POE
        val revoked =
            graph.loTEScopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = expiredLeaf.cert.encoded,
                    targetSti = LoTEServiceType.WRPAC_ISSUANCE,
                    loTEConstraints = constraints,
                    authenticatedPastLoTE = lote,
                    dateTime = historicalDate,
                    poeSet = PoeSet(listOf(ProofOfExistence(leafSerialHex, historicalDate))),
                    certVd =
                        CertificateValidationData(
                            revocationEvidence =
                                listOf(
                                    RevocationEvidence(
                                        certificateSerialHex = leafSerialHex,
                                        status = RevocationEvidenceStatus.REVOKED,
                                        thisUpdate = historicalDate,
                                        revocationTime = historicalDate - 5.days,
                                    ),
                                ),
                        ),
                    now = now,
                ),
            )
        assertEquals(LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE, revoked.scopeResult)
        assertEquals(LoTEProcessSubStatus.REVOKED_NO_POE, revoked.subStatus)
    }

    @Test
    fun testRfc4514EscapingSpecialCharacters() {
        val cert = generateCert(orgName = "Acme, Inc. + Co", orgId = "VATNL-0001")
        val parsed = X509DerInspector.parseDer(cert.cert.encoded)
        assertEquals(listOf("Acme\\, Inc. \\+ Co"), parsed.subjectAttributesRfc4514("organizationName"))
        assertEquals(listOf("VATNL-0001"), parsed.subjectAttributesRfc4514("organizationIdentifier"))
        assertTrue(parsed.subjectRfc4514.contains("O=Acme\\, Inc. \\+ Co"))
    }

    @Test
    fun testAnnexB1LiveRevocationCheckerFallbackWhenCertVdOmitted() = runTest {
        val ca = generateCert(orgName = "Live Rev CA", orgId = "VATNL-99000001", isCa = true)
        val leaf = generateCert(orgName = "Live Rev Leaf", orgId = "VATNL-99000002", issuer = ca)
        val leafSerialHex = X509DerInspector.parseDer(leaf.cert.encoded).serialNumberHex

        val revokedChecker =
            object : CertificateRevocationChecker {
                override suspend fun checkRevocation(
                    certificateDer: ByteArray,
                    issuerCertificateDer: ByteArray?,
                    at: Instant,
                ): RevocationEvidence =
                    RevocationEvidence(
                        certificateSerialHex = leafSerialHex,
                        status = RevocationEvidenceStatus.REVOKED,
                        thisUpdate = now - 1.days,
                        revocationTime = now - 2.days,
                    )
            }
        val x509VerifyService = newGraph().x509VerifyService
        val revokedBlock = CertificatePathValidationBlock(x509VerifyService, revokedChecker)
        val revokedOutcome =
            revokedBlock.validate(
                CertificatePathValidationInput(
                    certDer = leaf.cert.encoded,
                    x509ValParams = X509ValidationParams.etsiAnnexCDefault(checkRevocation = true),
                    trustAnchorsDer = listOf(ca.cert.encoded),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, revokedOutcome.status)
        assertEquals(LoTEProcessSubStatus.REVOKED, revokedOutcome.subStatus)

        val strictUnavailableBlock = CertificatePathValidationBlock(x509VerifyService, NoOpCertificateRevocationChecker())
        val strictUnavailable =
            strictUnavailableBlock.validate(
                CertificatePathValidationInput(
                    certDer = leaf.cert.encoded,
                    x509ValParams = X509ValidationParams.etsiAnnexCDefault(checkRevocation = true, requireRevocationStatus = true),
                    trustAnchorsDer = listOf(ca.cert.encoded),
                    now = now,
                ),
            )
        assertEquals(LoTEProcessStatus.PROCESS_FAILED, strictUnavailable.status)
        assertEquals(LoTEProcessSubStatus.TRY_LATER, strictUnavailable.subStatus)
    }

    // --- Test helpers (EC P-256 X.509 & Compact ES256 JWS) ---

    private data class CertWithKey(
        val cert: X509Certificate,
        val privateKey: PrivateKey,
    )

    private fun generateEcKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return kpg.generateKeyPair()
    }

    private fun generateCert(
        orgName: String,
        orgId: String,
        isCa: Boolean = false,
        issuer: CertWithKey? = null,
        keyPair: KeyPair = generateEcKeyPair(),
        serial: BigInteger = BigInteger.valueOf(System.nanoTime()),
        notBefore: Instant = now - 30.days,
        notAfter: Instant = now + 365.days,
    ): CertWithKey {
        val subject =
            X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, orgName)
                .addRDN(BCStyle.O, orgName)
                .addRDN(ASN1ObjectIdentifier(X509DerInspector.OID_ORGANIZATION_IDENTIFIER), orgId)
                .addRDN(BCStyle.C, "NL")
                .build()
        val issuerName = issuer?.cert?.subjectX500Principal?.let { org.bouncycastle.asn1.x500.X500Name.getInstance(it.encoded) } ?: subject
        val signingKey = issuer?.privateKey ?: keyPair.private
        val extUtils = JcaX509ExtensionUtils()

        val builder =
            JcaX509v3CertificateBuilder(
                issuerName,
                serial,
                Date(notBefore.toEpochMilliseconds()),
                Date(notAfter.toEpochMilliseconds()),
                subject,
                keyPair.public,
            )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(isCa))
        builder.addExtension(
            Extension.keyUsage,
            true,
            KeyUsage(if (isCa) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature),
        )
        builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(keyPair.public))
        if (issuer != null) {
            builder.addExtension(Extension.authorityKeyIdentifier, false, extUtils.createAuthorityKeyIdentifier(issuer.cert))
        }
        val signer = JcaContentSignerBuilder("SHA256withECDSA").setProvider(BouncyCastleProvider.PROVIDER_NAME).build(signingKey)
        val cert = JcaX509CertificateConverter().setProvider(BouncyCastleProvider.PROVIDER_NAME).getCertificate(builder.build(signer))
        return CertWithKey(cert = cert, privateKey = keyPair.private)
    }

    private fun signLoTECompactJws(lote: LoTE, signer: CertWithKey): ByteArray {
        val certB64 = signer.cert.encoded.encodeTo(Encoding.BASE64)
        val headerJson = """{"alg":"ES256","typ":"lote+jwt","iat":${now.epochSeconds},"x5c":["$certB64"]}"""
        val payloadJson = LoTEJson.encode(lote)
        val headerB64 = headerJson.encodeToByteArray().encodeTo(Encoding.BASE64URL)
        val payloadB64 = payloadJson.encodeToByteArray().encodeTo(Encoding.BASE64URL)
        val signingInput = "$headerB64.$payloadB64"
        val sig = Signature.getInstance("SHA256withECDSAinP1363Format", BouncyCastleProvider.PROVIDER_NAME)
        sig.initSign(signer.privateKey)
        sig.update(signingInput.encodeToByteArray())
        val rawSig = sig.sign()
        val sigB64 = rawSig.encodeTo(Encoding.BASE64URL)
        return "$signingInput.$sigB64".encodeToByteArray()
    }

    private fun buildSimpleLoTE(
        type: String,
        territory: String = "EU",
        listIssue: Instant = now - 1.days,
        nextUpdate: Instant? = now + 30.days,
        pointers: List<OtherLoTEPointer> = emptyList(),
        trustedEntities: List<TrustedEntity> = emptyList(),
    ): LoTE =
        LoTE(
            listAndSchemeInformation =
                ListAndSchemeInformation(
                    versionIdentifier = 1,
                    sequenceNumber = 1,
                    type = type,
                    schemeOperatorName = listOf(MultiLangString("en", "European Commission")),
                    schemeTerritory = territory,
                    listIssueDateTime = listIssue,
                    nextUpdate = nextUpdate,
                    pointersToOtherLoTE = pointers,
                ),
            trustedEntitiesList = trustedEntities,
        )

    private fun buildEntity(
        teName: String,
        teTradeName: String,
        sti: String,
        certs: List<X509Certificate>,
        serviceExtensions: List<kotlinx.serialization.json.JsonElement> = emptyList(),
    ): TrustedEntity =
        TrustedEntity(
            trustedEntityInformation =
                TrustedEntityInformation(
                    name = listOf(MultiLangString("en", teName)),
                    tradeName = listOf(MultiLangString("en", teTradeName)),
                    address =
                        OperatorAddress(
                            postalAddresses = listOf(LoTEPostalAddress(lang = "en", streetAddress = "1 Main St", countryName = "NL")),
                            electronicAddress = listOf(MultiLangURI("en", "mailto:trust@example.eu")),
                        ),
                    informationURI = listOf(MultiLangURI("en", "https://example.eu/info")),
                ),
            trustedEntityServices =
                listOf(
                    TrustedEntityService(
                        serviceInformation =
                            LoTEServiceInformation(
                                serviceTypeIdentifier = sti,
                                serviceName = listOf(MultiLangString("en", "$teName Service")),
                                serviceDigitalIdentity =
                                    LoTEServiceDigitalIdentity(
                                        x509Certificates = certs.map { PkiObject(it.encoded.encodeTo(Encoding.BASE64)) },
                                    ),
                                serviceInformationExtensions = serviceExtensions,
                            ),
                    ),
                ),
        )
}
