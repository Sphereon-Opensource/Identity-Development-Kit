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

package com.sphereon.trust.etsi.lote

import com.sphereon.trust.etsi.lote.model.EudiWalletLoTEProfileConstraints
import com.sphereon.trust.etsi.lote.model.ListAndSchemeInformation
import com.sphereon.trust.etsi.lote.model.LoTE
import com.sphereon.trust.etsi.lote.model.LoTEMimeType
import com.sphereon.trust.etsi.lote.model.LoTEPostalAddress
import com.sphereon.trust.etsi.lote.model.LoTEProcessStatus
import com.sphereon.trust.etsi.lote.model.LoTEProcessSubStatus
import com.sphereon.trust.etsi.lote.model.LoTEProfileConstraints
import com.sphereon.trust.etsi.lote.model.LoTEProfileValidation
import com.sphereon.trust.etsi.lote.model.LoTEQualifier
import com.sphereon.trust.etsi.lote.model.LoTEScopeResult
import com.sphereon.trust.etsi.lote.model.LoTEServiceDigitalIdentity
import com.sphereon.trust.etsi.lote.model.LoTEServiceType
import com.sphereon.trust.etsi.lote.model.LoTEStatusDeterminationUri
import com.sphereon.trust.etsi.lote.model.LoTEType
import com.sphereon.trust.etsi.lote.model.MultiLangString
import com.sphereon.trust.etsi.lote.model.MultiLangURI
import com.sphereon.trust.etsi.lote.model.OperatorAddress
import com.sphereon.trust.etsi.lote.model.OtherLoTEPointer
import com.sphereon.trust.etsi.lote.model.PidProviderResult
import com.sphereon.trust.etsi.lote.model.PkiObject
import com.sphereon.trust.etsi.lote.model.PolicyOrLegalNoticeEntry
import com.sphereon.trust.etsi.lote.model.StatusCoherenceRule
import com.sphereon.trust.etsi.lote.model.WalletProviderResult
import com.sphereon.trust.etsi.lote.model.WrpacProviderResult
import com.sphereon.trust.etsi.lote.model.WrprcProviderResult
import com.sphereon.trust.etsi.lote.serialization.LoTEJson
import com.sphereon.trust.etsi.lote.serialization.LoTEXml
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

class Ts119605ModelsTest {
    @Test
    fun testFinalLoTEWithAbsentNextUpdateJsonRoundTrip() {
        val lote =
            LoTE(
                listAndSchemeInformation =
                    ListAndSchemeInformation(
                        versionIdentifier = 1,
                        sequenceNumber = 42,
                        type = LoTEType.EU_PID_PROVIDERS,
                        schemeOperatorName = listOf(MultiLangString("en", "European Commission")),
                        schemeOperatorAddress =
                            OperatorAddress(
                                postalAddresses = listOf(LoTEPostalAddress(lang = "en", streetAddress = "Rue de la Loi 200", countryName = "BE")),
                                electronicAddress = listOf(MultiLangURI("en", "mailto:eidas@ec.europa.eu")),
                            ),
                        schemeName = listOf(MultiLangString("en", "EU PID Providers List")),
                        schemeInformationURI = listOf(MultiLangURI("en", "https://ec.europa.eu/pid")),
                        statusDeterminationApproach = "http://uri.etsi.org/19602/PIDProvidersList/StatusDetn/EU",
                        schemeTypeCommunityRules = listOf(MultiLangURI("en", "http://uri.etsi.org/19602/PIDProviders/schemerules/EU")),
                        schemeTerritory = "EU",
                        policyOrLegalNotice = listOf(PolicyOrLegalNoticeEntry(lang = "en", notice = "Final EU PID LoTE")),
                        pointersToOtherLoTE =
                            listOf(
                                OtherLoTEPointer(
                                    location = "https://ec.europa.eu/pid.jws",
                                    serviceDigitalIdentities = listOf(LoTEServiceDigitalIdentity(x509Certificates = listOf(PkiObject("AQID")))),
                                    qualifiers =
                                        listOf(
                                            LoTEQualifier(
                                                loTEType = LoTEType.EU_PID_PROVIDERS,
                                                schemeOperatorName = listOf(MultiLangString("en", "European Commission")),
                                                schemeTerritory = "EU",
                                                mimeType = LoTEMimeType.JOSE,
                                            ),
                                        ),
                                ),
                            ),
                        listIssueDateTime = Instant.parse("2026-12-01T00:00:00Z"),
                        nextUpdate = null,
                    ),
            )
        val encoded = LoTEJson.encode(lote)
        val parsed = LoTEJson.parse(encoded)
        assertNull(parsed.listAndSchemeInformation.nextUpdate)
        LoTEProfileValidation.validate(parsed, expectedType = LoTEType.EU_PID_PROVIDERS, at = Instant.parse("2035-01-01T00:00:00Z"))
    }

    @Test
    fun testFinalLoTEWithExplicitJsonNullNextUpdate() {
        val json =
            """
            {
              "LoTE": {
                "ListAndSchemeInformation": {
                  "LoTEVersionIdentifier": 1,
                  "LoTESequenceNumber": 7,
                  "LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList",
                  "SchemeOperatorName": [{"lang": "en", "value": "EC"}],
                  "SchemeTerritory": "EU",
                  "ListIssueDateTime": "2026-12-01T00:00:00Z",
                  "NextUpdate": null
                }
              }
            }
            """.trimIndent()
        val parsed = LoTEJson.parse(json)
        assertNull(parsed.listAndSchemeInformation.nextUpdate)
        assertEquals(7, parsed.listAndSchemeInformation.sequenceNumber)
    }

    @Test
    fun testFinalLoTEXmlRoundTripWithoutNextUpdate() {
        val lote =
            LoTE(
                listAndSchemeInformation =
                    ListAndSchemeInformation(
                        versionIdentifier = 1,
                        sequenceNumber = 9,
                        type = LoTEType.EU_WRPAC_PROVIDERS,
                        schemeOperatorName = listOf(MultiLangString("en", "EC")),
                        schemeTerritory = "EU",
                        listIssueDateTime = Instant.parse("2026-12-01T00:00:00Z"),
                        nextUpdate = null,
                    ),
            )
        val xml = LoTEXml.encode(lote)
        val parsed = LoTEXml.parse(xml)
        assertNull(parsed.listAndSchemeInformation.nextUpdate)
    }

    @Test
    fun testLoLoTESubStatusMapping() {
        assertEquals(
            LoTEProcessSubStatus.LOLOTE_SIGNER_NOT_AUTHENTICATED,
            LoTEProcessSubStatus.LOTE_SIGNER_NOT_AUTHENTICATED.toLoLoTESubStatus(),
        )
        assertEquals(
            LoTEProcessSubStatus.LOLOTE_EXPIRED,
            LoTEProcessSubStatus.LOTE_EXPIRED.toLoLoTESubStatus(),
        )
        assertEquals(
            LoTEProcessSubStatus.LOLOTE_NOT_YET_VALID,
            LoTEProcessSubStatus.LOTE_NOT_YET_VALID.toLoLoTESubStatus(),
        )
        assertEquals(
            LoTEProcessSubStatus.TRY_LATER,
            LoTEProcessSubStatus.TRY_LATER.toLoLoTESubStatus(),
        )
        assertTrue(LoTEProcessSubStatus.WARNING_STATUS_CONFLICT.isWarningOrInfo())
        assertTrue(LoTEProcessSubStatus.WARNING_TE_SERVICE_DUPLICATION.isWarningOrInfo())
        assertTrue(LoTEProcessSubStatus.INFO_TE_SERVICE_DUPLICATION.isWarningOrInfo())
        assertFalse(LoTEProcessSubStatus.STATUS_CONFLICT.isWarningOrInfo())
    }

    @Test
    fun testEudiWalletAnnexCConstraintPresets() {
        val pid = EudiWalletLoTEProfileConstraints.pidProviders("https://ec.example/pid.jws")
        assertEquals(LoTEType.EU_PID_PROVIDERS, pid.loTEType)
        assertEquals("EU", pid.schemeTerritory)
        assertEquals(LoTEMimeType.JOSE, pid.loTEMimeType)
        assertFalse(pid.pivotEnabled)
        assertFalse(pid.statusStartingTimePresent)
        assertTrue(pid.isStatusCoherentFor(LoTEServiceType.PID_ISSUANCE))
        assertEquals(2, pid.sdiMatching.size)

        val wallet = EudiWalletLoTEProfileConstraints.walletProviders()
        assertEquals(LoTEType.EU_WALLET_PROVIDERS, wallet.loTEType)
        val wrprc = EudiWalletLoTEProfileConstraints.wrprcProviders()
        assertEquals(LoTEType.EU_WRPRC_PROVIDERS, wrprc.loTEType)
        val wrpac = EudiWalletLoTEProfileConstraints.wrpacProviders()
        assertEquals(LoTEType.EU_WRPAC_PROVIDERS, wrpac.loTEType)

        val custom =
            pid.copy(
                statusCoherenceOnSti = listOf(StatusCoherenceRule(LoTEServiceType.PID_ISSUANCE, coherent = false)),
            )
        assertFalse(custom.isStatusCoherentFor(LoTEServiceType.PID_ISSUANCE))
        assertTrue(custom.isStatusCoherentFor(LoTEServiceType.PID_REVOCATION))

        val encoded = Json.encodeToString(pid)
        val decoded = Json.decodeFromString<LoTEProfileConstraints>(encoded)
        assertEquals(pid, decoded)
    }

    @Test
    fun testAnnexAAndAnnexCEnumSerialization() {
        assertEquals(
            "http://uri.etsi.org/19605/StatusDetn/ImplicitStatus/Applicable",
            LoTEStatusDeterminationUri.IMPLICIT_STATUS_APPLICABLE,
        )
        assertEquals(
            "http://uri.etsi.org/19605/StatusDetn/ImplicitStatus/NotApplicable",
            LoTEStatusDeterminationUri.IMPLICIT_STATUS_NOT_APPLICABLE,
        )
        assertEquals("\"PID_Provider\"", Json.encodeToString(PidProviderResult.PID_PROVIDER))
        assertEquals("\"Not_Wallet_Provider\"", Json.encodeToString(WalletProviderResult.NOT_WALLET_PROVIDER))
        assertEquals("\"WRPRC_Provider\"", Json.encodeToString(WrprcProviderResult.WRPRC_PROVIDER))
        assertEquals("\"WRPAC_Provider\"", Json.encodeToString(WrpacProviderResult.WRPAC_PROVIDER))
        assertEquals("\"PROCESS_PASSED\"", Json.encodeToString(LoTEProcessStatus.PROCESS_PASSED))
        assertEquals("\"CONFIRMED_IN_SCOPE\"", Json.encodeToString(LoTEScopeResult.CONFIRMED_IN_SCOPE))
    }
}
