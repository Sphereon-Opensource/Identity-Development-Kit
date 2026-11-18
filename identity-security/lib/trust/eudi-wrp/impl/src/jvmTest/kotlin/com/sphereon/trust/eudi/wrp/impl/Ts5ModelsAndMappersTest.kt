/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.trust.eudi.wrp.WrpClaimPaths
import com.sphereon.trust.eudi.wrp.WrpJson
import com.sphereon.trust.eudi.wrp.WrpLocalizedValue
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.registry.IntendedUse
import com.sphereon.trust.eudi.wrp.registry.SignedIntendedUseCheckResult
import com.sphereon.trust.eudi.wrp.registry.SignedWrp
import com.sphereon.trust.eudi.wrp.registry.SignedWrpArray
import com.sphereon.trust.eudi.wrp.registry.WalletRelyingParty
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** TS5 1.6.1 JSON round trips (member names and examples from ts5-openapi31-registrar-api.yml) and WRPRC mapping. */
class Ts5ModelsAndMappersTest {
    private val wrpJson =
        """
        {
          "country": "FI",
          "email": ["support@example.com"],
          "identifier": [
            {"identifier": "FIFPRO.1234567-8", "type": "http://data.europa.eu/eudi/id/EUID"},
            {"identifier": "NTRFI-1234567-8", "type": "http://data.europa.eu/eudi/id/LEI"}
          ],
          "infoURI": ["https://example.com/info"],
          "legalPerson": {
            "establishedByLaw": [{"legislativeIdentifier": "FI-LAW-1", "legalBasis": ["Companies Act"]}],
            "legalName": ["Example Oy"]
          },
          "phone": ["+358401234567"],
          "postalAddress": ["Street 1, 00100 Helsinki"],
          "policy": [{"policyURI": "https://example.com/policy", "type": "http://example.com/policy-type"}],
          "providerType": "WalletRelyingParty",
          "x5c": ["MIIB"],
          "isPSB": false,
          "supervisoryAuthority": {
            "country": "FI", "email": ["dpa@example.fi"], "formURI": ["https://dpa.example.fi/form"],
            "name": "Data Protection Ombudsman", "phone": ["+358295666700"]
          },
          "tradeName": "Example",
          "registryURI": "https://registrar.example.fi",
          "createdAt": "2026-01-01",
          "services": [
            {
              "serviceTradeName": "Example Age Check",
              "serviceIdentifier": "age-check",
              "supportURI": "https://example.com/support",
              "email": "support@example.com",
              "phone": "+358401234567",
              "srvDescription": [{"lang": "en", "content": "Checks age"}],
              "intendedUses": [
                {
                  "purpose": [{"lang": "en", "content": "Age verification"}],
                  "privacyPolicy": [{"policyURI": "https://example.com/privacy", "type": "privacy"}],
                  "intendedUseIdentifier": "iu-1",
                  "createdAt": "2026-01-01",
                  "credentials": [
                    {"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]}, "claims": [{"path": ["age_equal_or_over", "18"]}]},
                    {"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}, {"path": ["nationalities", null]}, {"path": ["list", 0]}]}
                  ]
                }
              ],
              "entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
              "subEntitlements": [],
              "providesAttestations": [
                {"format": "dc+sd-jwt", "type": "https://example.com/attestation/1", "trustedAuthorities": [{"frameworkType": "etsi_tl", "value": "https://lote.example/list.json", "isLOTE": true}]}
              ],
              "issuerPolicies": [],
              "usesIntermediaries": [{"identifier": "LEIXG-INT", "serviceIdentifier": "proxy", "registryURI": "https://registrar.example.de"}],
              "isIntermediary": false,
              "servedWRPServices": [],
              "status": "active",
              "createdAt": "2026-01-01"
            }
          ]
        }
        """.trimIndent()

    @Test
    fun walletRelyingPartyRoundTripsEveryMember() {
        val original = WrpJson.parseToJsonElement(wrpJson)
        val model = WrpJson.decodeFromJsonElement(WalletRelyingParty.serializer(), original)
        assertEquals("Example Oy", model.legalPerson?.legalName?.single())
        assertEquals("iu-1", model.services?.single()?.intendedUses?.single()?.intendedUseIdentifier)
        assertEquals("FIFPRO.1234567-8", model.legalEntity.identifier?.first()?.identifier)
        assertEquals(original, WrpJson.encodeToJsonElement(WalletRelyingParty.serializer(), model))
    }

    @Test
    fun signedEnvelopesRoundTrip() {
        val single = WrpJson.parseToJsonElement("""{"iss":"https://registrar.example.fi","iat":1767225600,"data":$wrpJson}""")
        assertEquals(single, WrpJson.encodeToJsonElement(SignedWrp.serializer(), WrpJson.decodeFromJsonElement(SignedWrp.serializer(), single)))
        val list = WrpJson.parseToJsonElement("""{"iss":"r","iat":1,"data":[$wrpJson],"pagination":{"next_cursor":"c2","has_next_page":true}}""")
        val decoded = WrpJson.decodeFromJsonElement(SignedWrpArray.serializer(), list)
        assertEquals("c2", decoded.pagination?.nextCursor)
        assertEquals(list, WrpJson.encodeToJsonElement(SignedWrpArray.serializer(), decoded))
        val check = WrpJson.parseToJsonElement("""{"iss":"r","iat":1,"data":{"isRegistered":true,"details":"match"}}""")
        assertEquals(check, WrpJson.encodeToJsonElement(SignedIntendedUseCheckResult.serializer(), WrpJson.decodeFromJsonElement(SignedIntendedUseCheckResult.serializer(), check)))
    }

    @Test
    fun unknownMembersAreIgnored() {
        val model = WrpJson.decodeFromJsonElement(WalletRelyingParty.serializer(), WrpJson.parseToJsonElement("""{"tradeName":"X","futureMember":{"a":1}}"""))
        assertEquals("X", model.tradeName)
    }

    @Test
    fun registrationCertificateMapsToIntendedUseAndBack() {
        val mappers = DefaultWrpMappers()
        val certificate = WrpRegistrationCertificate.fromJsonObject(WrpJson.parseToJsonElement(ANNEX_C_PAYLOAD_JSON).jsonObject).copy(intendedUseId = "iu-7")
        val intendedUse = mappers.toIntendedUse(certificate)
        assertEquals("iu-7", intendedUse.intendedUseIdentifier)
        assertEquals("Required for checking the minimum age", intendedUse.purpose?.first()?.content)
        assertEquals("https://example.com/privacy-policy", intendedUse.privacyPolicy?.single()?.policyURI)
        assertEquals(listOf("urn:eudi:pid:de:1"), intendedUse.credentials?.first()?.meta?.vctValues)
        assertEquals(listOf(WrpClaimPaths.of("age_equal_or_over", "18")), intendedUse.credentials?.first()?.claims?.map { it.path })

        val back = mappers.applyIntendedUse(WrpRegistrationCertificate(sub = "LEIXG-1"), intendedUse)
        assertEquals(certificate.credentials, back.credentials)
        assertEquals(certificate.purpose, back.purpose)
        assertEquals("iu-7", back.intendedUseId)
        assertEquals("https://example.com/privacy-policy", back.privacyPolicy)
        assertEquals("LEIXG-1", back.sub)

        val registered = mappers.registeredCredentials(intendedUse)
        assertEquals(2, registered.size)
        assertEquals("eu.europa.ec.eudi.pid.1", registered[1].doctype)
    }

    @Test
    fun registrationCertificateMapsToServiceView() {
        val mappers = DefaultWrpMappers()
        val certificate =
            WrpRegistrationCertificate
                .fromJsonObject(WrpJson.parseToJsonElement(ANNEX_C_PAYLOAD_JSON).jsonObject)
                .copy(
                    serviceId = "age-check",
                    serviceName = "Age Check",
                    entitlements = listOf("https://uri.etsi.org/19475/Entitlement/Service_Provider", "https://uri.etsi.org/19475/SubEntitlement/psp/psp-ai"),
                )
        val service = mappers.toService(certificate)
        assertEquals("age-check", service.serviceIdentifier)
        assertEquals("Age Check", service.serviceTradeName)
        assertEquals("https://example.com/support", service.supportURI)
        assertEquals(listOf("https://uri.etsi.org/19475/Entitlement/Service_Provider"), service.entitlements)
        assertEquals(listOf("https://uri.etsi.org/19475/SubEntitlement/psp/psp-ai"), service.subEntitlements)
        assertEquals("Awesome Service by Example Company", service.srvDescription?.first()?.content)
        assertEquals("https://example.com/attestations/age_over_18", service.providesAttestations?.single()?.type)
        assertEquals(1, service.intendedUses?.size)

        val issuerOnly = mappers.toService(WrpRegistrationCertificate(name = "Issuer", srvDescription = listOf(WrpLocalizedValue("en", "x"))))
        assertNull(issuerOnly.intendedUses)
        assertEquals("Issuer", issuerOnly.serviceTradeName)
        assertTrue(mappers.registeredCredentials(IntendedUse()).isEmpty())
    }
}
