/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.trust.eudi.wrp.WrpAccessCertificate
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateProfileSpec
import com.sphereon.trust.eudi.wrp.WrpEvaluationStatus
import com.sphereon.trust.eudi.wrp.WrpJson
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpSignerTrustEvaluator
import com.sphereon.trust.eudi.wrp.WrpSignerTrustResult
import com.sphereon.trust.eudi.wrp.WrpStatusListReference
import com.sphereon.trust.eudi.wrp.WrpStatusResolver
import com.sphereon.trust.eudi.wrp.WrpStatusResult
import com.sphereon.trust.eudi.wrp.WrpSubjectKind
import com.sphereon.trust.eudi.wrp.WrpVerificationContext
import com.sphereon.trust.eudi.wrp.impl.der.Der
import kotlin.time.Clock

/** The decoded WRPRC example of ETSI TS 119 475 Annex C (with a Unicode-correct German purpose). */
val ANNEX_C_PAYLOAD_JSON =
    """
    {
      "name": "Example Company",
      "sub_ln": "Example Company GmbH",
      "sub": "LEIXG-529900T8BM49AURSDO55",
      "country": "DE",
      "registry_uri": "https://registrar.com",
      "srv_description": [[
        {"lang": "en-US", "value": "Awesome Service by Example Company"},
        {"lang": "de-DE", "value": "Super Dienst von Example Company"}
      ]],
      "entitlements": ["https://uri.etsi.org/19475/Entitlement/Non_Q_EAA_Provider"],
      "privacy_policy": "https://example.com/privacy-policy",
      "info_uri": "https://example.com/info",
      "support_uri": "https://example.com/support",
      "supervisory_authority": {"email": "supervisory@dpa.com", "phone": "+49 123 4567890", "uri": "https://dpa.com/supervisory-authority"},
      "policy_id": ["0.4.0.19475.3.1"],
      "certificate_policy": "https://registrar.com/certificate-policy",
      "iat": 1683000000,
      "status": {"status_list": {"idx": 0, "uri": "https://example.com/statuslists/1"}},
      "purpose": [
        {"lang": "en-US", "value": "Required for checking the minimum age"},
        {"lang": "de-DE", "value": "Benötigt für die Überprüfung des Mindestalters"}
      ],
      "credentials": [
        {"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:de:1"]}, "claim": [{"path": ["age_equal_or_over", "18"]}]},
        {"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claim": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}]}
      ],
      "provides_attestations": [
        {"format": "dc+sd-jwt", "meta": {"vct_values": ["https://example.com/attestations/age_over_18"]}}
      ],
      "intermediary": {"sub": "LEIXG-INTERMEDIARY-1234567890", "name": "Intermediary Services Ltd."}
    }
    """.trimIndent()

class PassingTrust : WrpSignerTrustEvaluator {
    var seen: List<Certificate> = emptyList()

    override suspend fun evaluate(
        chain: List<Certificate>,
        context: WrpVerificationContext,
    ): WrpSignerTrustResult {
        seen = chain
        return WrpSignerTrustResult(WrpEvaluationStatus.PASSED, anchor = "test-wrprc-anchor")
    }
}

class FixedStatus(
    private val status: WrpEvaluationStatus,
    private val value: Int? = 0,
) : WrpStatusResolver {
    override suspend fun resolve(
        status: WrpStatusListReference,
        context: WrpVerificationContext,
    ): WrpStatusResult = WrpStatusResult(this.status, value)
}

/** A WRPRC provider (signer) with its chain and an access certificate for the relying party. */
class WrpTestWorld private constructor(
    val providerKey: TestKey,
    val providerChain: List<Certificate>,
    val accessCertificate: WrpAccessCertificate,
    val intermediaryAccessCertificate: WrpAccessCertificate,
) {
    val codec = DefaultWrpRegistrationCertificateCodec()

    /** A conforming payload for the relying party of [accessCertificate], issued now, valid six months. */
    fun payload(): WrpRegistrationCertificate {
        val now = Clock.System.now().epochSeconds
        return WrpRegistrationCertificate.fromJsonObject(WrpJson.parseToJsonElement(ANNEX_C_PAYLOAD_JSON) as kotlinx.serialization.json.JsonObject)
            .copy(
                sub = accessCertificate.identifier!!.raw,
                iat = now,
                exp = now + 180L * 24 * 3600,
                intermediary = null,
                serviceId = accessCertificate.serviceIdentifier,
                entitlements = listOf("https://uri.etsi.org/19475/Entitlement/Service_Provider"),
            )
    }

    suspend fun sign(
        payload: WrpRegistrationCertificate,
        format: WrpRegistrationCertificateFormat = WrpRegistrationCertificateFormat.JWT,
        key: TestKey = providerKey,
        chain: List<Certificate> = providerChain,
    ): WrpSerializedRegistrationCertificate {
        val input = codec.prepare(payload, "ES256", chain, format).getOrThrow()
        return codec.assemble(input, key.signRaw(input.toBeSigned)).getOrThrow()
    }

    companion object {
        private val parser = DefaultWrpAccessCertificateParser()
        private val profile = DefaultWrpAccessCertificateProfile()

        suspend fun create(): WrpTestWorld {
            val caKey = TestPki.newKey()
            val ca = TestPki.ca(caKey, "Test WRPRC Provider CA")
            val providerKey = TestPki.newKey()
            val provider =
                TestPki.certificate(
                    subjectName = TestPki.cn("Test WRPRC Provider"),
                    issuerName = TestPki.cn("Test WRPRC Provider CA"),
                    subjectSpki = providerKey.spkiDer(),
                    signer = caKey,
                    extensions = listOf(X509CertificateExtensionSpec(WrpOids.EXT_KEY_USAGE, true, Der.namedBits(0))),
                )
            return WrpTestWorld(providerKey, listOf(provider, ca), accessCertificate("LEIXG-529900T8BM49AURSDO55", "age-check"), accessCertificate("LEIXG-INTERMEDIARY-1234567890", null))
        }

        suspend fun accessCertificate(
            identifier: String,
            service: String?,
        ): WrpAccessCertificate {
            val spec =
                WrpAccessCertificateProfileSpec(
                    subjectKind = WrpSubjectKind.LEGAL_PERSON,
                    identifier = identifier,
                    commonName = "Example Company",
                    country = "DE",
                    organizationName = "Example Company GmbH",
                    organizationalUnits = listOfNotNull(service),
                    uris = listOf("https://example.com/support"),
                    cpsUri = "https://ca.example/cps",
                )
            val caKey = TestPki.newKey()
            val leafKey = TestPki.newKey()
            val cert =
                TestPki.certificate(
                    subjectName = profile.subjectDer(spec).getOrThrow(),
                    issuerName = TestPki.cn("Test Access CA"),
                    subjectSpki = leafKey.spkiDer(),
                    signer = caKey,
                    extensions = profile.extensions(spec).getOrThrow(),
                )
            return parser.parse(cert).getOrThrow()
        }
    }
}
