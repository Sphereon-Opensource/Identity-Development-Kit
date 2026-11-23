package com.sphereon.wallet.credential.profile

import com.sphereon.wallet.credential.ProfileValidationLevel
import com.sphereon.wallet.credential.RecognisedCredentialProfile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlinx.serialization.json.jsonPrimitive

private const val OB3_ISSUER = "did:web:badges.example.edu"
private const val OB3_CONTROLLER_VERIFICATION_NOTE = "Data Integrity issuer-controller authentication not applied"
private val OB3_STRUCTURAL_NOTES = listOf(
    "Open Badges 3.0.3 schema validation not applied",
    "Credential status validation not applied",
    "Credential validity-time validation not applied",
    "RefreshService validation not applied",
    "Endorsement validation not applied",
)

/** Unsigned synthetic Open Badges 3.0.3 credential; the proof only names its verification method. */
private val OB3_CREDENTIAL =
    """
    {
      "@context": ["https://www.w3.org/ns/credentials/v2", "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"],
      "id": "urn:uuid:5b1a2c1e-0d7f-4a1e-9c39-1f5a3f0f6b11",
      "type": ["VerifiableCredential", "OpenBadgeCredential"],
      "issuer": {"id": "$OB3_ISSUER", "type": ["Profile"], "name": "Example University"},
      "validFrom": "2026-09-01T00:00:00Z",
      "name": "Data Literacy",
      "credentialSubject": {
        "type": ["AchievementSubject"],
        "id": "did:example:learner",
        "achievement": {
          "id": "https://badges.example.edu/achievements/data-literacy",
          "type": ["Achievement"],
          "name": "Data Literacy",
          "description": "Completed the data literacy course.",
          "criteria": {"narrative": "Pass the final assessment."}
        }
      },
      "proof": {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-rdfc-2022",
        "proofPurpose": "assertionMethod",
        "verificationMethod": "$OB3_ISSUER#key-1",
        "created": "2026-09-01T00:00:00Z"
      }
    }
    """.trimIndent()

/** Synthetic European Digital Credential following the EDC 3.3 application profile shape. */
private val ELM_CREDENTIAL =
    """
    {
      "@context": ["https://www.w3.org/2018/credentials/v1", "http://data.europa.eu/snb/model/context/edc-ap"],
      "id": "urn:credential:7d5d0b0e-3c54-4c63-9a8e-3c6f8c1f2a10",
      "type": ["VerifiableCredential", "EuropeanDigitalCredential"],
      "issuer": {"id": "did:web:edc.example.eu", "type": "Organisation", "legalName": {"en": "Example Institute"}},
      "issuanceDate": "2026-09-01T00:00:00Z",
      "credentialSchema": [
        {"id": "http://data.europa.eu/snb/model/ap/edc-generic-full", "type": "ShaclValidator2017"}
      ],
      "credentialSubject": {"id": "did:example:learner", "type": "Person", "fullName": {"en": "Alex Learner"}}
    }
    """.trimIndent()

private fun document(json: String): JsonObject = Json.parseToJsonElement(json).jsonObject

private fun JsonObject.with(key: String, value: String): JsonObject = JsonObject(this + (key to Json.parseToJsonElement(value)))

private fun JsonObject.without(key: String): JsonObject = JsonObject(this - key)

class StandardCredentialProfileRecogniserTest {
    private val recogniser = StandardCredentialProfileRecogniser()

    @Test
    fun openBadgeDocumentOnlyRecognitionIsStructuralWithoutVerifiedControllerEvidence() {
        val recognition = recogniser.recognise(document(OB3_CREDENTIAL), CredentialSecuringMechanism.DATA_INTEGRITY)

        assertEquals(
            CredentialProfileRecognition.Recognised(
                RecognisedCredentialProfile(
                    "ob3",
                    "3.0.3",
                    ProfileValidationLevel.STRUCTURAL,
                    notes = OB3_STRUCTURAL_NOTES + OB3_CONTROLLER_VERIFICATION_NOTE,
                ),
            ),
            recognition,
        )
    }

    @Test
    fun openBadgeContextualRecognitionRecordsOnlyExactAuthenticatedIssuerAssertionProofs() {
        val credential = document(OB3_CREDENTIAL)
        val method = credential.getValue("proof").jsonObject.getValue("verificationMethod").jsonPrimitive.content

        val verified = assertIs<CredentialProfileRecognition.Recognised>(
            recogniser.recognise(
                credential,
                CredentialSecuringMechanism.DATA_INTEGRITY,
                listOf(AuthenticatedCredentialProof(method, OB3_ISSUER, "assertionMethod")),
            ),
        )
        assertEquals(ProfileValidationLevel.STRUCTURAL, verified.profile.validation)
        assertEquals(OB3_STRUCTURAL_NOTES + "Data Integrity issuer-controller authentication verified", verified.profile.notes)

        val unrelatedController = assertIs<CredentialProfileRecognition.Recognised>(
            recogniser.recognise(
                credential,
                CredentialSecuringMechanism.DATA_INTEGRITY,
                listOf(AuthenticatedCredentialProof(method, "did:example:unrelated", "assertionMethod")),
            ),
        )
        assertEquals(OB3_STRUCTURAL_NOTES + OB3_CONTROLLER_VERIFICATION_NOTE, unrelatedController.profile.notes)
    }

    @Test
    fun openBadgeIssuerGivenAsStringIsRecognised() {
        val recognition =
            assertIs<CredentialProfileRecognition.Recognised>(
                recogniser.recognise(document(OB3_CREDENTIAL).with("issuer", "\"$OB3_ISSUER\""), CredentialSecuringMechanism.DATA_INTEGRITY),
            )

        assertEquals(ProfileValidationLevel.STRUCTURAL, recognition.profile.validation)
        assertEquals(OB3_STRUCTURAL_NOTES + OB3_CONTROLLER_VERIFICATION_NOTE, recognition.profile.notes)
    }

    @Test
    fun openBadgeWithTheExtensionsContextAfterTheRequiredContextsIsRecognised() {
        val extended =
            document(OB3_CREDENTIAL).with(
                "@context",
                """["https://www.w3.org/ns/credentials/v2", "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json", "https://purl.imsglobal.org/spec/ob/v3p0/extensions.json"]""",
            )

        val recognition = assertIs<CredentialProfileRecognition.Recognised>(recogniser.recognise(extended, CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals(ProfileValidationLevel.STRUCTURAL, recognition.profile.validation)
    }

    @Test
    fun openBadgeWithContextsInTheWrongOrderIsRejected() {
        val reordered =
            document(OB3_CREDENTIAL).with(
                "@context",
                """["https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json", "https://www.w3.org/ns/credentials/v2"]""",
            )

        val recognition = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(reordered, CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals("ob3", recognition.profileId)
        assertEquals("3.0.3", recognition.profileVersion)
        assertEquals(StandardCredentialProfileRecogniser.OB3_RULE_CONTEXT, recognition.rule)
    }

    @Test
    fun openBadgeWithAnOlderContextVersionIsRejected() {
        val olderContext =
            document(OB3_CREDENTIAL).with(
                "@context",
                """["https://www.w3.org/ns/credentials/v2", "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.2.json"]""",
            )

        val recognition = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(olderContext, CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals(StandardCredentialProfileRecogniser.OB3_RULE_CONTEXT, recognition.rule)
    }

    @Test
    fun openBadgeWithoutAchievementIsRejected() {
        val base = document(OB3_CREDENTIAL)
        val subject = (base["credentialSubject"] as JsonObject).without("achievement")

        val recognition =
            assertIs<CredentialProfileRecognition.Rejected>(
                recogniser.recognise(JsonObject(base + ("credentialSubject" to subject)), CredentialSecuringMechanism.DATA_INTEGRITY),
            )

        assertEquals(StandardCredentialProfileRecogniser.OB3_RULE_ACHIEVEMENT, recognition.rule)
    }

    @Test
    fun openBadgeDocumentOnlyRecognitionDoesNotInferTheVerificationMethodController() {
        val otherIssuer = document(OB3_CREDENTIAL).with("issuer", """{"id": "did:web:other.example.edu", "type": ["Profile"]}""")

        val recognition = assertIs<CredentialProfileRecognition.Recognised>(recogniser.recognise(otherIssuer, CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals(ProfileValidationLevel.STRUCTURAL, recognition.profile.validation)
        assertEquals(OB3_STRUCTURAL_NOTES + OB3_CONTROLLER_VERIFICATION_NOTE, recognition.profile.notes)
    }

    @Test
    fun openBadgeThumbprintReferenceIsStructuralWithoutVerifiedControllerEvidence() {
        val httpsIssuer = document(OB3_CREDENTIAL)
            .with("issuer", "\"https://issuer.example\"")
            .with("proof", """{"type":"DataIntegrityProof","cryptosuite":"eddsa-rdfc-2022","proofPurpose":"assertionMethod","verificationMethod":"urn:ietf:params:oauth:jwk-thumbprint:sha-256:abc"}""")

        val recognition = assertIs<CredentialProfileRecognition.Recognised>(
            recogniser.recognise(httpsIssuer, CredentialSecuringMechanism.DATA_INTEGRITY),
        )

        assertEquals(ProfileValidationLevel.STRUCTURAL, recognition.profile.validation)
        assertEquals(OB3_STRUCTURAL_NOTES + OB3_CONTROLLER_VERIFICATION_NOTE, recognition.profile.notes)
    }

    @Test
    fun openBadgeDataIntegrityCredentialWithoutProofIsRejected() {
        val recognition =
            assertIs<CredentialProfileRecognition.Rejected>(
                recogniser.recognise(document(OB3_CREDENTIAL).without("proof"), CredentialSecuringMechanism.DATA_INTEGRITY),
            )

        assertEquals(StandardCredentialProfileRecogniser.OB3_RULE_ISSUER_PROOF_CONTROLLER, recognition.rule)
    }

    @Test
    fun openBadgeInAJwtEnvelopeIsNotCheckedAgainstAnEmbeddedProof() {
        val recognition = recogniser.recognise(document(OB3_CREDENTIAL).without("proof"), CredentialSecuringMechanism.ENVELOPING_JWT)

        val recognised = assertIs<CredentialProfileRecognition.Recognised>(recognition)
        assertEquals(ProfileValidationLevel.STRUCTURAL, recognised.profile.validation)
        assertEquals(OB3_STRUCTURAL_NOTES, recognised.profile.notes)
    }

    @Test
    fun openBadgeDocumentNeverClaimsFullValidationForAnySecuringMechanism() {
        for (securing in CredentialSecuringMechanism.values()) {
            val recognised = assertIs<CredentialProfileRecognition.Recognised>(recogniser.recognise(document(OB3_CREDENTIAL), securing), securing.name)

            assertEquals(ProfileValidationLevel.STRUCTURAL, recognised.profile.validation, securing.name)
            val expectedNotes = if (securing == CredentialSecuringMechanism.DATA_INTEGRITY) {
                OB3_STRUCTURAL_NOTES + OB3_CONTROLLER_VERIFICATION_NOTE
            } else {
                OB3_STRUCTURAL_NOTES
            }
            assertEquals(expectedNotes, recognised.profile.notes, securing.name)
        }
    }

    @Test
    fun openBadgeDataIntegrityCredentialWithMalformedVerificationMethodIsRejected() {
        val malformedProof = document(OB3_CREDENTIAL).with(
            "proof",
            """{"type":"DataIntegrityProof","cryptosuite":"eddsa-rdfc-2022","proofPurpose":"assertionMethod","verificationMethod":{}}""",
        )

        val rejected = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(malformedProof, CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals(StandardCredentialProfileRecogniser.OB3_RULE_ISSUER_PROOF_CONTROLLER, rejected.rule)
    }

    @Test
    fun credentialWithoutAKnownProfileTypeIsNotApplicable() {
        val employee =
            document(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"https://issuer.example","credentialSubject":{"id":"did:example:holder"}}""",
            )

        assertEquals(CredentialProfileRecognition.NotApplicable, recogniser.recognise(employee, CredentialSecuringMechanism.DATA_INTEGRITY))
        assertEquals(CredentialProfileRecognition.NotApplicable, recogniser.recognise(employee, CredentialSecuringMechanism.ENVELOPING_JWT))
    }

    @Test
    fun europeanDigitalCredentialIsRecognisedStructurallyBecauseNoShaclProcessorIsApplied() {
        val recognition = recogniser.recognise(document(ELM_CREDENTIAL), CredentialSecuringMechanism.DATA_INTEGRITY)

        assertEquals(
            CredentialProfileRecognition.Recognised(
                RecognisedCredentialProfile(
                    id = "elm-edc",
                    version = "3.3",
                    validation = ProfileValidationLevel.STRUCTURAL,
                    notes = listOf("SHACL validation not applied: http://data.europa.eu/snb/model/ap/edc-generic-full"),
                ),
            ),
            recognition,
        )
    }

    @Test
    fun accreditedEuropeanDigitalCredentialIsRecognisedWithItsOwnShapeNamed() {
        val accredited =
            document(ELM_CREDENTIAL).with("credentialSchema", """[{"id": "http://data.europa.eu/snb/model/ap/edc-accredited", "type": "ShaclValidator2017"}]""")

        val recognised = assertIs<CredentialProfileRecognition.Recognised>(recogniser.recognise(accredited, CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals("elm-edc", recognised.profile.id)
        assertEquals("3.3", recognised.profile.version)
        assertEquals(ProfileValidationLevel.STRUCTURAL, recognised.profile.validation)
        assertEquals(listOf("SHACL validation not applied: http://data.europa.eu/snb/model/ap/edc-accredited"), recognised.profile.notes)
    }

    @Test
    fun europeanDigitalCredentialWithoutTheEdcSchemaEntryIsRejected() {
        val otherSchema =
            document(ELM_CREDENTIAL).with("credentialSchema", """[{"id": "http://data.europa.eu/snb/model/ap/other", "type": "ShaclValidator2017"}]""")

        val missing = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(document(ELM_CREDENTIAL).without("credentialSchema"), CredentialSecuringMechanism.DATA_INTEGRITY))
        val wrong = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(otherSchema, CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals("elm-edc", missing.profileId)
        assertEquals(StandardCredentialProfileRecogniser.ELM_RULE_CREDENTIAL_SCHEMA, missing.rule)
        assertEquals(StandardCredentialProfileRecogniser.ELM_RULE_CREDENTIAL_SCHEMA, wrong.rule)
    }

    @Test
    fun europeanDigitalCredentialWithWrongContextOrMissingSubjectIsRejected() {
        val wrongContext = document(ELM_CREDENTIAL).with("@context", """["https://www.w3.org/2018/credentials/v1"]""")

        val context = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(wrongContext, CredentialSecuringMechanism.DATA_INTEGRITY))
        val subject = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(document(ELM_CREDENTIAL).without("credentialSubject"), CredentialSecuringMechanism.DATA_INTEGRITY))

        assertEquals(StandardCredentialProfileRecogniser.ELM_RULE_CONTEXT, context.rule)
        assertEquals(StandardCredentialProfileRecogniser.ELM_RULE_CREDENTIAL_SUBJECT, subject.rule)
    }

    @Test
    fun europeanDigitalCredentialMayNameTheDataIntegrityContextOnlyWhenItEmbedsSuchAProof() {
        val edc = """"https://www.w3.org/2018/credentials/v1", "http://data.europa.eu/snb/model/context/edc-ap""""
        val dataIntegrity = """"https://w3id.org/security/data-integrity/v2""""
        val withProofContext = document(ELM_CREDENTIAL).with("@context", "[$edc, $dataIntegrity]")

        assertIs<CredentialProfileRecognition.Recognised>(recogniser.recognise(withProofContext, CredentialSecuringMechanism.DATA_INTEGRITY))
        for (securing in listOf(CredentialSecuringMechanism.JADES_SEAL, CredentialSecuringMechanism.ENVELOPING_JWT)) {
            val refused = assertIs<CredentialProfileRecognition.Rejected>(recogniser.recognise(withProofContext, securing))
            assertEquals(StandardCredentialProfileRecogniser.ELM_RULE_CONTEXT, refused.rule)
        }
        for (contexts in listOf("[$edc, \"https://example.org/other\"]", "[$edc, $dataIntegrity, \"https://example.org/other\"]", "[$dataIntegrity, $edc]")) {
            val refused = assertIs<CredentialProfileRecognition.Rejected>(
                recogniser.recognise(document(ELM_CREDENTIAL).with("@context", contexts), CredentialSecuringMechanism.DATA_INTEGRITY),
            )
            assertEquals(StandardCredentialProfileRecogniser.ELM_RULE_CONTEXT, refused.rule)
        }
    }
}
