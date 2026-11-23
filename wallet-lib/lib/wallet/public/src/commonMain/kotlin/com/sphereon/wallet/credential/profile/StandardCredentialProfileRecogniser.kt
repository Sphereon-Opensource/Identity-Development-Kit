/*
 * Copyright 2026 Sphereon International B.V.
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
 */

package com.sphereon.wallet.credential.profile

import com.sphereon.wallet.credential.ProfileValidationLevel
import com.sphereon.wallet.credential.RecognisedCredentialProfile
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Recognises the public education credential profiles from the credential document alone:
 *
 *  - Open Badges 3.0.3 (profile id [OB3_ID]) for documents typed `OpenBadgeCredential`.
 *    Recognition is structural only. No schema, proof/controller, status, validity-time, refresh-service or endorsement
 *    validation is applied, so it never claims [ProfileValidationLevel.FULL].
 *  - European Learning Model, European Digital Credential application profile 3.3 (profile id
 *    [ELM_EDC_ID]) for documents typed `EuropeanDigitalCredential`. No SHACL processor is
 *    available here, so these documents are recognised structurally and the note
 *    [SHACL_NOT_APPLIED_NOTE] says so.
 *
 * Any other document is [CredentialProfileRecognition.NotApplicable]. Nothing is fetched.
 */
class StandardCredentialProfileRecogniser : CredentialProfileRecogniser {
    override fun recognise(
        document: JsonObject,
        securing: CredentialSecuringMechanism,
    ): CredentialProfileRecognition {
        val types = stringList(document["type"])
        return when {
            OB3_TYPE in types -> recogniseOpenBadge(document, securing)
            ELM_EDC_TYPE in types -> recogniseEuropeanDigitalCredential(document, securing)
            else -> CredentialProfileRecognition.NotApplicable
        }
    }

    override fun recognise(
        document: JsonObject,
        securing: CredentialSecuringMechanism,
        authenticatedProofs: List<AuthenticatedCredentialProof>,
    ): CredentialProfileRecognition {
        val recognition = recognise(document, securing)
        if (securing != CredentialSecuringMechanism.DATA_INTEGRITY || authenticatedProofs.isEmpty()) return recognition
        val recognised = recognition as? CredentialProfileRecognition.Recognised ?: return recognition
        val profile = recognised.profile
        if (profile.id != OB3_ID || OB3_CONTROLLER_AUTHENTICATION_NOT_APPLIED_NOTE !in profile.notes) return recognition

        val issuer = issuerIdentifier(document["issuer"]) ?: return recognition
        val rawProofs = when (val proof = document["proof"]) {
            is JsonObject -> listOf(proof)
            is JsonArray -> proof.map { it as? JsonObject ?: return recognition }
            else -> return recognition
        }
        if (rawProofs.isEmpty() || rawProofs.size != authenticatedProofs.size) return recognition
        val evidenceMatches = rawProofs.zip(authenticatedProofs).all { (proof, verified) ->
            proof["verificationMethod"].stringValue() == verified.verificationMethod &&
                proof["proofPurpose"].stringValue() == verified.proofPurpose &&
                verified.proofPurpose == "assertionMethod" &&
                verified.authenticatedController == issuer
        }
        if (!evidenceMatches) return recognition

        return CredentialProfileRecognition.Recognised(
            profile.copy(
                // Profile validation remains structural; this only records the authenticated
                // controller/purpose check that the receiver has independently completed.
                notes = profile.notes.filterNot { it == OB3_CONTROLLER_AUTHENTICATION_NOT_APPLIED_NOTE } +
                    OB3_CONTROLLER_AUTHENTICATION_VERIFIED_NOTE,
            ),
        )
    }

    private fun recogniseOpenBadge(
        document: JsonObject,
        securing: CredentialSecuringMechanism,
    ): CredentialProfileRecognition {
        fun reject(rule: String, reason: String) = CredentialProfileRecognition.Rejected(OB3_ID, OB3_VERSION, rule, reason)

        // OB 3.0.3 fixes the first two @context entries; further contexts, such as the OB extensions context that defines the
        // 1EdTech credentialSchema type, may follow.
        if (!hasLeadingContexts(document, OB3_CONTEXTS)) {
            return reject(
                OB3_RULE_CONTEXT,
                "Open Badges 3.0.3 credentials must declare @context starting with ${OB3_CONTEXTS.joinToString(", ")} in that order",
            )
        }
        val subject = document["credentialSubject"] as? JsonObject
        if (subject?.get("achievement") !is JsonObject) {
            return reject(OB3_RULE_ACHIEVEMENT, "Open Badges 3.0.3 credentials must have a credentialSubject.achievement object")
        }
        if (securing == CredentialSecuringMechanism.DATA_INTEGRITY) {
            if (issuerIdentifier(document["issuer"]) == null) {
                return reject(OB3_RULE_ISSUER_PROOF_CONTROLLER, "Open Badges 3.0.3 credentials must name an issuer")
            }
            val proofs =
                when (val proof = document["proof"]) {
                    is JsonObject -> listOf(proof)
                    is JsonArray -> proof.map { it as? JsonObject }
                    else -> emptyList()
                }
            if (proofs.isEmpty()) {
                return reject(OB3_RULE_ISSUER_PROOF_CONTROLLER, "Open Badges 3.0.3 Data Integrity credentials must carry a proof")
            }
            for (proof in proofs) {
                if (proof == null || !hasVerificationMethodReference(proof["verificationMethod"])) {
                    return reject(
                        OB3_RULE_ISSUER_PROOF_CONTROLLER,
                        "Open Badges 3.0.3 Data Integrity proofs must identify a verificationMethod",
                    )
                }
            }
        }
        return CredentialProfileRecognition.Recognised(
            RecognisedCredentialProfile(
                id = OB3_ID,
                version = OB3_VERSION,
                validation = ProfileValidationLevel.STRUCTURAL,
                notes = ob3StructuralNotes(securing),
            ),
        )
    }

    private fun recogniseEuropeanDigitalCredential(
        document: JsonObject,
        securing: CredentialSecuringMechanism,
    ): CredentialProfileRecognition {
        fun reject(rule: String, reason: String) = CredentialProfileRecognition.Rejected(ELM_EDC_ID, ELM_EDC_VERSION, rule, reason)

        // The profile contexts do not define the Data Integrity proof vocabulary, so a credential that embeds such a
        // proof may name the Data Integrity context after them. No other securing mechanism adds a context.
        val contextsAccepted =
            hasExactContexts(document, ELM_EDC_CONTEXTS) ||
                (securing == CredentialSecuringMechanism.DATA_INTEGRITY &&
                    hasExactContexts(document, ELM_EDC_CONTEXTS + DATA_INTEGRITY_CONTEXT))
        if (!contextsAccepted) {
            return reject(
                ELM_RULE_CONTEXT,
                "European Digital Credentials must declare @context exactly as ${ELM_EDC_CONTEXTS.joinToString(", ")} in that order; " +
                    "only an embedded Data Integrity proof may add $DATA_INTEGRITY_CONTEXT after them",
            )
        }
        val schemas =
            when (val schema = document["credentialSchema"]) {
                is JsonObject -> listOf(schema)
                is JsonArray -> schema.mapNotNull { it as? JsonObject }
                else -> emptyList()
            }
        // The EDC application profile shapes the credential declares, exactly as declared and in order.
        val declaredEdcSchemas =
            schemas
                .filter { entry -> ELM_EDC_SCHEMA_TYPE in stringList(entry["type"]) }
                .mapNotNull { entry -> entry["id"].stringValue()?.takeIf { it in ELM_EDC_SCHEMA_IDS } }
                .distinct()
        if (declaredEdcSchemas.isEmpty()) {
            return reject(
                ELM_RULE_CREDENTIAL_SCHEMA,
                "European Digital Credentials must declare credentialSchema ${ELM_EDC_SCHEMA_IDS.joinToString(" or ")} of type $ELM_EDC_SCHEMA_TYPE",
            )
        }
        val subjectPresent =
            when (val subject = document["credentialSubject"]) {
                is JsonObject -> true
                is JsonArray -> subject.isNotEmpty() && subject.all { it is JsonObject }
                else -> false
            }
        if (!subjectPresent) {
            return reject(ELM_RULE_CREDENTIAL_SUBJECT, "European Digital Credentials must have a credentialSubject")
        }
        return CredentialProfileRecognition.Recognised(
            RecognisedCredentialProfile(
                id = ELM_EDC_ID,
                version = ELM_EDC_VERSION,
                validation = ProfileValidationLevel.STRUCTURAL,
                // Names each declared shape, so an accredited credential is never recorded as a generic one.
                notes = declaredEdcSchemas.map { schemaId -> shaclNotAppliedNote(schemaId) },
            ),
        )
    }

    private fun hasExactContexts(
        document: JsonObject,
        expected: List<String>,
    ): Boolean {
        val contexts = document["@context"] as? JsonArray ?: return false
        if (contexts.size != expected.size) return false
        return contexts.zip(expected).all { (actual, wanted) ->
            actual is JsonPrimitive && actual.isString && actual.content == wanted
        }
    }

    private fun hasLeadingContexts(
        document: JsonObject,
        expected: List<String>,
    ): Boolean {
        val contexts = document["@context"] as? JsonArray ?: return false
        if (contexts.size < expected.size) return false
        return contexts.zip(expected).all { (actual, wanted) ->
            actual is JsonPrimitive && actual.isString && actual.content == wanted
        }
    }

    private fun hasVerificationMethodReference(element: JsonElement?): Boolean =
        when (element) {
            is JsonPrimitive -> element.stringValue() != null
            is JsonObject -> element["id"].stringValue() != null
            else -> false
        }

    private fun ob3StructuralNotes(securing: CredentialSecuringMechanism): List<String> = buildList {
        add(OB3_SCHEMA_VALIDATION_NOT_APPLIED_NOTE)
        add(OB3_STATUS_VALIDATION_NOT_APPLIED_NOTE)
        add(OB3_VALIDITY_TIME_VALIDATION_NOT_APPLIED_NOTE)
        add(OB3_REFRESH_SERVICE_VALIDATION_NOT_APPLIED_NOTE)
        add(OB3_ENDORSEMENT_VALIDATION_NOT_APPLIED_NOTE)
        if (securing == CredentialSecuringMechanism.DATA_INTEGRITY) add(OB3_CONTROLLER_AUTHENTICATION_NOT_APPLIED_NOTE)
    }

    private fun issuerIdentifier(element: JsonElement?): String? =
        when (element) {
            is JsonPrimitive -> element.stringValue()
            is JsonObject -> element["id"].stringValue()
            else -> null
        }

    private fun JsonElement?.stringValue(): String? =
        (this as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }

    private fun stringList(element: JsonElement?): List<String> =
        when (element) {
            is JsonArray -> element.mapNotNull { it.stringValue() }
            is JsonPrimitive -> listOfNotNull(element.stringValue())
            else -> emptyList()
        }

    companion object {
        const val OB3_ID = "ob3"
        const val OB3_VERSION = "3.0.3"
        const val OB3_TYPE = "OpenBadgeCredential"
        val OB3_CONTEXTS: List<String> =
            listOf(
                "https://www.w3.org/ns/credentials/v2",
                "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json",
            )
        const val OB3_RULE_CONTEXT = "ob3.context"
        const val OB3_RULE_ACHIEVEMENT = "ob3.achievement"
        const val OB3_RULE_ISSUER_PROOF_CONTROLLER = "ob3.issuer_proof_controller"
        private const val OB3_SCHEMA_VALIDATION_NOT_APPLIED_NOTE = "Open Badges 3.0.3 schema validation not applied"
        private const val OB3_STATUS_VALIDATION_NOT_APPLIED_NOTE = "Credential status validation not applied"
        private const val OB3_VALIDITY_TIME_VALIDATION_NOT_APPLIED_NOTE = "Credential validity-time validation not applied"
        private const val OB3_REFRESH_SERVICE_VALIDATION_NOT_APPLIED_NOTE = "RefreshService validation not applied"
        private const val OB3_ENDORSEMENT_VALIDATION_NOT_APPLIED_NOTE = "Endorsement validation not applied"
        private const val OB3_CONTROLLER_AUTHENTICATION_NOT_APPLIED_NOTE = "Data Integrity issuer-controller authentication not applied"
        const val OB3_CONTROLLER_AUTHENTICATION_VERIFIED_NOTE = "Data Integrity issuer-controller authentication verified"

        const val ELM_EDC_ID = "elm-edc"
        const val ELM_EDC_VERSION = "3.3"
        const val ELM_EDC_TYPE = "EuropeanDigitalCredential"
        val ELM_EDC_CONTEXTS: List<String> =
            listOf(
                "https://www.w3.org/2018/credentials/v1",
                "http://data.europa.eu/snb/model/context/edc-ap",
            )

        /** Defines the Data Integrity proof terms for a VCDM 1.1 credential, whose base context does not. */
        const val DATA_INTEGRITY_CONTEXT = "https://w3id.org/security/data-integrity/v2"
        const val ELM_EDC_SCHEMA_ID = "http://data.europa.eu/snb/model/ap/edc-generic-full"

        /** EDC application profile for accredited credentials (for example degrees from an accredited institution). */
        const val ELM_EDC_ACCREDITED_SCHEMA_ID = "http://data.europa.eu/snb/model/ap/edc-accredited"

        /** The EDC application profile shapes this recogniser accepts; any other schema is refused. */
        val ELM_EDC_SCHEMA_IDS: List<String> = listOf(ELM_EDC_SCHEMA_ID, ELM_EDC_ACCREDITED_SCHEMA_ID)
        const val ELM_EDC_SCHEMA_TYPE = "ShaclValidator2017"
        const val ELM_RULE_CONTEXT = "elm.context"
        const val ELM_RULE_CREDENTIAL_SCHEMA = "elm.credential_schema"
        const val ELM_RULE_CREDENTIAL_SUBJECT = "elm.credential_subject"
        const val SHACL_NOT_APPLIED_NOTE = "SHACL validation not applied"

        /** The note recorded for a declared shape whose SHACL validation was not applied. */
        fun shaclNotAppliedNote(schemaId: String): String = "$SHACL_NOT_APPLIED_NOTE: $schemaId"
    }
}
