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

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.openid.oid4vp.dcql.ClaimsPathPointer
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.dcql.w3cVcMeta
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Recognition scope after cryptographic verification, on synthetic Open Badges 3.0 and ELM (European Digital
 * Credential) documents shaped like the education profiles' output. The verification template pins a DCQL query whose
 * claims name the required outcomes, the accepted assessment results and the awarding organisation; a credential that
 * misses one, or holds a value outside it, is refused with the claim named. No personal data is used.
 */
class DcqlEducationClaimMatchingTest {
    private fun document(text: String): JsonObject = Json.parseToJsonElement(text) as JsonObject

    private fun path(vararg components: String?): ClaimsPathPointer =
        ClaimsPathPointer(components.map { if (it == null) JsonNull else JsonPrimitive(it) })

    private fun claim(
        id: String,
        path: ClaimsPathPointer,
        vararg values: String,
    ) = DcqlClaimQuery(path = path, id = id, values = values.map { JsonPrimitive(it) }.ifEmpty { null })

    private fun ldpQuery(
        type: String,
        claims: List<DcqlClaimQuery>,
    ) = DcqlCredentialQuery(
        id = "achievement",
        format = "ldp_vc",
        meta = w3cVcMeta(listOf("https://www.w3.org/2018/credentials#VerifiableCredential", type)),
        claims = claims,
    )

    // Open Badges 3.0

    private val ob3Outcome = path("credentialSubject", "achievement", "alignment", null, "targetUrl")
    private val ob3Result = path("credentialSubject", "result", null, "achievedLevel")
    private val ob3Creator = path("credentialSubject", "achievement", "creator", "id")

    private val ob3Query =
        ldpQuery(
            "https://purl.imsglobal.org/spec/vc/ob/vocab.html#OpenBadgeCredential",
            listOf(
                claim("outcome_basic_care", ob3Outcome, OUTCOME_BASIC_CARE),
                claim("outcome_hygiene", ob3Outcome, OUTCOME_HYGIENE),
                claim("assessment_result", ob3Result, "$ACHIEVEMENT#level-2", "$ACHIEVEMENT#level-3"),
                claim("awarding_organisation", ob3Creator, SCHOOL_A),
            ),
        )

    private fun ob3(
        outcomes: List<String> = listOf(OUTCOME_BASIC_CARE, OUTCOME_HYGIENE),
        achievedLevel: String = "level-2",
        creator: String = SCHOOL_A,
    ): JsonObject {
        val alignments =
            outcomes.joinToString(",") { url ->
                """{"type":["Alignment"],"targetName":"Outcome","targetType":"ceasn:Competency","targetUrl":"$url"}"""
            }
        val alignmentMember = if (outcomes.isEmpty()) "" else """"alignment":[$alignments],"""
        return document(
            """
            {
              "@context": ["https://www.w3.org/ns/credentials/v2", "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"],
              "id": "urn:uuid:5f0f6a43-55a8-4cbe-9d1c-0b2f1d8e7a10",
              "type": ["VerifiableCredential", "OpenBadgeCredential"],
              "issuer": {"id": "did:web:school-a.example", "type": ["Profile"], "name": "School A"},
              "validFrom": "2026-09-01T00:00:00Z",
              "credentialSubject": {
                "type": ["AchievementSubject"],
                "achievement": {
                  "id": "$ACHIEVEMENT",
                  "type": ["Achievement"],
                  "achievementType": "Competency",
                  $alignmentMember
                  "creator": {"id": "$creator", "type": ["Profile"], "name": "Awarding school"},
                  "criteria": {"narrative": "Assessed in practice."},
                  "description": "Synthetic care competency.",
                  "name": "Care competency",
                  "resultDescription": [
                    {"id": "$ACHIEVEMENT#outcome-1", "type": ["ResultDescription"], "name": "Outcome", "requiredLevel": "$ACHIEVEMENT#level-2", "resultType": "RubricCriterionLevel"}
                  ]
                },
                "result": [{"type": ["Result"], "achievedLevel": "$ACHIEVEMENT#$achievedLevel", "resultDescription": "$ACHIEVEMENT#outcome-1"}]
              }
            }
            """.trimIndent(),
        )
    }

    @Test
    fun ob3MatchingOutcomesInTheAlignmentArrayAreAccepted() {
        val evaluation = evaluateRequestedClaims(ob3Query, ob3())

        assertTrue(evaluation.satisfied, evaluation.describe())
        assertTrue(evaluation.unsatisfied.isEmpty())
    }

    @Test
    fun ob3OutcomesInAnyOrderAndWithExtraAlignmentsAreAccepted() {
        val evaluation = evaluateRequestedClaims(ob3Query, ob3(outcomes = listOf(OUTCOME_OTHER, OUTCOME_HYGIENE, OUTCOME_BASIC_CARE)))

        assertTrue(evaluation.satisfied, evaluation.describe())
    }

    @Test
    fun ob3WithoutAnyOutcomeIsRefusedAsMissing() {
        val evaluation = evaluateRequestedClaims(ob3Query, ob3(outcomes = emptyList()))

        assertFalse(evaluation.satisfied)
        assertEquals(
            listOf("outcome_basic_care" to UnsatisfiedClaimKind.MISSING, "outcome_hygiene" to UnsatisfiedClaimKind.MISSING),
            evaluation.unsatisfied.map { it.id to it.kind },
        )
    }

    @Test
    fun ob3MissingOneRequiredOutcomeIsRefusedNamingThatOutcome() {
        val evaluation = evaluateRequestedClaims(ob3Query, ob3(outcomes = listOf(OUTCOME_BASIC_CARE)))

        assertFalse(evaluation.satisfied)
        assertEquals(listOf("outcome_hygiene" to UnsatisfiedClaimKind.VALUE_NOT_ALLOWED), evaluation.unsatisfied.map { it.id to it.kind })
    }

    @Test
    fun ob3UnsupportedOutcomeValueIsRefusedWithoutEchoingTheValue() {
        val evaluation = evaluateRequestedClaims(ob3Query, ob3(outcomes = listOf(OUTCOME_OTHER)))

        assertFalse(evaluation.satisfied)
        assertEquals(setOf("outcome_basic_care", "outcome_hygiene"), evaluation.unsatisfied.mapNotNull { it.id }.toSet())
        assertTrue(evaluation.unsatisfied.all { it.kind == UnsatisfiedClaimKind.VALUE_NOT_ALLOWED })
        val message = evaluation.describe()
        assertTrue(message.contains("claim 'outcome_hygiene'"), message)
        assertTrue(message.contains("\"alignment\",null,\"targetUrl\""), message)
        assertFalse(message.contains(OUTCOME_OTHER), message)
    }

    @Test
    fun ob3AssessmentResultOutsideTheAcceptedLevelsIsRefused() {
        val evaluation = evaluateRequestedClaims(ob3Query, ob3(achievedLevel = "level-1"))

        assertFalse(evaluation.satisfied)
        assertEquals(listOf("assessment_result" to UnsatisfiedClaimKind.VALUE_NOT_ALLOWED), evaluation.unsatisfied.map { it.id to it.kind })
    }

    @Test
    fun ob3AwardingOrganisationOutsideTheScopeIsRefused() {
        val evaluation = evaluateRequestedClaims(ob3Query, ob3(creator = SCHOOL_B))

        assertFalse(evaluation.satisfied)
        assertEquals(listOf("awarding_organisation" to UnsatisfiedClaimKind.VALUE_NOT_ALLOWED), evaluation.unsatisfied.map { it.id to it.kind })
    }

    // ELM 3 (European Digital Credential)

    private val elmOutcome = path("credentialSubject", "hasClaim", null, "specifiedBy", null, "learningOutcome", null, "relatedSkill", null, "id")
    private val elmGrade = path("credentialSubject", "hasClaim", null, "provenBy", null, "grade", "subject", "id")
    private val elmAwardingBody = path("credentialSubject", "hasClaim", null, "awardedBy", "awardingBody", null, "id")

    private val elmQuery =
        ldpQuery(
            "http://data.europa.eu/snb/model/elm/EuropeanDigitalCredential",
            listOf(
                claim("outcome_basic_care", elmOutcome, OUTCOME_BASIC_CARE),
                claim("outcome_hygiene", elmOutcome, OUTCOME_HYGIENE),
                claim("assessment_grade", elmGrade, LEVEL_2, LEVEL_3),
                claim("awarding_body", elmAwardingBody, SCHOOL_A),
            ),
        )

    private fun elm(
        outcomes: List<String> = listOf(OUTCOME_BASIC_CARE, OUTCOME_HYGIENE),
        grade: String = LEVEL_2,
        awardingBody: String = SCHOOL_A,
        singleClaim: Boolean = false,
    ): JsonObject {
        val learningOutcomes =
            outcomes.withIndex().joinToString(",") { (index, url) ->
                """{"id":"$CREDENTIAL#outcome-${index + 1}","type":"LearningOutcome","title":{"en":"Outcome"},"relatedSkill":[{"id":"$url","type":"Concept"}]}"""
            }
        val outcomeMember = if (outcomes.isEmpty()) "" else """"learningOutcome":[$learningOutcomes],"""
        val achievement =
            """
            {
              "id": "$CREDENTIAL#achievement",
              "type": "LearningAchievement",
              "title": {"en": "Care competency"},
              "awardedBy": {
                "id": "$CREDENTIAL#awarding",
                "type": "AwardingProcess",
                "awardingBody": [{"id": "$awardingBody", "type": "Organisation", "legalName": {"en": "Awarding school"}}]
              },
              "provenBy": [
                {
                  "id": "$CREDENTIAL#assessment-1",
                  "type": "LearningAssessment",
                  "title": {"en": "Practical assessment"},
                  "grade": {"type": "Note", "noteLiteral": {"en": "Level"}, "subject": {"id": "$grade", "type": "Concept"}}
                }
              ],
              "specifiedBy": {
                "id": "https://school-a.example/specs/care#1",
                "type": "LearningAchievementSpecification",
                "title": {"en": "Care competency"},
                $outcomeMember
                "volumeOfLearning": "PT40H"
              }
            }
            """.trimIndent()
        val hasClaim = if (singleClaim) achievement else "[$achievement]"
        return document(
            """
            {
              "@context": ["https://www.w3.org/ns/credentials/v2", "http://data.europa.eu/snb/model/context/edc-ap"],
              "id": "$CREDENTIAL",
              "type": ["VerifiableCredential", "VerifiableAttestation", "EuropeanDigitalCredential"],
              "issuer": {"id": "did:web:school-a.example", "type": "Organisation", "legalName": {"en": "School A"}},
              "validFrom": "2026-09-01T00:00:00Z",
              "credentialSubject": {"type": "Person", "hasClaim": $hasClaim}
            }
            """.trimIndent(),
        )
    }

    @Test
    fun elmMatchingOutcomesThroughNestedObjectArraysAreAccepted() {
        val evaluation = evaluateRequestedClaims(elmQuery, elm())

        assertTrue(evaluation.satisfied, evaluation.describe())
    }

    @Test
    fun elmSingleValuedClaimIsTheSameJsonLdSetAsAOneElementArray() {
        val evaluation = evaluateRequestedClaims(elmQuery, elm(singleClaim = true))

        assertTrue(evaluation.satisfied, evaluation.describe())
    }

    @Test
    fun elmWithoutLearningOutcomesIsRefusedAsMissing() {
        val evaluation = evaluateRequestedClaims(elmQuery, elm(outcomes = emptyList()))

        assertFalse(evaluation.satisfied)
        assertEquals(
            listOf("outcome_basic_care" to UnsatisfiedClaimKind.MISSING, "outcome_hygiene" to UnsatisfiedClaimKind.MISSING),
            evaluation.unsatisfied.map { it.id to it.kind },
        )
    }

    @Test
    fun elmUnsupportedOutcomeIsRefused() {
        val evaluation = evaluateRequestedClaims(elmQuery, elm(outcomes = listOf(OUTCOME_BASIC_CARE, OUTCOME_OTHER)))

        assertFalse(evaluation.satisfied)
        assertEquals(listOf("outcome_hygiene" to UnsatisfiedClaimKind.VALUE_NOT_ALLOWED), evaluation.unsatisfied.map { it.id to it.kind })
        assertFalse(evaluation.describe().contains(OUTCOME_OTHER))
    }

    @Test
    fun elmAssessmentGradeOutsideTheAcceptedLevelsIsRefused() {
        val evaluation = evaluateRequestedClaims(elmQuery, elm(grade = LEVEL_1))

        assertFalse(evaluation.satisfied)
        assertEquals(listOf("assessment_grade" to UnsatisfiedClaimKind.VALUE_NOT_ALLOWED), evaluation.unsatisfied.map { it.id to it.kind })
    }

    @Test
    fun elmAwardingBodyOutsideTheScopeIsRefused() {
        val evaluation = evaluateRequestedClaims(elmQuery, elm(awardingBody = SCHOOL_B))

        assertFalse(evaluation.satisfied)
        assertEquals(listOf("awarding_body" to UnsatisfiedClaimKind.VALUE_NOT_ALLOWED), evaluation.unsatisfied.map { it.id to it.kind })
    }

    @Test
    fun jsonLdSetSemanticsApplyOnlyToLdpVc() {
        // The same path over a single object stays unresolved for a plain JSON format: OpenID4VP's strict path rules hold there.
        val strictQuery =
            DcqlCredentialQuery(
                id = "achievement",
                format = "dc+sd-jwt",
                meta = sdJwtVcMeta("urn:test:achievement"),
                claims = listOf(claim("outcome_basic_care", elmOutcome, OUTCOME_BASIC_CARE)),
            )

        val evaluation = evaluateRequestedClaims(strictQuery, elm())

        assertFalse(evaluation.satisfied)
        assertEquals(listOf("outcome_basic_care" to UnsatisfiedClaimKind.MISSING), evaluation.unsatisfied.map { it.id to it.kind })
    }

    @Test
    fun claimSetFailuresNameTheClaimsOfEveryIncompleteSet() {
        val query =
            DcqlCredentialQuery(
                id = "achievement",
                format = "ldp_vc",
                meta = w3cVcMeta(listOf("https://www.w3.org/2018/credentials#VerifiableCredential")),
                claims =
                    listOf(
                        claim("school_a", elmAwardingBody, SCHOOL_A),
                        claim("school_b", elmAwardingBody, SCHOOL_B),
                        claim("outcome_hygiene", elmOutcome, OUTCOME_HYGIENE),
                    ),
                claim_sets = listOf(listOf("school_a", "outcome_hygiene"), listOf("school_b", "outcome_hygiene")),
            )

        assertTrue(evaluateRequestedClaims(query, elm()).satisfied)
        assertTrue(evaluateRequestedClaims(query, elm(awardingBody = SCHOOL_B)).satisfied)

        val refused = evaluateRequestedClaims(query, elm(outcomes = listOf(OUTCOME_BASIC_CARE)))
        assertFalse(refused.satisfied)
        assertEquals(setOf("school_b", "outcome_hygiene"), refused.unsatisfied.mapNotNull { it.id }.toSet())
    }

    private companion object {
        const val SCHOOL_A = "https://school-a.example/organisation"
        const val SCHOOL_B = "https://school-b.example/organisation"
        const val ACHIEVEMENT = "https://school-a.example/achievements/care%231"
        const val CREDENTIAL = "urn:uuid:9a3c3a0e-2f4b-4d64-9f3e-6a1d2c0b7e55"
        const val OUTCOME_BASIC_CARE = "https://outcomes.example/care/basic-care"
        const val OUTCOME_HYGIENE = "https://outcomes.example/care/hygiene"
        const val OUTCOME_OTHER = "https://outcomes.example/care/unrelated"
        const val LEVEL_1 = "https://levels.example/care/1"
        const val LEVEL_2 = "https://levels.example/care/2"
        const val LEVEL_3 = "https://levels.example/care/3"
    }
}
