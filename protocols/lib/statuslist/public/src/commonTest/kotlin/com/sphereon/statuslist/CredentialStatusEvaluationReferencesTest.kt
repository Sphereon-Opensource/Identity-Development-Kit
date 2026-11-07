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
 */

package com.sphereon.statuslist

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.statuslist.spi.CredentialStatusVerifier
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CredentialStatusEvaluationReferencesTest {
    private val tokenReference = CredentialStatusReference(mechanism = "token_status_list", uri = "https://issuer.example/status/1", index = 5)
    private val otherReference = CredentialStatusReference(mechanism = "token_status_list", uri = "https://issuer.example/status/2", index = 9)

    private class FixedVerifier(
        private val references: List<CredentialStatusReference>,
        private val value: Int,
    ) : CredentialStatusVerifier {
        override val mechanism: String = "token_status_list"

        override fun references(credentialClaims: JsonObject): List<CredentialStatusReference> = references

        override suspend fun resolve(reference: CredentialStatusReference): IdkResult<ResolvedStatus, IdkError> =
            Ok(ResolvedStatus(value = value, valid = value == StatusValues.VALID, statusListUri = reference.uri))
    }

    @Test
    fun tokenStatusListEvaluationReturnsTheResolvedReference() = runTest {
        val verifiers = setOf<CredentialStatusVerifier>(FixedVerifier(listOf(tokenReference), StatusValues.VALID))
        val evaluation = evaluateCredentialStatus(verifiers, JsonObject(emptyMap()), CredentialStatusPolicy())
        assertEquals(CredentialStatusDecision.ACCEPT, evaluation.decision)
        assertEquals(listOf(tokenReference), evaluation.references)
    }

    @Test
    fun evaluationWithoutAStatusReferenceHasNoReferences() = runTest {
        val verifiers = setOf<CredentialStatusVerifier>(FixedVerifier(emptyList(), StatusValues.VALID))
        val evaluation = evaluateCredentialStatus(verifiers, JsonObject(emptyMap()), CredentialStatusPolicy())
        assertEquals(CredentialStatusDecision.ACCEPT, evaluation.decision)
        assertTrue(evaluation.references.isEmpty())
    }

    @Test
    fun rejectedEvaluationStillRecordsTheReferencesItResolved() = runTest {
        val verifiers = setOf<CredentialStatusVerifier>(FixedVerifier(listOf(tokenReference), StatusValues.INVALID))
        val evaluation = evaluateCredentialStatus(verifiers, JsonObject(emptyMap()), CredentialStatusPolicy())
        assertEquals(CredentialStatusDecision.REJECT, evaluation.decision)
        assertEquals(listOf(tokenReference), evaluation.references)
    }

    @Test
    fun severalReferencesAreKeptInResolutionOrder() = runTest {
        val verifiers = setOf<CredentialStatusVerifier>(FixedVerifier(listOf(tokenReference, otherReference), StatusValues.VALID))
        val evaluation = evaluateCredentialStatus(verifiers, JsonObject(emptyMap()), CredentialStatusPolicy())
        assertEquals(listOf(tokenReference, otherReference), evaluation.references)
    }

    @Test
    fun skippedEvaluationHasNoReferences() = runTest {
        val evaluation = evaluateCredentialStatus(emptySet(), JsonObject(emptyMap()), CredentialStatusPolicy())
        assertEquals(CredentialStatusDecision.SKIPPED, evaluation.decision)
        assertTrue(evaluation.references.isEmpty())
    }
}
