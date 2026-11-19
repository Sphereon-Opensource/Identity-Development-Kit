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

package com.sphereon.crypto.core

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class KeyBindingTest {
    private val issuerMetadata = KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "issuer-main", "metadata-signing")
    private val issuerStatusList = KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "issuer-main", "status-list-signing")
    private val verifier = KeyBinding(KeyBindingScope.VERIFIER, "verifier-main", "request-object-signing")
    private val federation = KeyBinding(KeyBindingScope.OPENID_FEDERATION, "https://entity.example", "federation-entity")

    @Test
    fun aKeyMayCarrySeveralNonExclusiveBindings() {
        assertNull(KeyBindingRules.conflict(listOf(issuerMetadata), issuerStatusList))
        assertNull(KeyBindingRules.conflict(listOf(issuerMetadata, issuerStatusList), verifier))
        assertNull(KeyBindingRules.conflict(listOf(issuerMetadata, issuerStatusList, verifier)))
    }

    @Test
    fun aFirstBindingNeverConflicts() {
        assertNull(KeyBindingRules.conflict(emptyList(), federation))
        assertNull(KeyBindingRules.conflict(emptyList(), verifier))
    }

    @Test
    fun aFederationBindingCannotJoinAnotherBinding() {
        assertNotNull(KeyBindingRules.conflict(listOf(issuerMetadata), federation))
        assertNotNull(KeyBindingRules.conflict(listOf(verifier, issuerMetadata), federation))
    }

    @Test
    fun aFederationKeyCannotTakeAnotherBinding() {
        assertNotNull(KeyBindingRules.conflict(listOf(federation), verifier))
        val otherEntity = KeyBinding(KeyBindingScope.OPENID_FEDERATION, "https://other.example")
        assertNotNull(KeyBindingRules.conflict(listOf(federation), otherEntity))
    }

    @Test
    fun anIdenticalBindingIsIdempotentEvenForExclusiveScopes() {
        assertNull(KeyBindingRules.conflict(listOf(federation), federation.copy()))
        assertNull(KeyBindingRules.conflict(listOf(issuerMetadata), issuerMetadata.copy()))
        assertNull(KeyBindingRules.conflict(listOf(federation, federation)))
    }

    @Test
    fun aCandidateListIsCheckedInOrder() {
        assertNotNull(KeyBindingRules.conflict(listOf(verifier, federation)))
        assertNotNull(KeyBindingRules.conflict(listOf(federation, verifier)))
    }

    @Test
    fun identityIsDeterministicAndDistinguishesEveryField() {
        assertEquals(issuerMetadata.identity(), issuerMetadata.copy().identity())
        val all =
            listOf(
                KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER),
                KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "a"),
                KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, purpose = "a"),
                KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "a", "b"),
                KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "a/b"),
                KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "a/1:b"),
                KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "a", "1:b"),
                KeyBinding(KeyBindingScope.VERIFIER, "a", "b"),
                KeyBinding(KeyBindingScope.WALLET, "a", "b"),
            )
        assertEquals(all.size, all.map { it.identity() }.toSet().size)
        assertNotEquals(
            KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "a/1:b").identity(),
            KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "a", "b").identity(),
        )
    }

    @Test
    fun blankResourceIdOrPurposeIsRejected() {
        assertFailsWith<IllegalArgumentException> { KeyBinding(KeyBindingScope.VERIFIER, resourceId = " ") }
        assertFailsWith<IllegalArgumentException> { KeyBinding(KeyBindingScope.VERIFIER, purpose = "") }
    }

    @Test
    fun scopeWireValuesRoundTrip() {
        KeyBindingScope.entries.forEach { scope ->
            assertEquals(scope, KeyBindingScope.fromValue(scope.value))
            assertEquals("\"${scope.value}\"", Json.encodeToString(KeyBindingScope.serializer(), scope))
        }
        assertNull(KeyBindingScope.fromValueOrNull("issuer"))
        assertFailsWith<IllegalArgumentException> { KeyBindingScope.fromValue("issuer") }
        assertTrue(KeyBindingScope.OPENID_FEDERATION.exclusive)
        assertFalse(KeyBindingScope.CREDENTIAL_ISSUER.exclusive)
    }

    @Test
    fun bindingSerializesInTheWireShape() {
        val json = Json.encodeToString(KeyBinding.serializer(), issuerMetadata)
        assertEquals("""{"scope":"credential_issuer","resourceId":"issuer-main","purpose":"metadata-signing"}""", json)
        assertEquals(issuerMetadata, Json.decodeFromString(KeyBinding.serializer(), json))
    }

    @Test
    fun noBindingCriteriaMatchesEveryKey() {
        val filter = ManagedKeyReferenceFilter()
        assertFalse(filter.hasBindingCriteria)
        assertTrue(filter.matchesBindings(emptyList()))
        assertTrue(filter.matchesBindings(listOf(verifier)))
    }

    @Test
    fun scopeCriterionKeepsKeysWithABindingInThatScope() {
        val filter = ManagedKeyReferenceFilter(bindingScope = KeyBindingScope.CREDENTIAL_ISSUER)
        assertTrue(filter.hasBindingCriteria)
        assertTrue(filter.matchesBindings(listOf(verifier, issuerMetadata)))
        assertFalse(filter.matchesBindings(listOf(verifier)))
        assertFalse(filter.matchesBindings(emptyList()))
    }

    @Test
    fun scopeAndResourceCriteriaKeepOnlyThatResource() {
        val filter = ManagedKeyReferenceFilter(bindingScope = KeyBindingScope.CREDENTIAL_ISSUER, bindingResourceId = "issuer-main")
        assertTrue(filter.matchesBindings(listOf(issuerMetadata)))
        assertFalse(filter.matchesBindings(listOf(KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "issuer-other"))))
        assertFalse(filter.matchesBindings(listOf(KeyBinding(KeyBindingScope.VERIFIER, "issuer-main"))))
        assertFalse(filter.matchesBindings(listOf(KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER))))
    }

    @Test
    fun boundCriterionSeparatesGeneralAndBoundKeys() {
        val unbound = ManagedKeyReferenceFilter(bound = false)
        assertTrue(unbound.matchesBindings(emptyList()))
        assertFalse(unbound.matchesBindings(listOf(verifier)))

        val bound = ManagedKeyReferenceFilter(bound = true)
        assertTrue(bound.matchesBindings(listOf(verifier)))
        assertFalse(bound.matchesBindings(emptyList()))

        assertFalse(ManagedKeyReferenceFilter(bound = false, bindingScope = KeyBindingScope.VERIFIER).matchesBindings(emptyList()))
    }

    @Test
    fun resourceCriterionWithoutScopeMatchesNothing() {
        val filter = ManagedKeyReferenceFilter(bindingResourceId = "issuer-main")
        assertTrue(filter.hasBindingCriteria)
        assertFalse(filter.matchesBindings(listOf(issuerMetadata)))
        assertFalse(filter.matchesBindings(emptyList()))
    }
}
