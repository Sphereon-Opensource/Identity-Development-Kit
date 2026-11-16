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

package com.sphereon.jsonld.loader

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToHex
import com.sphereon.core.api.json.jcs.Jcs
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.LinkedDataDocument
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Covers contributed JSON-LD contexts: registry validation, pins and loading policy. */
class ContributedContextsTest {
    private val iri = "https://example.com/contributed/v1"
    private val document: JsonObject =
        buildJsonObject {
            put("@context", buildJsonObject { put("name", "https://schema.org/name") })
        }
    private val otherDocument: JsonObject =
        buildJsonObject {
            put("@context", buildJsonObject { put("title", "https://schema.org/headline") })
        }

    private fun sha(value: JsonObject): String = hash(Jcs.canonicalize(value), DigestAlg.SHA256).encodeToHex().lowercase()

    @Test
    fun contributedDocumentResolvesOfflineAndKeepsBundledEntries() = runTest {
        val registry = DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext(iri, sha(document).uppercase(), document)))

        assertEquals(document, registry.get(iri))
        assertEquals(sha(document), registry.contributedPins()[iri])
        assertTrue("https://www.w3.org/ns/credentials/v2" in registry.listIris())

        val loaded = BuiltInContextLinkedDataDocumentLoader(registry).loadDocument(iri)
        assertTrue(loaded.isOk)
        assertEquals(document, loaded.value.content)
    }

    @Test
    fun noContributionsLeavesRegistryUnchanged() {
        val registry = DefaultBuiltInContextRegistry()
        assertTrue(registry.contributedPins().isEmpty())
        assertNull(registry.get(iri))
    }

    @Test
    fun hashMismatchFailsAtConstruction() {
        val error =
            assertFailsWith<IllegalStateException> {
                DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext(iri, sha(otherDocument), document)))
            }
        assertTrue(error.message!!.contains(iri), error.message)
    }

    @Test
    fun bundledIriOverrideIsRefused() {
        val bundledIri = DefaultBuiltInContextRegistry().listIris().first()
        assertFailsWith<IllegalStateException> {
            DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext(bundledIri, sha(document), document)))
        }
        assertFailsWith<IllegalStateException> {
            DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext(bundledIri, sha(document))))
        }
    }

    @Test
    fun relativeIriAndMalformedHashAreRefused() {
        assertFailsWith<IllegalStateException> {
            DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext("contexts/v1", sha(document), document)))
        }
        assertFailsWith<IllegalStateException> {
            DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext(iri, "abc123")))
        }
        assertFailsWith<IllegalStateException> {
            DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext(iri, "z".repeat(64))))
        }
    }

    @Test
    fun conflictingDuplicatesAreRefusedAndIdenticalOnesMerge() {
        assertFailsWith<IllegalStateException> {
            DefaultBuiltInContextRegistry(
                setOf(
                    ContributedJsonLdContext(iri, sha(document), document),
                    ContributedJsonLdContext(iri, sha(otherDocument), otherDocument),
                ),
            )
        }
        val registry =
            DefaultBuiltInContextRegistry(
                setOf(
                    ContributedJsonLdContext(iri, sha(document)),
                    ContributedJsonLdContext(iri, sha(document), document),
                ),
            )
        assertEquals(document, registry.get(iri))
    }

    @Test
    fun policyAllowsContributedIrisAndStillRefusesOthers() = runTest {
        val pinOnlyIri = "https://example.com/pin-only/v1"
        val registry =
            DefaultBuiltInContextRegistry(
                setOf(
                    ContributedJsonLdContext(iri, sha(document), document),
                    ContributedJsonLdContext(pinOnlyIri, sha(document)),
                ),
            )
        val policy = BuiltInOnlyJsonLdDocumentLoadingPolicy(registry)

        assertTrue(policy.isAllowed(iri))
        assertTrue(policy.isAllowed(pinOnlyIri))
        assertTrue(policy.isAllowed("https://www.w3.org/ns/credentials/v2"))
        assertFalse(policy.isAllowed("https://example.com/unpinned/v1"))
    }

    @Test
    fun pinOnlyContributionRejectsBodyWithWrongHash() = runTest {
        val registry = DefaultBuiltInContextRegistry(setOf(ContributedJsonLdContext(iri, sha(document))))
        val pins = ContributedContextIntegrityPinResolver(registry)
        assertEquals(sha(document), pins.pinFor(iri))
        assertNull(pins.pinFor("https://example.com/other"))

        fun served(body: JsonObject) =
            LinkedDataDocumentLoader { requested ->
                val result: IdkResult<LinkedDataDocument, JsonLdError> =
                    Ok(LinkedDataDocument(documentUrl = requested, content = body))
                result
            }

        val tampered = IntegrityPinningLinkedDataDocumentLoader(served(otherDocument), pins).loadDocument(iri)
        assertTrue(tampered.isErr)
        val mismatch = assertIs<JsonLdError.IntegrityPinMismatch>(tampered.error)
        assertEquals(sha(document), mismatch.expectedSha256)
        assertEquals(sha(otherDocument), mismatch.actualSha256)

        val genuine = IntegrityPinningLinkedDataDocumentLoader(served(document), pins).loadDocument(iri)
        assertTrue(genuine.isOk)
    }
}
