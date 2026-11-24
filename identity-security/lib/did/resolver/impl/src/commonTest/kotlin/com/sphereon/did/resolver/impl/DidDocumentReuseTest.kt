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

package com.sphereon.did.resolver.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.did.models.DidDocument
import com.sphereon.did.resolver.DidResolutionCache
import com.sphereon.did.resolver.DidResolutionMetadata
import com.sphereon.did.resolver.DidResolutionResult
import com.sphereon.ktor.http.client.provider.withCounterpartyEgress
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

class DidDocumentReuseTest {
    private val did = "did:web:issuer.example"

    /** Remembers results and the lifetime each was given; expiry is the backend's concern. */
    private class RecordingCache : DidResolutionCache {
        val entries = mutableMapOf<String, DidResolutionResult>()
        val ttls = mutableListOf<Duration?>()

        override suspend fun get(did: String): DidResolutionResult? = entries[did]

        override suspend fun put(did: String, result: DidResolutionResult, ttl: Duration?) {
            entries[did] = result
            ttls += ttl
        }

        override suspend fun remove(did: String) {
            entries.remove(did)
        }

        override suspend fun clear() = entries.clear()

        override suspend fun size(): Long = entries.size.toLong()

        override suspend fun contains(did: String): Boolean = did in entries
    }

    private fun document(id: String) = DidResolutionResult(didDocument = DidDocument(id = id), didResolutionMetadata = DidResolutionMetadata())

    @Test
    fun theServiceReusesAFetchedDidWebDocumentForSixtySeconds() = runTest {
        val cache = RecordingCache()
        var fetches = 0
        val fetch: suspend () -> IdkResult<DidResolutionResult, IdkError> = {
            fetches++
            Ok(document(did))
        }

        resolveRemembering(did, "web", cache, fetch)
        val again = resolveRemembering(did, "web", cache, fetch)

        assertTrue(again.isOk)
        assertEquals(1, fetches, "the second verification reuses the fetched document")
        assertEquals(listOf<Duration?>(60.seconds), cache.ttls, "the document is kept for the short default lifetime")
    }

    @Test
    fun theWalletSideNeverReusesOrStoresADocument() = runTest {
        val cache = RecordingCache()
        cache.entries[did] = document(did)
        var fetches = 0
        val fetch: suspend () -> IdkResult<DidResolutionResult, IdkError> = {
            fetches++
            Ok(document(did))
        }

        withCounterpartyEgress {
            resolveRemembering(did, "web", cache, fetch)
            resolveRemembering(did, "web", cache, fetch)
        }

        assertEquals(2, fetches, "a counterparty-egress resolution always fetches under its own rule")
        assertTrue(cache.ttls.isEmpty(), "and never writes what it fetched for the service to reuse")
    }

    @Test
    fun keyBasedDidsAreResolvedLocallyEveryTime() = runTest {
        val cache = RecordingCache()
        var resolutions = 0
        val fetch: suspend () -> IdkResult<DidResolutionResult, IdkError> = {
            resolutions++
            Ok(document("did:jwk:abc"))
        }

        resolveRemembering("did:jwk:abc", "jwk", cache, fetch)
        resolveRemembering("did:jwk:abc", "jwk", cache, fetch)

        assertEquals(2, resolutions)
        assertTrue(cache.entries.isEmpty())
    }

    @Test
    fun aFailedResolutionIsNeverRemembered() = runTest {
        val cache = RecordingCache()
        var fetches = 0
        val fetch: suspend () -> IdkResult<DidResolutionResult, IdkError> = {
            fetches++
            if (fetches == 1) Err(IdkError.NOT_FOUND_ERROR(message = "unreachable")) else Ok(document(did))
        }

        assertTrue(resolveRemembering(did, "web", cache, fetch).isErr)
        assertTrue(resolveRemembering(did, "web", cache, fetch).isOk)

        assertEquals(2, fetches)
    }
}
