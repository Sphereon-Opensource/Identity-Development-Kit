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

package com.sphereon.jsonld.loader.https

import com.sphereon.jsonld.Iri
import com.sphereon.jsonld.loader.BuiltInContextRegistry
import com.sphereon.jsonld.loader.BuiltInOnlyJsonLdDocumentLoadingPolicy
import com.sphereon.jsonld.loader.JsonLdDocumentLoadingPolicy
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * Allows, besides the bundled and contributed contexts, any JSON-LD document at a public HTTPS address: an absolute
 * `https` IRI with a host, without user-info, query or fragment. It replaces [BuiltInOnlyJsonLdDocumentLoadingPolicy]
 * in every graph that includes this module, so a credential can cite a context its issuer publishes on its own host
 * and a verifier or wallet loads it from there.
 *
 * The policy decides which addresses may be asked for; the default loader chain decides how. That chain sends such a
 * request through the counterparty egress policy of the HTTP client, which refuses loopback, private, link-local,
 * shared and metadata addresses on the addresses a host name actually resolves to, follows redirects only after this
 * policy allowed the next hop, refuses a body over its size limit, accepts only JSON-LD or JSON media types, and caches
 * a loaded document for an hour. A document whose integrity is pinned is checked against its pin on every load.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(
    scope = AppScope::class,
    binding = binding<JsonLdDocumentLoadingPolicy>(),
    replaces = [BuiltInOnlyJsonLdDocumentLoadingPolicy::class],
)
class PublicHttpsJsonLdDocumentLoadingPolicy(
    builtInRegistry: BuiltInContextRegistry,
) : JsonLdDocumentLoadingPolicy {
    private val local = builtInRegistry.listIris() + builtInRegistry.contributedPins().keys

    override suspend fun isAllowed(iri: String): Boolean = iri in local || isPublicHttpsAddress(iri)

    companion object {
        /** True for an absolute `https` IRI with a host and without user-info, query or fragment. */
        fun isPublicHttpsAddress(iri: String): Boolean {
            val parsed = Iri.tryParse(iri) ?: return false
            if (!parsed.isAbsolute || !parsed.scheme.equals("https", ignoreCase = true)) return false
            val authority = parsed.authority ?: return false
            if (authority.isEmpty() || authority.contains('@') || authority.startsWith(':')) return false
            return parsed.query == null && parsed.fragment == null
        }
    }
}
