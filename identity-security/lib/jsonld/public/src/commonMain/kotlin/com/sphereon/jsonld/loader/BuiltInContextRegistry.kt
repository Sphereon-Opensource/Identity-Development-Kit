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

import kotlinx.serialization.json.JsonObject

/**
 * In-memory mapping of `@context` IRI → bundled document content. Backs
 * [BuiltInContextLinkedDataDocumentLoader].
 *
 * The default IDK build ships a registry pre-loaded with the W3C VCDM 1.1 and
 * 2.0, Bitstring Status List, VC Data Integrity, UNTP 0.7.0 (DPP, DCC, DTE,
 * DFR, DIA), Open Badges 3.0.3 and Europass EDC contexts so that issuance and verification do not have to make outbound
 * HTTP calls for canonical, well-known schemas. Per the IDK convention
 * `feedback_builtin_vocabs.md`, standard vocabularies ship pre-loaded; users
 * never have to import them explicitly.
 *
 * Implementations MUST be immutable and safe to share across tenants and
 * sessions. The IRI key is matched verbatim; resolution does not normalise
 * trailing slashes or percent-encoding, so the bundled IRI must match the
 * canonical form in the upstream specification.
 *
 * Custom entries layer on through the Metro `Set<ContributedJsonLdContext>`
 * multibinding rather than mutating a shared registry. A contribution may
 * carry the document (resolved offline, hash-verified at construction) or only
 * an integrity pin (fetched, then verified against the pin).
 */
interface BuiltInContextRegistry {
    /**
     * Look up a bundled context by absolute IRI. Returns the parsed JSON-LD
     * document body, or null if the IRI is not registered.
     */
    fun get(iri: String): JsonObject?

    /** Every IRI registered in the bundle, in unspecified order. */
    fun listIris(): Set<String>

    /**
     * Integrity pins of contributed contexts, keyed by IRI. The value is the
     * lowercase hex SHA-256 of the JCS canonical form of the document. Includes
     * pin-only contributions, which have no entry in [get]. Bundled IRIs never
     * appear here. Empty when nothing was contributed.
     */
    fun contributedPins(): Map<String, String> = emptyMap()
}

/**
 * A JSON-LD `@context` contributed by an upper layer to the loader chain.
 *
 * Upper layers contribute instances into the app-scoped
 * `Set<ContributedJsonLdContext>` multibinding (for example with Metro
 * `@ContributesIntoSet(AppScope::class)`), so that credentials using contexts
 * which are not bundled with the IDK can be canonicalized without trusting
 * unpinned network content. The multibinding is declared so that it resolves
 * to an empty set when nothing contributes.
 *
 * @property iri Absolute `@context` IRI, matched verbatim. Must not be an IRI
 * that is already bundled.
 * @property sha256Jcs Hex SHA-256 (64 characters, either case) of the JCS
 * (RFC 8785) canonical form of the document content.
 * @property document The context document. When present it is resolved offline
 * and verified against [sha256Jcs] when the registry is constructed. When null
 * the IRI is a pin-only contribution: the loading policy allows it to be
 * fetched and the fetched body must match [sha256Jcs].
 */
data class ContributedJsonLdContext(
    val iri: String,
    val sha256Jcs: String,
    val document: JsonObject? = null,
)
