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

import com.sphereon.core.api.encodeToHex
import com.sphereon.core.api.json.jcs.Jcs
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.jsonld.Iri
import com.sphereon.jsonld.loader.bundled.BundledContexts
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Multibinds
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/**
 * In-memory implementation of [BuiltInContextRegistry] backed by an immutable
 * map.
 *
 * The [entries] map is consumed verbatim. Callers SHOULD use the canonical
 * `@context` IRI as the key (matching the upstream specification's `id`
 * exactly), and the value SHOULD be the parsed JSON-LD document body.
 *
 * Construct directly for tests; for the AppScope DI binding use
 * [DefaultBuiltInContextRegistry], which exposes the W3C VCDM 2.0, W3C VC
 * Data Integrity v1/v2, UN/CEFACT UNTP 0.7.0, Open Badges 3.0.3 (with its extensions) and Europass EDC bundles.
 */
class MapBackedBuiltInContextRegistry(
    private val entries: Map<String, JsonObject>,
) : BuiltInContextRegistry {
    override fun get(iri: String): JsonObject? = entries[iri]

    override fun listIris(): Set<String> = entries.keys
}

/**
 * Declares the app-scoped [ContributedJsonLdContext] multibinding so that it
 * resolves to an empty set when no upper layer contributes.
 */
@ContributesTo(AppScope::class)
interface ContributedJsonLdContextMultibindDeclarations {
    @Multibinds(allowEmpty = true)
    fun contributedJsonLdContexts(): Set<ContributedJsonLdContext>
}

/**
 * Default app-scoped [BuiltInContextRegistry] binding.
 *
 * Serves the canonical bundle defined by `built-in-contexts.json` in this
 * module's resources directory, merged with the document-carrying entries of
 * the `Set<ContributedJsonLdContext>` multibinding. Each bundled entry's source
 * bytes are SHA-256-pinned at build time by the `generateBundledContexts`
 * Gradle task; tampering with a `.jsonld` file in the resources directory
 * without updating the manifest fails the build.
 *
 * Bundled IRIs:
 *
 * - `https://www.w3.org/ns/credentials/v2` - W3C VCDM 2.0
 * - `https://www.w3.org/2018/credentials/v1` - W3C VCDM 1.1
 * - `https://www.w3.org/ns/credentials/status/v1` - W3C Bitstring Status List v1.0
 * - `https://w3id.org/security/data-integrity/v1` - VC Data Integrity 1.0
 * - `https://w3id.org/security/data-integrity/v2` - VC Data Integrity 1.1+
 * - `https://vocabulary.uncefact.org/untp/` - UN/CEFACT UNTP 0.7.0
 *   (shared `@context` across DPP, DCC, DTE, DFR, DIA)
 * - `https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json` - 1EdTech
 *   Open Badges 3.0.3
 * - `https://purl.imsglobal.org/spec/ob/v3p0/extensions.json` - 1EdTech
 *   Open Badges 3.0 extensions (`1EdTechJsonSchemaValidator2019`,
 *   `1EdTechRevocationList`, `1EdTechCredentialRefresh`)
 * - `http://data.europa.eu/snb/model/context/edc-ap` - European Learning
 *   Model Europass Digital Credential application profile
 *
 * Contributed contexts are validated when the registry is constructed, and any
 * violation throws [IllegalStateException] (fail closed):
 *
 * - the IRI must be absolute;
 * - the hash must be 64 hexadecimal characters;
 * - the IRI must not be a bundled IRI, so a contribution can never override a
 *   bundled context;
 * - two contributions for one IRI must carry the same hash (identical
 *   duplicates are merged);
 * - a contributed document's JCS SHA-256 must equal its declared hash
 *   (case-insensitive).
 *
 * Contributed pins are exposed through [contributedPins] and consumed by
 * [ContributedContextIntegrityPinResolver]; the default
 * [BuiltInOnlyJsonLdDocumentLoadingPolicy] allows contributed IRIs.
 */
@SingleIn(AppScope::class)
@ContributesBinding(scope = AppScope::class, binding = binding<BuiltInContextRegistry>())
class DefaultBuiltInContextRegistry @Inject constructor(
    contributions: Set<ContributedJsonLdContext>,
) : BuiltInContextRegistry {
    /** Registry with the bundled contexts only. */
    constructor() : this(emptySet())

    private val bundled: Map<String, JsonObject> =
        BundledContexts.ENTRIES.mapValues { (iri, raw) ->
            try {
                JSON.parseToJsonElement(raw) as JsonObject
            } catch (e: IllegalArgumentException) {
                throw IllegalStateException(
                    "Bundled JSON-LD context for <$iri> is not a JSON object",
                    e,
                )
            }
        }

    private val pins: Map<String, String>
    private val entries: Map<String, JsonObject>

    init {
        val verifiedPins = LinkedHashMap<String, String>()
        val documents = LinkedHashMap<String, JsonObject>()
        for (contribution in contributions) {
            val iri = contribution.iri
            val parsed = Iri.tryParse(iri)
            check(parsed != null && parsed.isAbsolute) {
                "Contributed JSON-LD context IRI <$iri> is not an absolute IRI"
            }
            val pin = contribution.sha256Jcs.lowercase()
            check(pin.length == SHA256_HEX_LENGTH && pin.all { it in HEX_DIGITS }) {
                "Contributed JSON-LD context <$iri> has a malformed sha256Jcs; expected $SHA256_HEX_LENGTH hex characters"
            }
            check(iri !in bundled) {
                "Contributed JSON-LD context <$iri> targets a bundled IRI; bundled contexts cannot be overridden"
            }
            val existing = verifiedPins[iri]
            check(existing == null || existing == pin) {
                "Conflicting contributions for JSON-LD context <$iri>: sha256Jcs $existing differs from $pin"
            }
            val document = contribution.document
            if (document != null) {
                val actual = hash(Jcs.canonicalize(document), DigestAlg.SHA256).encodeToHex().lowercase()
                check(actual == pin) {
                    "Contributed JSON-LD context <$iri> does not match its declared sha256Jcs: expected $pin but the document hashes to $actual"
                }
                documents[iri] = document
            }
            verifiedPins[iri] = pin
        }
        pins = verifiedPins
        entries = bundled + documents
    }

    override fun get(iri: String): JsonObject? = entries[iri]

    override fun listIris(): Set<String> = entries.keys

    override fun contributedPins(): Map<String, String> = pins

    private companion object {
        private val JSON = Json { ignoreUnknownKeys = true }
        private const val SHA256_HEX_LENGTH = 64
        private const val HEX_DIGITS = "0123456789abcdef"
    }
}
