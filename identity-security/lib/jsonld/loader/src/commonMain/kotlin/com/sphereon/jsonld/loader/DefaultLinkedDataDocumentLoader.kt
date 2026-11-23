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
import com.sphereon.core.api.cache.CacheRequirements
import com.sphereon.core.api.cache.CacheService
import com.sphereon.core.api.cache.CacheTtlConfig
import com.sphereon.di.session.SessionScope
import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.LinkedDataDocument
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.ktor.http.client.provider.UrlValidationPolicy
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.time.Duration.Companion.hours

/**
 * The IDK default chain:
 *
 *     BuiltIn  →  Allowlist  →  IntegrityPinning  →  Cached  →  Http
 *
 * - **BuiltIn** short-circuits for canonical W3C and UNTP `@context`
 *   documents that are bundled at build time (no network, no cache).
 * - **Cached** stores fetched remote documents in an app-scoped [CacheService] cache
 *   (`namespace = "jsonld.context"`) with a 1-hour default TTL. Cache scope
 *   is app, not tenant: canonical contexts are global.
 * - **IntegrityPinning** verifies a configured SHA-256 pin (over the JCS-
 *   canonicalized content) on every non-built-in document, including cache
 *   hits. The
 *   default-bound [IntegrityPinResolver] is [ContributedContextIntegrityPinResolver],
 *   which pins only contributed contexts; an upper layer can replace it via Metro's
 *   `replaces` semantics to introduce tenant-configured pinning.
 * - **Http** is the lazy network terminator using the IDK
 *   [HttpClientFactory] with `enableHttpCache = true`, content negotiation
 *   enabled, automatic redirects disabled and the counterparty egress policy
 *   (HTTPS only; no loopback, private, link-local or metadata addresses,
 *   checked on the resolved addresses). It is constructed only after
 *   all bundled, allowlist, integrity, and cache short-circuits have missed;
 *   unsupported platform construction is returned as a typed
 *   [JsonLdError.LoadingDocumentFailed].
 *
 * Bound at [SessionScope] so tenant-aware [IntegrityPinResolver]
 * implementations see the right tenant via `SessionExecution`. The
 * underlying `BuiltInContextRegistry` and `CacheService` remain app-scoped;
 * each session reuses the shared bundle and cache state.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(scope = SessionScope::class, binding = binding<com.sphereon.jsonld.loader.LinkedDataDocumentLoader>())
class DefaultLinkedDataDocumentLoader(
    httpClientFactory: HttpClientFactory,
    cacheService: CacheService,
    builtInRegistry: BuiltInContextRegistry,
    pinResolver: IntegrityPinResolver,
    loadingPolicy: JsonLdDocumentLoadingPolicy,
) : LinkedDataDocumentLoader {
    private val chain: LinkedDataDocumentLoader =
        BuiltInContextLinkedDataDocumentLoader(
                registry = builtInRegistry,
                next =
                        AllowlistedLinkedDataDocumentLoader(
                            next =
                                IntegrityPinningLinkedDataDocumentLoader(
                                    next =
                                        CachedLinkedDataDocumentLoader(
                                            next =
                                                HttpLinkedDataDocumentLoader(
                                                    httpClientFactory = httpClientFactory,
                                                    options = HttpClientOptions.createDefault().copy(
                                                        enableHttpCache = true,
                                                        // Redirects are followed by the loader itself so each hop can be
                                                        // checked against the tenant's document-loading policy before any
                                                        // request is sent to the next authority.
                                                        followRedirects = false,
                                                        // A JSON-LD document named by a credential is counterparty input:
                                                        // HTTPS only, and never a loopback, private, link-local or
                                                        // metadata address, checked on the addresses a host resolves to.
                                                        urlValidation = UrlValidationPolicy.COUNTERPARTY_EGRESS,
                                                    ),
                                                    policy = loadingPolicy,
                                                ),
                                            cache =
                                                cacheService.getCache(
                                                    CacheRequirements(
                                                        namespace = JSONLD_CONTEXT_CACHE_NAMESPACE,
                                                        ttlConfig = CacheTtlConfig(app = 1.hours),
                                                    ),
                                                ),
                                        ),
                                    pins = pinResolver,
                                ),
                            policy = loadingPolicy,
                        ),
        )

    override suspend fun loadDocument(iri: String): IdkResult<LinkedDataDocument, JsonLdError> = chain.loadDocument(iri)

    private companion object {
        const val JSONLD_CONTEXT_CACHE_NAMESPACE = "jsonld.context"
    }
}

/**
 * Secure default: only the immutable bundled context set and the contexts
 * contributed through the `Set<ContributedJsonLdContext>` multibinding are
 * resolvable, pin-only contributions included (they may be fetched and are then
 * verified against their pin). Every other IRI is refused. Deployments that
 * intentionally trust additional contexts must replace this binding with an
 * explicitly configured policy (and should configure pins for those documents
 * as well).
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(scope = AppScope::class, binding = binding<JsonLdDocumentLoadingPolicy>())
class BuiltInOnlyJsonLdDocumentLoadingPolicy(
    builtInRegistry: BuiltInContextRegistry,
) : JsonLdDocumentLoadingPolicy {
    private val allowed = builtInRegistry.listIris() + builtInRegistry.contributedPins().keys

    override suspend fun isAllowed(iri: String): Boolean = iri in allowed
}

/**
 * Exposes the app's [JsonLdDocumentLoadingPolicy], so an assembly can check which policy its graph selected (the
 * built-in-only default or a replacement such as a public HTTPS policy).
 */
@ContributesTo(AppScope::class)
interface JsonLdDocumentLoadingPolicyGraph {
    val jsonLdDocumentLoadingPolicy: JsonLdDocumentLoadingPolicy
}

/**
 * Default-bound [IntegrityPinResolver]: returns the pin of a contributed
 * context (see [ContributedJsonLdContext]) and null for every other IRI, so
 * bundled and unpinned IRIs behave as before. Replace via Metro's `replaces`
 * mechanism to introduce other pinning, e.g. a `ConfigService`-backed resolver
 * that reads `jsonld.context.pins.*` entries.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(scope = SessionScope::class, binding = binding<IntegrityPinResolver>())
class ContributedContextIntegrityPinResolver(
    builtInRegistry: BuiltInContextRegistry,
) : IntegrityPinResolver {
    private val pins = builtInRegistry.contributedPins()

    override suspend fun pinFor(iri: String): String? = pins[iri]
}

/**
 * [IntegrityPinResolver] that pins nothing, so
 * [IntegrityPinningLinkedDataDocumentLoader] passes everything through. It is
 * not bound by default; use it where an explicit resolver is required and no
 * pinning is wanted.
 */
class NoOpIntegrityPinResolver : IntegrityPinResolver {
    override suspend fun pinFor(iri: String): String? = null
}
