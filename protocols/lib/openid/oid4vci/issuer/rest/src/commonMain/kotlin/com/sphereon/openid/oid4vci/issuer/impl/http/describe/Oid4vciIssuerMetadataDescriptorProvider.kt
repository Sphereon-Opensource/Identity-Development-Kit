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

package com.sphereon.openid.oid4vci.issuer.impl.http.describe

import com.sphereon.core.api.http.command.TenantPathPolicy
import com.sphereon.core.api.http.describe.HttpAdapterDescription
import com.sphereon.core.api.http.describe.HttpAdapterDescriptorProvider
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.openid.oid4vci.issuer.impl.http.Oid4vciIssuerMetadataHttpAdapter
import com.sphereon.openid.oid4vci.issuer.impl.http.Oid4vciIssuerMetadataLegacyPrefixHttpAdapter
import com.sphereon.openid.oid4vci.issuer.impl.http.command.GetIssuerMetadataEndpointCommand
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * AppScope descriptor provider for [Oid4vciIssuerMetadataHttpAdapter]: the OID4VCI 1.0 suffix form
 * `/.well-known/openid-credential-issuer` followed by the issuer path.
 *
 * The app-scope route catalog is tenant-neutral: one catalog serves every issuer the deployment hosts, and the
 * pattern it selects for a request must be declared by the selected issuer session's own metadata command, or the
 * adapter's identity guard refuses dispatch. So the catalog emits exactly the generic patterns that
 * [GetIssuerMetadataEndpointCommand.descriptorFor] declares for every issuer identifier (the bare well-known URL and
 * `/.well-known/openid-credential-issuer/{issuerPath...}`). It does not derive literals from the deployment's
 * `oid4vci.issuer.identifier`: a path-bearing deployment identifier would otherwise add a literal that a hosted
 * issuer with another identifier does not declare. The metadata command still validates the requested issuer path
 * against its own identifier.
 *
 * The legacy prefix form is registered by [Oid4vciIssuerMetadataLegacyPrefixDescriptorProvider].
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class Oid4vciIssuerMetadataDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = Oid4vciIssuerMetadataHttpAdapter.ID

    override fun describe(): HttpAdapterDescription = catalogDescription()

    internal companion object {
        /** The tenant-neutral app-scope route catalog entry; see the class documentation. */
        internal fun catalogDescription(): HttpAdapterDescription =
            HttpAdapterDescription(
                id = Oid4vciIssuerMetadataHttpAdapter.ID,
                mount =
                    HttpAdapterMount(
                        serverPrefix = "",
                        adapterBasePath = "",
                        tenantPathPolicy = TenantPathPolicy.WellKnownSuffix(maxDepth = 2),
                    ),
                endpoints = listOf(GetIssuerMetadataEndpointCommand.specDescriptorFor("")),
            )
    }
}

/**
 * AppScope descriptor provider for [Oid4vciIssuerMetadataLegacyPrefixHttpAdapter]: the legacy prefix form
 * `/<issuer-path>/.well-known/openid-credential-issuer`. Tenant-neutral for the same reason as
 * [Oid4vciIssuerMetadataDescriptorProvider]: it emits only the generic patterns every issuer session declares.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class Oid4vciIssuerMetadataLegacyPrefixDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = Oid4vciIssuerMetadataLegacyPrefixHttpAdapter.ID

    override fun describe(): HttpAdapterDescription = catalogDescription()

    internal companion object {
        /** The tenant-neutral app-scope route catalog entry; see the class documentation. */
        internal fun catalogDescription(): HttpAdapterDescription =
            HttpAdapterDescription(
                id = Oid4vciIssuerMetadataLegacyPrefixHttpAdapter.ID,
                mount =
                    HttpAdapterMount(
                        serverPrefix = "",
                        adapterBasePath = "",
                        // `required = false` so the slug-less default-tenant path
                        // (`/<issuer-path>/.well-known/openid-credential-issuer`) is served
                        // via the dispatcher's depth-0 (no-peel) candidate. Wallets (e.g.
                        // okhttp-based) request this legacy prefix form WITHOUT a tenant
                        // slug; `required = true` only registered `/{tenant}/<issuer-path>/...`
                        // so the bare path 404'd and the wallet never got issuer metadata.
                        // Tenant-slug forms still match via the depth-1+ peel candidates.
                        tenantPathPolicy = TenantPathPolicy.LeadingSlug(maxDepth = 2, required = false),
                    ),
                endpoints = listOf(GetIssuerMetadataEndpointCommand.legacyPrefixDescriptorFor("")),
            )
    }
}
