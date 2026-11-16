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

import com.sphereon.core.api.conf.AppConfigService
import com.sphereon.core.api.http.command.TenantPathPolicy
import com.sphereon.core.api.http.describe.HttpAdapterDescription
import com.sphereon.core.api.http.describe.HttpAdapterDescriptorProvider
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.openid.oid4vci.issuer.impl.http.Oid4vciIssuerProtocolHttpAdapter
import com.sphereon.openid.oid4vci.issuer.impl.http.command.GetCredentialInvitePageEndpointCommand
import com.sphereon.openid.oid4vci.issuer.impl.http.command.GetCredentialOfferEndpointCommand
import com.sphereon.openid.oid4vci.issuer.impl.http.command.GetIssuerControllerDocumentEndpointCommand
import com.sphereon.openid.oid4vci.issuer.impl.http.command.HandleCredentialEndpointCommand
import com.sphereon.openid.oid4vci.issuer.impl.http.command.HandleDeferredCredentialEndpointCommand
import com.sphereon.openid.oid4vci.issuer.impl.http.command.HandleNotificationEndpointCommand
import com.sphereon.openid.oid4vci.issuer.impl.http.command.IssueNonceEndpointCommand
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * AppScope descriptor provider for [Oid4vciIssuerProtocolHttpAdapter].
 *
 * Provides metadata about the issuer protocol endpoints so the
 * HttpAdapterCatalog can route incoming requests to this adapter.
 *
 * Endpoints are mounted at root by default and under the configured protocol base path when
 * `oid4vci.issuer.protocol.base-path` is set.
 *
 * - GET {basePath}/credentials/offers/{offerId}
 * - POST {basePath}/nonce
 * - POST {basePath}/credential
 * - POST {basePath}/deferredCredential
 * - POST {basePath}/notification
 *
 * (SD-JWT VC type metadata moved to the public `/public/schema/vct/{vctId}` hosting adapter — see
 * [com.sphereon.openid.oid4vci.issuer.impl.http.VctHostingHttpAdapter].)
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class Oid4vciIssuerProtocolDescriptorProvider(
    appConfig: AppConfigService,
) : HttpAdapterDescriptorProvider {
    override val id: String = Oid4vciIssuerProtocolHttpAdapter.ID

    // Must match the adapter's runtime mount: empty (root) by default; the same config
    // key drives both so catalog routing and execution stay aligned.
    private val basePath = Oid4vciIssuerProtocolHttpAdapter.resolveBasePath(appConfig)

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount =
                HttpAdapterMount(
                    serverPrefix = "",
                    adapterBasePath = basePath,
                    tenantPathPolicy = TenantPathPolicy.LeadingSlug(maxDepth = 2),
                ),
            endpoints =
                listOf(
                    GetIssuerControllerDocumentEndpointCommand.ENDPOINT,
                    GetCredentialInvitePageEndpointCommand.ENDPOINT,
                    GetCredentialInvitePageEndpointCommand.INSTANCE_ENDPOINT,
                    GetCredentialOfferEndpointCommand.ENDPOINT,
                    IssueNonceEndpointCommand.ENDPOINT,
                    HandleCredentialEndpointCommand.ENDPOINT,
                    HandleDeferredCredentialEndpointCommand.ENDPOINT,
                    HandleNotificationEndpointCommand.ENDPOINT,
                ).map { endpoint ->
                    endpoint.copy(
                        pathPatterns = endpoint.pathPatterns.map { path ->
                            if (path == "/") basePath.ifEmpty { "/" } else basePath + path
                        },
                    )
                },
        )
}
