/*
 * Copyright 2023-2026 Sphereon International B.V.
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

package com.sphereon.conf.theme.core.resolve

import com.sphereon.conf.theme.core.model.Application
import com.sphereon.conf.theme.core.model.ProductType
import com.sphereon.conf.theme.core.model.ThemeDefinition
import com.sphereon.conf.theme.core.model.ThemeScope
import com.sphereon.conf.theme.core.model.ThemeVariant
import com.sphereon.conf.theme.core.store.InMemoryThemeStore
import com.sphereon.conf.theme.core.token.buildTokens
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class DefaultThemeResolverLayeringTest {
    private val tenant = "acme"
    private val applicationId = "app-1"

    private suspend fun storeWithApplication(): InMemoryThemeStore {
        val store = InMemoryThemeStore()
        store.saveApplication(
            tenant,
            Application(
                applicationId = applicationId,
                tenantId = tenant,
                productType = ProductType.WEB_WALLET,
                name = "Customer Wallet",
            ),
        )
        return store
    }

    private fun definition(
        id: String,
        scope: ThemeScope,
        primary: String,
        variant: ThemeVariant? = null,
        productType: ProductType? = null,
        applicationId: String? = null,
    ): ThemeDefinition =
        ThemeDefinition(
            id = id,
            name = id,
            scope = scope,
            variant = variant,
            productType = productType,
            applicationId = applicationId,
            tokens = buildTokens { color("color.primary", primary) },
        )

    @Test
    fun productScopeBeatsSystemBaseline() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("product", ThemeScope.PRODUCT, "#101010", productType = ProductType.WEB_WALLET))

            val resolved = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId)

            assertEquals("#101010", resolved.tokens["color.primary"])
        }

    @Test
    fun tenantScopeBeatsProductScope() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("product", ThemeScope.PRODUCT, "#101010", productType = ProductType.WEB_WALLET))
            store.saveDefinition(tenant, definition("tenant", ThemeScope.TENANT, "#202020"))

            val resolved = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId)

            assertEquals("#202020", resolved.tokens["color.primary"])
        }

    @Test
    fun tenantProductScopeSitsBetweenTenantAndApplication() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("tenant", ThemeScope.TENANT, "#202020"))
            store.saveDefinition(
                tenant,
                definition("tenant-product", ThemeScope.TENANT_PRODUCT, "#252525", productType = ProductType.WEB_WALLET),
            )
            val resolver = DefaultThemeResolver(store)

            assertEquals("#252525", resolver.resolve(tenant, applicationId = applicationId).tokens["color.primary"])
            assertEquals("#202020", resolver.resolve(tenant).tokens["color.primary"])

            store.saveDefinition(tenant, definition("application", ThemeScope.APPLICATION, "#303030", applicationId = applicationId))
            assertEquals("#303030", resolver.resolve(tenant, applicationId = applicationId).tokens["color.primary"])
        }

    @Test
    fun applicationScopeBeatsTenantScope() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("tenant", ThemeScope.TENANT, "#202020"))
            store.saveDefinition(tenant, definition("application", ThemeScope.APPLICATION, "#303030", applicationId = applicationId))

            val resolved = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId)

            assertEquals("#303030", resolved.tokens["color.primary"])
        }

    @Test
    fun variantSpecificBeatsVariantNullWithinLayer() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("tenant", ThemeScope.TENANT, "#202020"))
            store.saveDefinition(tenant, definition("tenant-dark", ThemeScope.TENANT, "#202021", variant = ThemeVariant.DARK))

            val resolved = DefaultThemeResolver(store).resolve(tenant, variant = ThemeVariant.DARK)

            assertEquals("#202021", resolved.tokens["color.primary"])
        }

    @Test
    fun variantSpecificLayerDoesNotApplyToOtherVariants() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("tenant", ThemeScope.TENANT, "#202020"))
            store.saveDefinition(tenant, definition("tenant-dark", ThemeScope.TENANT, "#202021", variant = ThemeVariant.DARK))

            val resolvedLight = DefaultThemeResolver(store).resolve(tenant, variant = ThemeVariant.LIGHT)
            val resolvedCommon = DefaultThemeResolver(store).resolve(tenant)

            assertEquals("#202020", resolvedLight.tokens["color.primary"])
            assertEquals("#202020", resolvedCommon.tokens["color.primary"])
        }

    @Test
    fun applicationVariantSpecificBeatsEveryLowerLayer() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("product", ThemeScope.PRODUCT, "#101010", productType = ProductType.WEB_WALLET))
            store.saveDefinition(
                tenant,
                definition("product-dark", ThemeScope.PRODUCT, "#101011", variant = ThemeVariant.DARK, productType = ProductType.WEB_WALLET),
            )
            store.saveDefinition(tenant, definition("tenant", ThemeScope.TENANT, "#202020"))
            store.saveDefinition(tenant, definition("tenant-dark", ThemeScope.TENANT, "#202021", variant = ThemeVariant.DARK))
            store.saveDefinition(tenant, definition("application", ThemeScope.APPLICATION, "#303030", applicationId = applicationId))
            store.saveDefinition(
                tenant,
                definition("application-dark", ThemeScope.APPLICATION, "#303031", variant = ThemeVariant.DARK, applicationId = applicationId),
            )

            val resolved = DefaultThemeResolver(store).resolve(tenant, variant = ThemeVariant.DARK, applicationId = applicationId)

            assertEquals("#303031", resolved.tokens["color.primary"])
        }

    @Test
    fun productAndApplicationLayersAreSkippedWithoutApplicationId() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("product", ThemeScope.PRODUCT, "#101010", productType = ProductType.WEB_WALLET))
            store.saveDefinition(tenant, definition("application", ThemeScope.APPLICATION, "#303030", applicationId = applicationId))

            val resolved = DefaultThemeResolver(store).resolve(tenant)
            val baselineOnly = DefaultThemeResolver(InMemoryThemeStore()).resolve(tenant)

            assertEquals(baselineOnly.tokens["color.primary"], resolved.tokens["color.primary"])
        }

    @Test
    fun productLayerUsesTheApplicationsProductType() =
        runTest {
            val store = storeWithApplication()
            store.saveDefinition(tenant, definition("product-wallet", ThemeScope.PRODUCT, "#101010", productType = ProductType.WEB_WALLET))
            store.saveDefinition(tenant, definition("product-portal", ThemeScope.PRODUCT, "#404040", productType = ProductType.PORTAL))

            val resolved = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId)

            assertEquals("#101010", resolved.tokens["color.primary"])
        }

    @Test
    fun resolvedThemeCarriesTenantAndApplicationIds() =
        runTest {
            val store = storeWithApplication()

            val withApplication = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId)
            val withoutApplication = DefaultThemeResolver(store).resolve(tenant)

            assertEquals(tenant, withApplication.tenantId)
            assertEquals(applicationId, withApplication.applicationId)
            assertEquals(tenant, withoutApplication.tenantId)
            assertNull(withoutApplication.applicationId)
        }

    private fun layer(
        id: String,
        scope: ThemeScope,
        tokens: Map<String, String>,
        variant: ThemeVariant? = null,
        productType: ProductType? = null,
        applicationId: String? = null,
        audienceKey: String? = null,
    ): ThemeDefinition =
        ThemeDefinition(
            id = id,
            name = id,
            scope = scope,
            variant = variant,
            productType = productType,
            applicationId = applicationId,
            audienceKey = audienceKey,
            tokens = buildTokens { tokens.forEach { (key, value) -> color(key, value) } },
        )

    /** Tenant, tenant product default, application and audience layers, each setting a different subset of keys. */
    private suspend fun storeWithEveryOverrideLayer(): InMemoryThemeStore {
        val store = storeWithApplication()
        store.saveDefinition(
            tenant,
            layer(
                "tenant",
                ThemeScope.TENANT,
                mapOf("color.primary" to "#100000", "color.secondary" to "#100001", "color.surface" to "#100002", "color.error" to "#100003"),
            ),
        )
        store.saveDefinition(
            tenant,
            layer(
                "tenant-product",
                ThemeScope.TENANT_PRODUCT,
                mapOf("color.primary" to "#200000", "color.secondary" to "#200001", "color.surface" to "#200002"),
                productType = ProductType.WEB_WALLET,
            ),
        )
        store.saveDefinition(
            tenant,
            layer(
                "application",
                ThemeScope.APPLICATION,
                mapOf("color.primary" to "#300000", "color.secondary" to "#300001"),
                applicationId = applicationId,
            ),
        )
        store.saveDefinition(
            tenant,
            layer("audience-members", ThemeScope.AUDIENCE, mapOf("color.primary" to "#400000"), audienceKey = "members"),
        )
        return store
    }

    @Test
    fun audienceLayerSitsAboveApplicationAndReplacesOnlyWhatItSets() =
        runTest {
            val resolved = DefaultThemeResolver(storeWithEveryOverrideLayer())
                .resolve(tenant, applicationId = applicationId, audienceKey = "members")

            assertEquals("#400000", resolved.tokens["color.primary"], "audience sets primary")
            assertEquals("#300001", resolved.tokens["color.secondary"], "application keeps secondary")
            assertEquals("#200002", resolved.tokens["color.surface"], "tenant product default keeps surface")
            assertEquals("#100003", resolved.tokens["color.error"], "tenant keeps error")
            assertEquals("members", resolved.audienceKey)
        }

    @Test
    fun withoutAudienceKeyTheAudienceLayerIsSkipped() =
        runTest {
            val resolved = DefaultThemeResolver(storeWithEveryOverrideLayer()).resolve(tenant, applicationId = applicationId)

            assertEquals("#300000", resolved.tokens["color.primary"])
            assertEquals("#300001", resolved.tokens["color.secondary"])
            assertEquals("#200002", resolved.tokens["color.surface"])
            assertEquals("#100003", resolved.tokens["color.error"])
            assertNull(resolved.audienceKey)
        }

    @Test
    fun audienceWithoutStoredOverrideResolvesLikeNoAudience() =
        runTest {
            val store = storeWithEveryOverrideLayer()
            val withUnknownAudience = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId, audienceKey = "visitors")
            val withoutAudience = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId)

            assertEquals(withoutAudience.tokens, withUnknownAudience.tokens)
        }

    @Test
    fun audienceLayerAppliesWithoutApplication() =
        runTest {
            val resolved = DefaultThemeResolver(storeWithEveryOverrideLayer()).resolve(tenant, audienceKey = "members")

            assertEquals("#400000", resolved.tokens["color.primary"])
            assertEquals("#100001", resolved.tokens["color.secondary"], "tenant keeps secondary without an application")
        }

    @Test
    fun audienceVariantSpecificBeatsAudienceCommonAndPrincipalStaysOnTop() =
        runTest {
            val store = storeWithEveryOverrideLayer()
            store.saveDefinition(
                tenant,
                layer(
                    "audience-members-dark",
                    ThemeScope.AUDIENCE,
                    mapOf("color.primary" to "#400001"),
                    variant = ThemeVariant.DARK,
                    audienceKey = "members",
                ),
            )
            val resolver = DefaultThemeResolver(store)

            assertEquals(
                "#400001",
                resolver.resolve(tenant, variant = ThemeVariant.DARK, applicationId = applicationId, audienceKey = "members").tokens["color.primary"],
            )

            store.saveDefinition(tenant, layer("principal", ThemeScope.PRINCIPAL, mapOf("color.primary" to "#500000")))
            assertEquals(
                "#500000",
                resolver.resolve(tenant, applicationId = applicationId, principalId = "user-1", audienceKey = "members").tokens["color.primary"],
            )
        }

    @Test
    fun audienceLayerOfAnotherAudienceDoesNotApply() =
        runTest {
            val store = storeWithEveryOverrideLayer()
            store.saveDefinition(
                tenant,
                layer("audience-guests", ThemeScope.AUDIENCE, mapOf("color.secondary" to "#600000"), audienceKey = "guests"),
            )

            val resolved = DefaultThemeResolver(store).resolve(tenant, applicationId = applicationId, audienceKey = "members")

            assertEquals("#400000", resolved.tokens["color.primary"])
            assertEquals("#300001", resolved.tokens["color.secondary"])
        }
}
