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

package com.sphereon.conf.theme.core.model

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.Serializable

/**
 * The hierarchical scope at which a theme definition applies.
 * Later scopes override earlier ones during resolution:
 * SYSTEM < PRODUCT < TENANT < TENANT_PRODUCT < APPLICATION < AUDIENCE < PRINCIPAL
 *
 * PRODUCT and TENANT_PRODUCT definitions require a [ThemeDefinition.productType];
 * APPLICATION definitions require a [ThemeDefinition.applicationId]; AUDIENCE definitions require a
 * [ThemeDefinition.audienceKey]; the other scopes carry none of these keys.
 *
 * PRODUCT holds the defaults a product ships with, below the tenant default. TENANT_PRODUCT holds
 * the tenant's own default for one product type, above the tenant default, so a tenant can brand
 * all instances of one product differently from its other applications.
 */
@JsExportCompat
@Serializable
enum class ThemeScope {
    /** Built-in system defaults (lowest priority) */
    SYSTEM,

    /** Defaults shipped with a product (authorization server, web wallet, portal, ...), keyed by product type, tenant agnostic */
    PRODUCT,

    /** The tenant default, applying to every application the tenant runs */
    TENANT,

    /** The tenant's default for every application of one product type, keyed by product type */
    TENANT_PRODUCT,

    /** The tenant's override for one deployed application instance, keyed by application id */
    APPLICATION,

    /**
     * The tenant's override for one audience of its applications, keyed by an opaque audience key the
     * tenant defines. Applies on top of the application layers whenever the caller names an audience.
     */
    AUDIENCE,

    /** Per-principal (user) overrides (highest priority) */
    PRINCIPAL,
}
