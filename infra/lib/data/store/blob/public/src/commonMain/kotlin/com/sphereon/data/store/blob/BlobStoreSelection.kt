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

package com.sphereon.data.store.blob

import com.sphereon.core.api.context.ContextConfig
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/**
 * Resolves the blob store a consumer uses from the consumer's own configuration key.
 *
 * Consumers inject this and call [requireStoreId] with their key (for example `asset.store-id`) when
 * they build a [BlobInfo]. The session binding reads the session configuration, see
 * [requireConfiguredBlobStoreId]; tests pass a fixed resolver such as `BlobStoreIdResolver { "memory" }`.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("BlobStoreIdResolver", exact = true)
fun interface BlobStoreIdResolver {
    /** The store id configured in [key]. Fails with an error naming [key] when it is not set. */
    fun requireStoreId(key: String): String
}

/**
 * The blob store a consumer is configured to use, read from [key] (for example `asset.store-id`).
 *
 * The blob service has no default store, so each consumer names its store in its own configuration
 * key. The principal configuration is consulted first, then the tenant and the application
 * configuration. A missing or blank key is a configuration error that names the key.
 */
fun ContextConfig.requireConfiguredBlobStoreId(key: String): String =
    configuredBlobStoreId(key)
        ?: throw IllegalStateException(
            "No blob store is configured for '$key'. Set '$key' to the id of a configured blob store (blob.stores.<id>).",
        )

/** The blob store configured in [key], or null when the key is not set. See [requireConfiguredBlobStoreId]. */
fun ContextConfig.configuredBlobStoreId(key: String): String? =
    sequenceOf(principal, tenant, app)
        .mapNotNull { config -> config.getPropertyAsString(key, null)?.trim()?.takeIf { it.isNotEmpty() } }
        .firstOrNull()
