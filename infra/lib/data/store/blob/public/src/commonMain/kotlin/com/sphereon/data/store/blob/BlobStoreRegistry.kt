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

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat

/**
 * Registry that resolves [BlobStore] instances by scheme.
 *
 * Uses the set of [BlobStoreFactory] multibindings to find the right factory for a given scheme.
 */
@JsExportCompat
interface BlobStoreRegistry {
    @JsExportIgnoreCompat
    suspend fun resolve(config: BlobStoreConfigBase): BlobStore

    fun availableBackends(): List<String>
}
