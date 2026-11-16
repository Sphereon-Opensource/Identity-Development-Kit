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

import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat

/**
 * Factory for creating [BlobStore] instances from configuration.
 *
 * Implementations are registered via DI multibinding (`@ContributesBinding(AppScope, multibinding = true)`).
 * Each factory handles a specific backend type (memory, filesystem, etc.) and receives
 * a typed [BlobStoreConfigBase] deserialized by the polymorphic config binder.
 */
@JsExportCompat
interface BlobStoreFactory {
    val backendId: String

    /** Prepare any durable owner state before returning a usable backend. */
    @JsExportIgnoreCompat
    suspend fun prepare(
        config: BlobStoreConfigBase,
        execution: SessionExecution? = null,
    ): BlobStore = create(config, execution)

    fun create(
        config: BlobStoreConfigBase,
        execution: SessionExecution? = null,
    ): BlobStore
}
