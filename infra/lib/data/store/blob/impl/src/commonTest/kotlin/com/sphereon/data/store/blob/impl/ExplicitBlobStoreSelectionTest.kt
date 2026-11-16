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

package com.sphereon.data.store.blob.impl

import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.BlobStore
import com.sphereon.data.store.blob.BlobStoreConfigBase
import com.sphereon.data.store.blob.InMemoryBlobStoreConfig
import com.sphereon.data.store.blob.memory.InMemoryBlobBackingStorageImpl
import com.sphereon.data.store.blob.memory.InMemoryBlobStoreFactoryImpl
import com.sphereon.data.store.kv.InMemoryKvStoreConfig
import com.sphereon.data.store.kv.KvStoreScopeBinding
import com.sphereon.data.store.kv.memory.InMemoryKvBackingStorageImpl
import com.sphereon.data.store.kv.memory.InMemoryKvStoreFactoryImpl
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Every blob request names its store; the service never picks one by configuration order or name. */
class ExplicitBlobStoreSelectionTest {
    @Test
    fun configuredStoreIsAccepted() {
        assertEquals("default", requireConfiguredStoreId("default", arrayOf("vocabulary-sources", "default")))
    }

    @Test
    fun blankStoreIdIsRefused() {
        val failure = assertFailsWith<IllegalArgumentException> { requireConfiguredStoreId(" ", arrayOf("default")) }
        assertTrue(failure.message!!.contains("must name its store"), failure.message)
    }

    @Test
    fun unknownStoreIdIsRefusedNamingTheConfiguredStores() {
        val failure = assertFailsWith<IllegalArgumentException> { requireConfiguredStoreId("documents", arrayOf("vocabulary-sources", "default")) }
        assertTrue(failure.message!!.contains("'documents' is not configured"), failure.message)
        assertTrue(failure.message!!.contains("[default, vocabulary-sources]"), failure.message)
    }

    /**
     * A store id is a configuration key, and configuration keys are read back in their normalized form:
     * `blob-stores: wallet-interaction:` lists the store as `wallet.interaction`. A request that names the
     * store the way the configuration file spells it reaches that store, and keeps the name it used.
     */
    @Test
    fun aStoreNamedTheWayItsConfigurationKeyIsSpelledIsAccepted() {
        assertEquals("wallet-interaction", requireConfiguredStoreId("wallet-interaction", arrayOf("wallet.interaction")))
        assertEquals("wallet.interaction", requireConfiguredStoreId("wallet.interaction", arrayOf("wallet.interaction")))
        assertEquals("wallet.interaction", requireConfiguredStoreId("wallet.interaction", arrayOf("wallet-interaction")))
        assertFailsWith<IllegalArgumentException> { requireConfiguredStoreId("wallet-interactions", arrayOf("wallet.interaction")) }
    }

    /**
     * The enterprise blob service declares `vocabulary-sources` before `default`. A request reads the store
     * it names, whatever the configuration order, and a request for an unconfigured store fails.
     */
    @Test
    fun requestsReadTheStoreTheyNameRegardlessOfConfigurationOrder() = runTest {
        val factory = InMemoryBlobStoreFactoryImpl(InMemoryBlobBackingStorageImpl())
        val stores = linkedMapOf(
            "vocabulary-sources" to factory.create(InMemoryBlobStoreConfig(id = "vocabulary-sources")),
            "default" to factory.create(InMemoryBlobStoreConfig(id = "default")),
        )
        val tenant = "96a4eeae-6e14-4edd-8703-e2bd687476a1"
        val path = "assets/$tenant/brand/by-hash/80d0b5ba"
        assertTrue(
            stores.getValue("default").put(
                BlobInfo(storeId = "default", path = BlobTenantScope.scopePath(path, tenant)),
                "<svg/>".encodeToByteArray(),
            ).isOk,
        )

        val kvStore = InMemoryKvStoreFactoryImpl(InMemoryKvBackingStorageImpl())
            .create(InMemoryKvStoreConfig(id = KvBlobMetadataIndex.STORE_ID, scopeBinding = KvStoreScopeBinding.APP))
        val service = DefaultBlobService(
            blobStoreService = object : BlobStoreService {
                override fun getStoreIds(): Array<String> = stores.keys.toTypedArray()
                override fun getStoreConfig(storeId: String): BlobStoreConfigBase = InMemoryBlobStoreConfig(id = storeId)
                override suspend fun getStore(storeId: String): BlobStore = stores.getValue(storeId)
            },
            metadataIndex = KvBlobMetadataIndex(TestKvStoreService(kvStore)),
            retentionPolicyService = DefaultRetentionPolicyService(),
            tempUrlPolicy = com.sphereon.data.store.blob.DefaultTempUrlPolicy(),
            eventService = TestSessionEventService(),
            execution = TestSessionExecution(),
        )

        val read = service.getBlob(BlobInfo(storeId = "default", path = path, tenantId = tenant))
        assertTrue(read.isOk, "the named store must serve the blob: ${if (read.isErr) read.error else ""}")
        assertEquals("<svg/>", read.value.data.decodeToString())
        assertEquals("default", read.value.descriptor.storeId)

        assertTrue(service.getBlob(BlobInfo(storeId = "vocabulary-sources", path = path, tenantId = tenant)).isErr)
        assertFailsWith<IllegalArgumentException> { service.getBlob(BlobInfo(storeId = "documents", path = path, tenantId = tenant)) }
        assertFailsWith<IllegalArgumentException> { service.getCapabilities("documents") }
    }
}
