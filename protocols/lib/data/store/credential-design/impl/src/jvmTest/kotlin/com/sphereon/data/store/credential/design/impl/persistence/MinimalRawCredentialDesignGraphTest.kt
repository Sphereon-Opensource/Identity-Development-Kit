@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)

package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.credential.design.CredentialDesignService
import com.sphereon.data.store.credential.design.config.CredentialDesignConfigProvider
import com.sphereon.data.store.credential.design.impl.DefaultCredentialDesignService
import com.sphereon.data.store.credential.design.impl.DesignExternalFetcher
import com.sphereon.data.store.credential.design.impl.DesignFetchResult
import com.sphereon.data.store.credential.design.model.*
import dev.zacsweers.metro.DependencyGraph
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.createGraphFactory
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

internal abstract class RawDesignTestScope

/** Explicit minimal Metro graph using the real service and blob owners, without semantic services. */
@DependencyGraph(RawDesignTestScope::class)
internal abstract class RawDesignTestGraph {
    abstract val designService: CredentialDesignService
    abstract val designRepository: BlobStoreCredentialDesignRepository

    @Provides
    @SingleIn(RawDesignTestScope::class)
    fun designRepository(blobs: BlobService): BlobStoreCredentialDesignRepository = BlobStoreCredentialDesignRepository(blobs, testDesignStoreIds)

    @Provides
    fun designService(blobs: BlobService, fetcher: DesignExternalFetcher, repository: BlobStoreCredentialDesignRepository): CredentialDesignService = DefaultCredentialDesignService(
        credentialDesignRepository = repository,
        issuerDesignRepository = BlobStoreIssuerDesignRepository(blobs, testDesignStoreIds),
        verifierDesignRepository = BlobStoreVerifierDesignRepository(blobs, testDesignStoreIds),
        renderVariantRepository = BlobStoreRenderVariantRepository(blobs, testDesignStoreIds),
        sourceSnapshotRepository = BlobStoreSourceSnapshotRepository(blobs, testDesignStoreIds),
        derivedRenderHintsRepository = BlobStoreDerivedRenderHintsRepository(blobs, testDesignStoreIds),
        blobService = blobs, externalFetcher = fetcher,
        configProvider = object : CredentialDesignConfigProvider { override fun getConfig() = CredentialDesignModuleConfig() },
        storeIds = testDesignStoreIds,
    )

    @DependencyGraph.Factory
    fun interface Factory {
        fun create(@Provides blobs: BlobService, @Provides fetcher: DesignExternalFetcher): RawDesignTestGraph
    }
}

class MinimalRawCredentialDesignGraphTest {
    @Test
    fun rawCreateAndEditRequireNoSemanticOrExternalService() = runTest {
        val blobs = BlobCredentialDesignOwnerTest.MemoryBlobService()
        val fetcher = object : DesignExternalFetcher {
            override suspend fun fetch(url: String, ifNoneMatch: String?, maxSizeBytes: Long): IdkResult<DesignFetchResult, IdkError> =
                error("Raw editing must not fetch external content")
        }
        val graph = createGraphFactory<RawDesignTestGraph.Factory>().create(blobs, fetcher)
        assertTrue(graph.designRepository.checkOwnerReadiness().isOk)
        val input = CreateCredentialDesignInput(
            bindings = listOf(DesignBinding(type = "Award")),
            credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "Award"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")),
        )
        val created = graph.designService.createCredentialDesign("tenant", input)
        assertTrue(created.isOk)
        val edited = graph.designService.updateCredentialDesign("tenant", created.value.id, UpdateCredentialDesignInput(alias = "edited"))
        assertTrue(edited.isOk)
        assertEquals("edited", graph.designService.getCredentialDesign("tenant", created.value.id).value.alias)

        val unsupported = object : BlobService by blobs {
            override suspend fun getCapabilities(storeId: String) = com.sphereon.data.store.blob.BlobStoreCapabilities.MINIMAL
        }
        val unavailableGraph = createGraphFactory<RawDesignTestGraph.Factory>().create(unsupported, fetcher)
        assertTrue(unavailableGraph.designRepository.checkOwnerReadiness().isErr)
        val unavailable = unavailableGraph.designService.createCredentialDesign("tenant", input)
        assertTrue(unavailable.isErr)
        assertEquals(IdkError.SERVICE_UNAVAILABLE_ERROR().code, unavailable.error.code)
    }
    @Test
    fun protectedRefreshDoesNotFetchOrStageSnapshots() = runTest {
        val memory = BlobCredentialDesignOwnerTest.MemoryBlobService()
        val id = kotlin.uuid.Uuid.random()
        val now = kotlin.time.Clock.System.now()
        val record = CredentialDesignRecord(id = id, tenantId = "tenant", hostingMode = DesignHostingMode.CACHED_EXTERNAL,
            credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:legacy"),
            bindings = listOf(DesignBinding(vct = "urn:legacy")),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Legacy")), createdAt = now, updatedAt = now)
        val path = "vc-designs/_meta/credentials/$id/record.json"
        memory.storeBlob(com.sphereon.data.store.blob.BlobInfo(storeId = "test", path = path, tenantId = "tenant"),
            kotlinx.serialization.json.Json.encodeToString(CredentialDesignRecord.serializer(), record).encodeToByteArray())
        var fetches = 0
        val fetcher = object : DesignExternalFetcher {
            override suspend fun fetch(url: String, ifNoneMatch: String?, maxSizeBytes: Long): IdkResult<DesignFetchResult, IdkError> {
                fetches++
                error("Protected refresh must not fetch")
            }
        }
        var auxiliaryWrites = 0
        val observed = object : BlobService by memory {
            override suspend fun storeBlob(target: com.sphereon.data.store.blob.BlobInfo, data: ByteArray,
                options: com.sphereon.data.store.blob.PutOptions): IdkResult<com.sphereon.data.store.blob.BlobDescriptor, IdkError> {
                if (target.path?.startsWith("vc-designs/_meta/snapshots/") == true) auxiliaryWrites++
                return memory.storeBlob(target, data, options)
            }
        }
        val graph = createGraphFactory<RawDesignTestGraph.Factory>().create(observed, fetcher)
        val result = graph.designService.refreshCredentialDesign("tenant", id)
        assertTrue(result.isErr)
        assertEquals(IdkError.FORBIDDEN_ERROR().code, result.error.code)
        assertEquals(0, fetches)
        assertEquals(0, auxiliaryWrites)

        val unsupported = object : BlobService by observed {
            override suspend fun getCapabilities(storeId: String) = com.sphereon.data.store.blob.BlobStoreCapabilities.MINIMAL
        }
        val unsupportedGraph = createGraphFactory<RawDesignTestGraph.Factory>().create(unsupported, fetcher)
        val unavailable = unsupportedGraph.designService.refreshCredentialDesign("tenant", id)
        assertTrue(unavailable.isErr)
        assertEquals(IdkError.SERVICE_UNAVAILABLE_ERROR().code, unavailable.error.code)
        assertEquals(0, fetches)
        assertEquals(0, auxiliaryWrites)
    }

}
