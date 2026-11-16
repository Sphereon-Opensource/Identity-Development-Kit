@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)

package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.credential.design.config.CredentialDesignConfigProvider
import com.sphereon.data.store.credential.design.impl.DefaultCredentialDesignService
import com.sphereon.data.store.credential.design.impl.DesignExternalFetcher
import com.sphereon.data.store.credential.design.model.*
import com.sphereon.data.store.credential.design.persistence.*
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import java.lang.reflect.Proxy
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.uuid.Uuid

class BlobCredentialDesignServiceConcurrencyTest {
    @Test
    fun staleServiceUpdateCannotOverwriteAnInterveningWrite() = runTest {
        val blobs: BlobService = BlobCredentialDesignOwnerTest.MemoryBlobService()
        val owner = BlobStoreCredentialDesignRepository(blobs, testDesignStoreIds)
        val now = Clock.System.now()
        val initial = CredentialDesignRecord(id = Uuid.random(), tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(type = "Award")), credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC, type = "Award"),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
        owner.create(initial)
        val firstRead = CompletableDeferred<Unit>()
        val secondRead = CompletableDeferred<Unit>()
        val releaseSecond = CompletableDeferred<Unit>()
        var readCount = 0
        val coordinated = object : CredentialDesignRepository by owner, ConditionalCredentialDesignRepository {
            override suspend fun findById(tenantId: String, id: Uuid): CredentialDesignRecord? {
                val read = owner.findById(tenantId, id)
                if (++readCount == 1) { firstRead.complete(Unit); secondRead.await() }
                else { secondRead.complete(Unit); releaseSecond.await() }
                return read
            }
            override suspend fun updateIfUnchanged(expected: CredentialDesignRecord, candidate: CredentialDesignRecord) = owner.updateIfUnchanged(expected, candidate)
            override suspend fun deleteIfUnchanged(expected: CredentialDesignRecord) = owner.deleteIfUnchanged(expected)
        }
        val service = DefaultCredentialDesignService(
            credentialDesignRepository = coordinated, issuerDesignRepository = unused(), verifierDesignRepository = unused(),
            renderVariantRepository = unused(), sourceSnapshotRepository = unused(), derivedRenderHintsRepository = unused(),
            blobService = blobs, externalFetcher = unused<DesignExternalFetcher>(),
            configProvider = object : CredentialDesignConfigProvider { override fun getConfig() = CredentialDesignModuleConfig() },
            storeIds = testDesignStoreIds,
        )
        val first = async { service.updateCredentialDesign("tenant", initial.id, UpdateCredentialDesignInput(alias = "first")) }
        firstRead.await()
        val second = async { service.updateCredentialDesign("tenant", initial.id, UpdateCredentialDesignInput(alias = "second")) }
        assertTrue(first.await().isOk)
        releaseSecond.complete(Unit)
        val stale = second.await()
        assertTrue(stale.isErr)
        assertEquals(IdkError.ALREADY_EXISTS_ERROR().code, stale.error.code)
        assertEquals("first", owner.findById("tenant", initial.id)?.alias)
    }

    private inline fun <reified T : Any> unused(): T = Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { _, method, _ ->
        error("Unexpected dependency: ${T::class.simpleName}.${method.name}")
    } as T
}
