package com.sphereon.data.store.credential.design.impl.persistence

import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.blob.BlobStoreCapabilities
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertTrue

class BlobCredentialDesignReadinessTest {
    @Test fun ownerRequiresProtectedConditionalAtomicStorageBeforeOperations() = runTest {
        val memory = BlobCredentialDesignOwnerTest.MemoryBlobService()
        assertTrue(BlobStoreCredentialDesignRepository(memory, testDesignStoreIds).checkOwnerReadiness().isOk)
        val remote = object : BlobService by memory {
            override suspend fun getCapabilities(storeId: String) = BlobStoreCapabilities(supportsCopy = true, supportsListing = true)
        }
        assertTrue(BlobStoreCredentialDesignRepository(remote, testDesignStoreIds).checkOwnerReadiness().isErr)
        val unprotected = object : BlobService by memory {
            override suspend fun getCapabilities(storeId: String) = memory.getCapabilities(storeId).copy(supportsProtectedOwnerAccess = false)
        }
        assertTrue(BlobStoreCredentialDesignRepository(unprotected, testDesignStoreIds).checkOwnerReadiness().isErr)
        val noListing = object : BlobService by memory {
            override suspend fun getCapabilities(storeId: String) = memory.getCapabilities(storeId).copy(supportsListing = false)
        }
        assertTrue(BlobStoreCredentialDesignRepository(noListing, testDesignStoreIds).checkOwnerReadiness().isErr)
    }
}
