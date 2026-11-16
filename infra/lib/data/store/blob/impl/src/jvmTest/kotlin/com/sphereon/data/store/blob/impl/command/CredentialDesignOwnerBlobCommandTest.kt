package com.sphereon.data.store.blob.impl.command

import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.blob.command.*
import com.sphereon.data.store.blob.impl.TestSessionExecution
import java.lang.reflect.Proxy
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertTrue

class CredentialDesignOwnerBlobCommandTest {
    @Test fun genericMutationsRejectOwnerPathsBeforeCallingStorage() = runTest {
        val service = Proxy.newProxyInstance(BlobService::class.java.classLoader, arrayOf(BlobService::class.java)) { _, method, _ ->
            error("Storage must not be called: ${method.name}")
        } as BlobService
        val execution = object : com.sphereon.core.api.context.SessionExecution by TestSessionExecution() {
            override val conf = object : com.sphereon.core.api.context.ContextConfig {
                override val app: com.sphereon.core.api.conf.AppConfigService get() = error("unused")
                override val tenant: com.sphereon.core.api.conf.TenantConfigService get() = error("unused")
                override val principal: com.sphereon.core.api.conf.PrincipalConfigService get() = error("unused")
                override fun conf(level: com.sphereon.core.api.conf.ConfigLevel): com.sphereon.core.api.conf.ConfigService = error("unused")
            }
        }
        val reserved = BlobInfo(storeId = "memory", path = "/VC-DESIGNS//_CANONICAL/credentials/id.json", tenantId = "tenant")
        val legacy = BlobInfo(storeId = "memory", path = "vc-designs/_meta/credentials/id/record.json", tenantId = "tenant")
        val wallet = BlobInfo(storeId = "memory", path = "wallet-units/unit/issuance-secrets/token", tenantId = "tenant")
        assertTrue(com.sphereon.data.store.blob.isProtectedOwnerBlobPath("wallet-units./unit/profile"))
        assertTrue(com.sphereon.data.store.blob.isProtectedOwnerBlobPath("vc-designs./_canonical./credentials/id.json"))
        assertTrue(com.sphereon.data.store.blob.isProtectedOwnerBlobPath("wallet-units /unit/profile"))
        assertTrue(com.sphereon.data.store.blob.isUnsafeOwnerBlobPrefix("wallet-units."))
        assertTrue(com.sphereon.data.store.blob.isProtectedOwnerBlobPath("WALLET~1/unit/profile"))
        assertTrue(com.sphereon.data.store.blob.isProtectedOwnerBlobPath("wallet-units:alias/unit/profile"))
        val ordinary = BlobInfo(storeId = "memory", path = "ordinary/data", tenantId = "tenant")
        assertTrue(BlobStorePutCommand(execution, service).execute(BlobPutInput(reserved, "e30=")).isErr)
        assertTrue(BlobStoreDeleteCommand(execution, service).execute(BlobDeleteInput(legacy)).isErr)
        assertTrue(BlobStoreCopyCommand(execution, service).execute(BlobCopyInput(ordinary, reserved)).isErr)
        assertTrue(BlobStoreMoveCommand(execution, service).execute(BlobMoveInput(reserved, ordinary)).isErr)
        assertTrue(BlobStoreMoveCommand(execution, service).execute(BlobMoveInput(ordinary, reserved)).isErr)
        assertTrue(CasStoreCommand(execution, service).execute(CasStoreInput(reserved, "e30=")).isErr)
        assertTrue(BlobStoreGetCommand(execution, service).execute(BlobGetInput(wallet)).isErr)
        assertTrue(BlobStoreStatCommand(execution, service).execute(BlobStatInput(wallet)).isErr)
        assertTrue(BlobStoreCopyCommand(execution, service).execute(BlobCopyInput(wallet, ordinary)).isErr)
        assertTrue(BlobStoreListCommand(execution, service).execute(BlobListInput(ordinary)).isErr)
        assertTrue(BlobStoreListCommand(execution, service).execute(BlobListInput(ordinary, com.sphereon.data.store.blob.ListOptions(prefix = "wallet"))).isErr)
        assertTrue(MetadataSearchCommand(execution, service).execute(MetadataSearchInput(ordinary, com.sphereon.data.store.blob.MetadataSearchQuery())).isErr)
        assertTrue(!com.sphereon.data.store.blob.isUnsafeOwnerBlobPrefix("public/"))
        assertTrue(!com.sphereon.data.store.blob.isProtectedOwnerBlobPath("wallet-units-public/file"))
    }
}
