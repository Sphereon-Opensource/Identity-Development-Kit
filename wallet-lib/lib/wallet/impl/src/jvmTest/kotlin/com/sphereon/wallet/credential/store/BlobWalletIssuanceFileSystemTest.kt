/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.wallet.credential.store

import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.fs.FileSystemBlobStoreFactoryImpl
import com.sphereon.data.store.blob.FileSystemBlobStoreConfig
import com.sphereon.data.store.blob.FileSystemAtomicPreparation
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.IssuanceSession
import com.sphereon.wallet.credential.IssuanceSessionStatus
import com.sphereon.wallet.credential.walletIssuanceSessionPath
import java.nio.file.Files
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Instant

class BlobWalletIssuanceFileSystemTest {
    private suspend fun prepared(root: java.nio.file.Path, source: java.nio.file.Path) =
        FileSystemBlobStoreFactoryImpl().prepare(FileSystemBlobStoreConfig(
            id = "issuance", rootDir = source.toString(), atomicPreparation = FileSystemAtomicPreparation(
                targetRootDir = root.resolve("target").toString(), ownerJournalPath = root.resolve("owner.sqlite").toString(),
                migrationId = "issuance-v1",
            ),
        ))

    @Test
    fun failedLegacyFileSystemSessionCanBeDeletedAndItsIdReused() = runTest {
        val root = Files.createTempDirectory("wallet-issuance-legacy")
        val source = Files.createDirectory(root.resolve("source"))
        val path = walletIssuanceSessionPath("unit", "session")
        val legacyToken = source.resolve("default/$path/access-token")
        Files.createDirectories(legacyToken.parent)
        Files.writeString(legacyToken, "old-access")
        Files.writeString(legacyToken.resolveSibling("access-token.meta.json"), """{"revision":1}""")
        val blobs = createWalletUnitBlobService(prepared(root, source))
        val store = BlobWalletIssuanceSessionStore(blobs, testWalletStoreIds)
        val deleted = store.deleteSession("unit", "session")
        assertTrue(deleted.isOk, deleted.toString())
        assertTrue(deleted.value)
        assertTrue(blobs.storeBlob(BlobInfo(storeId = "memory", path = path), "new-session-record".encodeToByteArray()).isOk)
        assertTrue(store.storeDeferredAccessToken("unit", "session", "new-access").isOk)
        assertEquals("new-access", store.getDeferredAccessToken("unit", "session").value)
        assertEquals("old-access", Files.readString(legacyToken))
    }

    @Test
    fun sessionAndItsSecretsCoexistOnDiskAndCanBeReadAfterReopening() = runTest {
        val root = Files.createTempDirectory("wallet-issuance-storage")
        val source = Files.createDirectory(root.resolve("source"))
        suspend fun open() = BlobWalletIssuanceSessionStore(createWalletUnitBlobService(prepared(root, source)), testWalletStoreIds)
        val store = open()
        val session = IssuanceSession(
            id = "same-session-and-record-id",
            walletUnitId = "unit",
            issuerRef = IdentifierRef(IdentifierType.DID, "did:example:issuer"),
            credentialIssuerUrl = "https://issuer.example",
            credentialConfigurationId = "credential",
            status = IssuanceSessionStatus.DEFERRED,
            createdAt = Instant.fromEpochSeconds(100),
            updatedAt = Instant.fromEpochSeconds(100),
        )
        assertTrue(store.storeDeferredAccessToken("unit", session.id, "synthetic-access-token").isOk)
        assertTrue(store.storeRefreshToken("unit", session.id, "synthetic-refresh-token").isOk)
        val put = store.putSession("unit", session)
        assertTrue(put.isOk, put.toString())
        assertEquals(listOf(session), store.listSessions("unit", emptySet()).value)
        val reopened = open()
        assertEquals(session, reopened.getSession("unit", session.id).value)
        assertEquals("synthetic-access-token", reopened.getDeferredAccessToken("unit", session.id).value)
        assertEquals("synthetic-refresh-token", reopened.getRefreshToken("unit", session.id).value)
        assertTrue(reopened.deleteSession("unit", session.id).value)
        assertEquals(null, reopened.getSession("unit", session.id).value)
        assertEquals(null, reopened.getDeferredAccessToken("unit", session.id).value)
        assertEquals("synthetic-refresh-token", reopened.getRefreshToken("unit", session.id).value)
    }

    @Test
    fun existingKeyValueSecretsRemainReadableAndNewValuesTakePrecedence() = runTest {
        val blobs = createWalletUnitBlobService()
        val legacy = walletIssuanceSessionPath("unit", "session")
        assertTrue(blobs.storeBlob(BlobInfo(storeId = "memory", path = "$legacy/access-token"), "old-access".encodeToByteArray()).isOk)
        assertTrue(blobs.storeBlob(BlobInfo(storeId = "memory", path = "$legacy/refresh-token"), "old-refresh".encodeToByteArray()).isOk)
        val store = BlobWalletIssuanceSessionStore(blobs, testWalletStoreIds)
        assertEquals("old-access", store.getDeferredAccessToken("unit", "session").value)
        assertEquals("old-refresh", store.getRefreshToken("unit", "session").value)
        assertTrue(store.storeDeferredAccessToken("unit", "session", "new-access").isOk)
        assertEquals("new-access", store.getDeferredAccessToken("unit", "session").value)
        assertTrue(store.deleteSession("unit", "session").isOk)
        assertEquals(null, store.getDeferredAccessToken("unit", "session").value)
    }
}
