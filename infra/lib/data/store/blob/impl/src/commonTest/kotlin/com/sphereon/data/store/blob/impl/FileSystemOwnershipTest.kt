/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob.impl

import com.sphereon.data.store.blob.BlobStoreConfigBase
import com.sphereon.data.store.blob.FileSystemAtomicPreparation
import com.sphereon.data.store.blob.FileSystemBlobStoreConfig
import kotlin.test.Test
import kotlin.test.assertFailsWith

class FileSystemOwnershipTest {
    @Test
    fun nestedStoresRequireExplicitChildExclusionAndDistinctOwners() {
        val parent = FileSystemBlobStoreConfig(id = "parent", rootDir = "/data/shared", atomicPreparation =
            FileSystemAtomicPreparation("/data/parent-target", "/data/parent-owner.sqlite", "parent"))
        val child = FileSystemBlobStoreConfig(id = "child", rootDir = "/data/shared/child", atomicPreparation =
            FileSystemAtomicPreparation("/data/child-target", "/data/child-owner.sqlite", "child"))
        assertFailsWith<IllegalArgumentException> { validateFilesystemOwnership(arrayOf<BlobStoreConfigBase>(parent, child)) }
        val declared = parent.copy(atomicPreparation = parent.atomicPreparation!!.copy(excludedPrefixes = listOf("child")))
        validateFilesystemOwnership(arrayOf<BlobStoreConfigBase>(declared, child))
        assertFailsWith<IllegalArgumentException> {
            validateFilesystemOwnership(arrayOf<BlobStoreConfigBase>(declared, child.copy(atomicPreparation = child.atomicPreparation!!.copy(ownerJournalPath = "/data/parent-owner.sqlite"))))
        }
        val windowsParent = parent.copy(rootDir = "C:/Data/Shared", atomicPreparation = parent.atomicPreparation!!.copy(targetRootDir = "C:/Targets/Parent", ownerJournalPath = "C:/Journals/parent.sqlite"))
        val windowsChild = child.copy(rootDir = "c:/data/shared/Child", atomicPreparation = child.atomicPreparation!!.copy(targetRootDir = "C:/Targets/Child", ownerJournalPath = "C:/Journals/child.sqlite"))
        assertFailsWith<IllegalArgumentException> { validateFilesystemOwnership(arrayOf<BlobStoreConfigBase>(windowsParent, windowsChild)) }
        assertFailsWith<IllegalArgumentException> { validateFilesystemOwnership(arrayOf<BlobStoreConfigBase>(parent.copy(rootDir = "/data/x/../shared"), child)) }
    }
}
