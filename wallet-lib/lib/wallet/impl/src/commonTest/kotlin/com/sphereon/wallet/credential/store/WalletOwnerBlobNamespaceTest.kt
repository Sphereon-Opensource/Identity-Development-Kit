/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.wallet.credential.store

import com.sphereon.data.store.blob.isProtectedOwnerBlobPath
import com.sphereon.wallet.credential.*
import kotlin.test.Test
import kotlin.test.assertTrue

class WalletOwnerBlobNamespaceTest {
    @Test
    fun generatedWalletOwnerPathsRemainProtectedFromGenericBlobCommands() {
        val paths = listOf(
            walletUnitPath("unit"), walletStorageProfilePath("unit"),
            walletCredentialRecordEnvelopePath("unit", "record"), walletCredentialMetadataPath("unit", "record"),
            walletCredentialInstanceBodyPath("unit", "record", "instance") + "-digest",
            walletIssuanceSessionPath("unit", "session"), walletDeferredAccessTokenPath("unit", "session"),
            walletRefreshTokenPath("unit", "record"),
        )
        paths.forEach { assertTrue(isProtectedOwnerBlobPath(it), "Wallet owner path is unprotected: $it") }
    }
}
