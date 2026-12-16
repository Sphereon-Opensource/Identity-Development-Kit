/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals

class WalletCredentialSelectionTest {
    @Test
    fun shouldBindTheExactSetWithVersionedBoundaries() {
        val selection = WalletCredentialDeletionSelection(listOf("b", "a"))
        assertEquals("sha256:98e090c5b3a68ab545ffcc91a90bd908d500c6789493e01a41e81f92ceb92433", selection.operationHash())
        assertEquals(selection.operationHash(), WalletCredentialDeletionSelection(listOf("a", "b")).operationHash())
        assertNotEquals(selection.operationHash(), WalletCredentialDeletionSelection(listOf("a", "c")).operationHash())
        assertNotEquals(
            WalletCredentialDeletionSelection(listOf("a:b", "c")).operationHash(),
            WalletCredentialDeletionSelection(listOf("a", "b:c")).operationHash(),
        )
        assertNotEquals(WalletCredentialDeletionApproval.operationHash("a"), selection.operationHash())
    }

    @Test
    fun shouldRequireTwoToOneHundredDistinctWellFormedIdsOnTheBatchRoute() {
        val ids = List(101) { "card-$it" }
        WalletCredentialDeletionSelection(ids.take(100))
        for (invalid in listOf(emptyList(), ids.take(1), ids, listOf("a", "a"), listOf("a", " "), listOf("a", "b\u0000"))) {
            assertFailsWith<IllegalArgumentException> { WalletCredentialDeletionSelection(invalid) }
        }
    }
}
