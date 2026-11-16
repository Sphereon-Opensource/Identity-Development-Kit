/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.presenter

import com.sphereon.wallet.interaction.WalletCredentialPreview
import com.sphereon.wallet.interaction.WalletCredentialReceipt
import com.sphereon.wallet.interaction.WalletCredentialReceiptChannel
import com.sphereon.wallet.interaction.WalletCredentialSealStatus
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletSealChainTrust
import com.sphereon.wallet.interaction.presenter.contracts.WalletInteractionScreenProjection
import com.sphereon.wallet.interaction.presenter.contracts.WalletSealChainTrustPresentation
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Instant

class WalletCredentialReceiptPresentationTest {
    @Test
    fun sealOfAFileImportIsProjectedSeparatelyFromChainTrust() {
        val signingTime = Instant.parse("2026-03-01T10:00:00Z")
        val receipt =
            WalletCredentialReceipt(
                sha256 = "a".repeat(64),
                channel = WalletCredentialReceiptChannel.FILE_IMPORT,
                receivedAt = Instant.parse("2026-11-06T09:00:00Z"),
                seal =
                    WalletCredentialSealStatus(
                        signatureValid = true,
                        chainTrust = WalletSealChainTrust.UNTRUSTED,
                        signingTime = signingTime,
                        level = "B-B",
                    ),
            )

        val presented = receivedReceipt(receipt)

        assertEquals(true, presented.receivedThroughFileImport)
        assertEquals(true, presented.sealSignatureValid)
        assertEquals(WalletSealChainTrustPresentation.UNTRUSTED, presented.sealChainTrust)
        assertNull(presented.sealTrustSource)
        assertEquals(signingTime, presented.sealSigningTime)
        assertEquals("B-B", presented.sealLevel)
    }

    @Test
    fun receiptWithoutASealLeavesEverySealFieldEmpty() {
        val presented =
            receivedReceipt(
                WalletCredentialReceipt(
                    sha256 = "b".repeat(64),
                    channel = WalletCredentialReceiptChannel.OID4VCI,
                    receivedAt = Instant.parse("2026-11-06T09:00:00Z"),
                ),
            )

        assertNull(presented.sealSignatureValid)
        assertNull(presented.sealChainTrust)
        assertNull(presented.sealLevel)
    }

    private fun receivedReceipt(receipt: WalletCredentialReceipt) =
        WalletScreenModelMapper
            .map(
                WalletInteractionState(
                    sessionId = WalletInteractionSessionId("receipt-presentation"),
                    walletUnitId = "wallet",
                    status = WalletInteractionStatus.Completed,
                    receivedCredentialPreview = listOf(WalletCredentialPreview(id = "credential-1", receipt = receipt)),
                ),
            ).projection
            .let { assertIs<WalletInteractionScreenProjection.Result>(it) }
            .receivedCredentials
            .single()
            .receipt
            .let { assertNotNull(it) }
}
