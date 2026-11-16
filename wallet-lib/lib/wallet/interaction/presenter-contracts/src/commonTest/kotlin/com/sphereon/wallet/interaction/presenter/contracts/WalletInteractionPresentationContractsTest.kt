/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.presenter.contracts

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class WalletInteractionPresentationContractsTest {
    private val json = Json { encodeDefaults = true }

    @Test
    fun rendererTranscriptAndFailureContainOnlyPresentationTypes() {
        val model =
            WalletScreenModel(
                sessionId = "session-1",
                revision = 2,
                flowKind = WalletInteractionFlowKindPresentation.CREDENTIAL_RECEIVE,
                status = WalletInteractionStatusPresentation.CREDENTIAL_OFFER_REVIEW,
                titleKey = "wallet.interaction.receive",
                projection =
                    WalletInteractionScreenProjection.Progress(
                        WalletInteractionStatusPresentation.CREDENTIAL_OFFER_REVIEW,
                    ),
            )
        val result =
            WalletInteractionPresentationActionResult.Rejected(
                WalletInteractionPresentationFailure(
                    code = "stale_revision",
                    messageKey = "wallet.interaction.action.rejected",
                    retryable = true,
                ),
            )

        val transcript = json.encodeToString(model)
        val failure = json.encodeToString<WalletInteractionPresentationActionResult>(result)

        assertEquals("session-1", model.sessionId)
        assertFalse("IdkError" in transcript + failure)
        assertFalse("ktor" in transcript + failure)
    }

    @Test
    fun credentialInfoAnnotationTextHasNeutralDisplayBounds() {
        val maximum = WalletCredentialInfoAnnotation(
            sectionId = "s".repeat(WalletCredentialInfoAnnotation.MAX_SECTION_ID_LENGTH),
            title = "t".repeat(WalletCredentialInfoAnnotation.MAX_TITLE_LENGTH),
            alternativeText = "a".repeat(WalletCredentialInfoAnnotation.MAX_ALTERNATIVE_TEXT_LENGTH),
            languageTag = "l".repeat(WalletCredentialInfoAnnotation.MAX_LANGUAGE_TAG_LENGTH),
        )
        assertTrue(maximum.isWithinDisplayBounds())

        assertFalse(WalletCredentialInfoAnnotation(sectionId = "s".repeat(WalletCredentialInfoAnnotation.MAX_SECTION_ID_LENGTH + 1)).isWithinDisplayBounds())
        assertFalse(WalletCredentialInfoAnnotation(title = "t".repeat(WalletCredentialInfoAnnotation.MAX_TITLE_LENGTH + 1)).isWithinDisplayBounds())
        assertFalse(WalletCredentialInfoAnnotation(alternativeText = "a".repeat(WalletCredentialInfoAnnotation.MAX_ALTERNATIVE_TEXT_LENGTH + 1)).isWithinDisplayBounds())
        assertFalse(WalletCredentialInfoAnnotation(languageTag = "l".repeat(WalletCredentialInfoAnnotation.MAX_LANGUAGE_TAG_LENGTH + 1)).isWithinDisplayBounds())
        assertFalse(WalletCredentialInfoAnnotation(title = " ").isWithinDisplayBounds())
    }
}
