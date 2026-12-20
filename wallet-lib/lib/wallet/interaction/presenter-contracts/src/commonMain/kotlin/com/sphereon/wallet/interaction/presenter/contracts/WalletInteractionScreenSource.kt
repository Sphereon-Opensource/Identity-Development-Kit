/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.presenter.contracts

import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** Pure renderer port. Domain clients and protocol actions are adapted in the presenter module. */
interface WalletInteractionScreenSource {
    fun models(sessionId: String): StateFlow<WalletScreenModel>

    suspend fun dispatch(sessionId: String, intent: WalletScreenIntent): WalletInteractionPresentationActionResult

    /**
     * Dispatches [intent] bound to the exact [displayedRevision] captured from the rendered
     * [WalletScreenModel], returning distinguishable [WalletInteractionPresentationActionResult.Applied]
     * (including `replayed = true`), [WalletInteractionPresentationActionResult.Conflict], or
     * [WalletInteractionPresentationActionResult.Rejected] outcomes.
     */
    suspend fun dispatch(
        sessionId: String,
        intent: WalletScreenIntent,
        displayedRevision: Long,
        idempotencyKey: String = "screen:$sessionId:$displayedRevision:${intent.name.lowercase()}",
    ): WalletInteractionPresentationActionResult = dispatch(sessionId, intent)
}

@Serializable
data class WalletInteractionPresentationFailure(
    val code: String,
    val messageKey: String,
    val retryable: Boolean = false,
) {
    init {
        require(code.isNotBlank()) { "wallet_interaction_presentation_failure_code_blank" }
        requireScreenLocalizationKey("messageKey", messageKey)
    }
}

@Serializable
sealed interface WalletInteractionPresentationActionResult {
    @Serializable
    @SerialName("accepted")
    data object Accepted : WalletInteractionPresentationActionResult

    @Serializable
    @SerialName("applied")
    data class Applied(val replayed: Boolean = false) : WalletInteractionPresentationActionResult

    @Serializable
    @SerialName("conflict")
    data class Conflict(
        val expectedRevision: Long,
        val actualRevision: Long,
        val failure: WalletInteractionPresentationFailure =
            WalletInteractionPresentationFailure(
                code = "wallet_interaction_revision_conflict",
                messageKey = "wallet.interaction.error.revision_conflict",
                retryable = true,
            ),
    ) : WalletInteractionPresentationActionResult

    @Serializable
    @SerialName("rejected")
    data class Rejected(val failure: WalletInteractionPresentationFailure) : WalletInteractionPresentationActionResult
}
