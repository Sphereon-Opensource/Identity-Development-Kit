/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.wallet.interaction.protocol.iso18013

import com.sphereon.wallet.interaction.WalletClaimDescriptor
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletCredentialSelectionRequest
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletRegistrationDecision

/**
 * Public ISO 18013 disclosure-execution contract.
 *
 * Lives in interaction-public so API-only holder-wiring can multibind executors without
 * depending on the iso18013 protocol implementation module.
 *
 * ISO/IEC 18013-5 asks the holder to consent to the data elements the reader requests, so an executor that can do so
 * receives the reader's DeviceRequest first ([receiveRequest]), the holder reviews it, and only then is a response sent
 * ([sendDeviceResponse]) or the reader told that nothing is shared ([refuse]).
 */
interface Iso18013DisclosureExecutor {
    /**
     * Connects to the reader and receives its DeviceRequest, before anything is shared. The request stays with the
     * executor for the [sendDeviceResponse] or [refuse] that follows in the same session. The default returns
     * [Iso18013RequestReceiveResult.NotSupported]: the request is then only read when the response is sent.
     */
    suspend fun receiveRequest(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Iso18013RequestReceiveResult = Iso18013RequestReceiveResult.NotSupported

    suspend fun sendDeviceResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Iso18013DisclosureExecutionResult

    /**
     * Tells the reader that the wallet shares nothing for its received request (ISO/IEC 18013-5 8.3.2.1.2.2: a
     * DeviceResponse with an error per requested document, sent in SessionData with status 20, session termination).
     */
    suspend fun refuse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Iso18013RefusalOutcome = Iso18013RefusalOutcome.NO_READER_SESSION

    companion object {
        val notConfigured: Iso18013DisclosureExecutor =
            object : Iso18013DisclosureExecutor {
                override suspend fun sendDeviceResponse(
                    context: WalletInteractionContext,
                    state: WalletInteractionState,
                ): Iso18013DisclosureExecutionResult =
                    Iso18013DisclosureExecutionResult.Failed(
                        code = WalletInteractionFailureCodes.ISO18013_EXECUTION_NOT_CONFIGURED,
                        messageKey = "wallet.interaction.error.iso18013_execution_not_configured",
                        retryable = true,
                    )
            }
    }
}

sealed class Iso18013DisclosureExecutionResult {
    data class Sent(
        val titleKey: String = "wallet.interaction.status.mdoc_shared",
    ) : Iso18013DisclosureExecutionResult()

    data class Sharing(
        val titleKey: String = "wallet.interaction.status.sharing",
    ) : Iso18013DisclosureExecutionResult()

    data class RedirectRequired(
        val redirectUri: String,
    ) : Iso18013DisclosureExecutionResult()

    data class Failed(
        val code: String,
        val messageKey: String,
        val retryable: Boolean = false,
        val arguments: Map<String, String> = emptyMap(),
    ) : Iso18013DisclosureExecutionResult()
}

/** The outcome of [Iso18013DisclosureExecutor.receiveRequest]. */
sealed class Iso18013RequestReceiveResult {
    /** The reader's request as the wallet reviewed it. */
    data class Received(
        val review: Iso18013RequestReview,
    ) : Iso18013RequestReceiveResult()

    /** This executor reads the request only when it sends the response. */
    data object NotSupported : Iso18013RequestReceiveResult()

    data class Failed(
        val code: String,
        val messageKey: String,
        val retryable: Boolean = false,
        val arguments: Map<String, String> = emptyMap(),
    ) : Iso18013RequestReceiveResult()
}

/**
 * A received DeviceRequest as the wallet reviewed it: one requirement per document request, the reader's trust resolved
 * with its reader authentication certificate and registration certificates, and the decision of the wallet provider's
 * relying-party policy. [selection] carries the registration outcome per requirement when the reader acts in the EUDI
 * Wallet ecosystem; otherwise [decision] is [WalletRegistrationDecision.PROCEED] and no registration is attached.
 */
data class Iso18013RequestReview(
    val selection: WalletCredentialSelectionRequest,
    val requestedClaims: List<WalletClaimDescriptor>,
    /** Trust resolved with the reader's certificates; null when the reader presented none. */
    val trust: WalletCounterpartyTrustSummary? = null,
    val decision: WalletRegistrationDecision = WalletRegistrationDecision.PROCEED,
    /** A registration certificate was presented but none could be accepted. */
    val registrationInvalid: Boolean = false,
    /** The reader authentication certificate as observed; null when the reader did not authenticate. */
    val readerCertificate: Iso18013ReaderCertificate? = null,
)

/**
 * The certificate a reader authenticated its request with (`readerAuth`), as the wallet observed it. Nothing here is a
 * trust result: [chain] is the presented path, leaf first, and the names are the leaf certificate's own subject.
 */
data class Iso18013ReaderCertificate(
    /** Base64 DER, the reader authentication certificate first. */
    val chain: List<String>,
    /** Subject organisation (`O`). */
    val organizationName: String? = null,
    /** Subject common name (`CN`). */
    val commonName: String? = null,
) {
    init {
        require(chain.isNotEmpty()) { "iso18013_reader_certificate_chain_empty" }
    }
}

/** Whether the reader was told that the wallet shares nothing. */
enum class Iso18013RefusalOutcome {
    /** The refusal was sent to the reader. */
    READER_INFORMED,

    /** There was no received request to answer, so nothing was sent. */
    NO_READER_SESSION,

    /** Sending the refusal failed. */
    NOT_DELIVERED,
}
