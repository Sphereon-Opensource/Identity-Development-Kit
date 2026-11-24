/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Sends OID4VCI issuer notifications (OID4VCI 1.0 Section 11) after the interaction step that produced them has returned.
 *
 * Notifications are optional and neither the issuer nor the wallet relies on them: a delivered and stored credential
 * is the success. The step therefore never waits for one. [dispatch] starts the send in [scope] and returns at once,
 * so the step's outcome, returned state and duration are the same whether the notification succeeds, fails, takes
 * too long or is never sent.
 *
 * The default scope belongs to no session, so a send keeps running after the session of the step that started it
 * has closed. Each send is bounded by [timeout]; a send that fails or takes longer is dropped and recorded once in
 * the interaction diagnostics with its error code. There is no retry and nothing is persisted: the access token and
 * endpoint live only in the send's closure until the send ends.
 */
class Oid4vciIssuerNotificationDispatcher(
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
    private val timeout: Duration = DEFAULT_TIMEOUT,
) {
    fun dispatch(
        context: WalletInteractionContext,
        event: CredentialNotificationEvent,
        send: suspend () -> Oid4vciIssuerNotificationResult,
    ): Job {
        val diagnostics = context.diagnostics
        val sessionId = context.sessionId
        return scope.launch {
            val result =
                try {
                    withTimeoutOrNull(timeout) { send() } ?: failed("notification_timeout")
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Exception) {
                    failed("notification_exception", failure::class.simpleName ?: "Exception")
                }
            if (result is Oid4vciIssuerNotificationResult.Failed) {
                diagnostics.warn(
                    event = "oid4vci.${event.value}_notification.failed",
                    sessionId = sessionId,
                    details =
                        buildMap {
                            put("code", result.code)
                            put("providerErrorCode", result.arguments["providerErrorCode"] ?: "")
                            result.arguments["causeType"]?.let { put("causeType", it) }
                        },
                )
            }
        }
    }

    private fun failed(
        providerErrorCode: String,
        causeType: String? = null,
    ): Oid4vciIssuerNotificationResult.Failed =
        Oid4vciIssuerNotificationResult.Failed(
            code = WalletInteractionFailureCodes.OID4VCI_NOTIFICATION_FAILED,
            messageKey = "wallet.interaction.error.oid4vci_notification_failed",
            arguments =
                buildMap {
                    put("providerErrorCode", providerErrorCode)
                    causeType?.let { put("causeType", it) }
                },
        )

    companion object {
        val DEFAULT_TIMEOUT: Duration = 10.seconds

        /** One process-wide dispatcher, used when a composition root supplies none. */
        val shared: Oid4vciIssuerNotificationDispatcher by lazy { Oid4vciIssuerNotificationDispatcher() }
    }
}
