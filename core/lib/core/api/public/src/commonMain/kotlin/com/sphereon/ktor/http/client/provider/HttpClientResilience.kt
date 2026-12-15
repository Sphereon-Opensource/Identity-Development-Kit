/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.ktor.http.client.provider

import com.sphereon.core.api.context.SessionExecution
import com.sphereon.ktor.http.client.retry.ExplicitHttpRetry
import com.sphereon.ktor.http.client.retry.HttpRetry
import io.ktor.client.HttpClientConfig
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.api.Send
import io.ktor.client.plugins.api.createClientPlugin
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.utils.EmptyContent
import io.ktor.http.HttpMethod
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.io.IOException

private val timeoutLimitLogged = MutableStateFlow(false)

/** Darwin lacks a connect timeout. Browser fetch engines expose only a request deadline. */
fun HttpClientConfig<*>.installHttpResilience(
    execution: SessionExecution,
    options: HttpClientOptions,
    engineLimitation: String? = null,
) {
    if (engineLimitation != null && timeoutLimitLogged.compareAndSet(false, true)) {
        execution.log.logManager.withTag("HttpClientFactory").debug(engineLimitation)
    }

    fun setting(key: String): String? =
        execution.conf.tenant.getPropertyAsString("http.client.$key")
            ?: execution.conf.app.getPropertyAsString("http.client.$key")

    val connect = options.timeout?.connectMs ?: setting("timeout.connect.ms")?.toLong() ?: 10_000L
    val socket = options.timeout?.socketMs ?: setting("timeout.socket.ms")?.toLong() ?: 30_000L
    val request = options.timeout?.requestMs ?: setting("timeout.request.ms")?.toLong() ?: 60_000L
    val retries = options.retry?.maxRetries ?: setting("retry.max.retries")?.toInt() ?: 2
    val delay = options.retry?.delayMs ?: setting("retry.delay.ms")?.toLong() ?: 500L
    require(delay >= 0) { "HTTP retry delay must be non-negative" }

    val policy = HttpRetry()
        .withMaxRetries(retries)
        .withBackoff(initialMs = delay)
        .withMethods(HttpMethod.Get, HttpMethod.Head)
        .withRetryOnServerError()
        .withRetryAfterCap(request)
        .withRetryOnException { it is IOException && !it.isEgressRefusal() }
        .withOnRetry { _, trigger, _ ->
            if (trigger is HttpRetry.RetryTrigger.Status) trigger.response.cancel()
        }

    install(createClientPlugin("SafeHttpRetry") {
        on(Send) { original ->
            if (!policy.permits(original.method) || original.body !is EmptyContent ||
                original.hasSingleUseProof() || currentCoroutineContext()[ExplicitHttpRetry] != null
            ) return@on proceed(original)

            policy.execute(original.method) {
                // A failed attempt can cancel its execution context. Give each send its own job.
                val attempt = HttpRequestBuilder().takeFrom(original)
                val job = attempt.executionContext as CompletableJob
                original.executionContext.invokeOnCompletion { cause ->
                    if (cause == null) job.complete() else job.completeExceptionally(cause)
                }
                try {
                    proceed(attempt).response
                } catch (cancelled: CancellationException) {
                    // Ktor may cancel the individual send when the request deadline elapses.
                    currentCoroutineContext().ensureActive()
                    original.executionContext.ensureActive()
                    throw (cancelled.cause as? HttpRequestTimeoutException ?: cancelled)
                }
            }.call
        }
    })
    install(HttpTimeout) {
        connectTimeoutMillis = connect
        socketTimeoutMillis = socket
        requestTimeoutMillis = request
    }
}

// A read carrying a proof is only safe to repeat after the caller regenerates that proof.
private fun HttpRequestBuilder.hasSingleUseProof(): Boolean =
    headers["DPoP"] != null || headers["Signature"] != null || headers["Signature-Input"] != null ||
        headers["Authorization"]?.startsWith("DPoP ", ignoreCase = true) == true ||
        url.parameters.contains("nonce") || url.parameters.contains("proof")
