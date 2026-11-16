/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.wallet.interaction.client.rest

import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.HttpAdapter
import com.sphereon.core.api.http.describe.EndpointAuthPolicy
import com.sphereon.core.api.http.describe.HttpAdapterDescription
import com.sphereon.core.api.http.describe.HttpAdapterDescriptorProvider
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.http.dispatch.HttpAdapterRouteMatch
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding

/**
 * A real HTTP redirect receiver for attended API clients. It has no interaction store,
 * signing authority or command registry. The browser retains the response until the
 * authenticated client submits it through the existing sensitive-input/action ceremony.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpAdapter>())
@StringKey(Oid4vciAuthorizationReceiptHttpAdapter.ID)
class Oid4vciAuthorizationReceiptHttpAdapter : HttpAdapter {
    override val id: String = ID
    override fun describe(): HttpAdapterDescription = receiptDescription()

    override suspend fun handleResolvedRequest(request: GenericHttpRequest, route: HttpAdapterRouteMatch): GenericHttpResponse {
        if (route.adapterId != ID || route.handlerCommandId != HANDLER_ID) {
            return GenericHttpResponse(404, receiptHeaders("text/plain; charset=utf-8"), "not_found")
        }
        return oid4vciAuthorizationReceipt(request)
    }

    companion object {
        const val ID = "wallet.interaction.authorization-receipt-http"
        const val HANDLER_ID = "wallet.interaction.authorization-receipt"
        const val BASE_PATH = "/api/wallet/interaction/v1/oid4vci"
    }
}

@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class Oid4vciAuthorizationReceiptHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = Oid4vciAuthorizationReceiptHttpAdapter.ID
    override fun describe(): HttpAdapterDescription = receiptDescription()
}

private fun receiptDescription() = HttpAdapterDescription(
    id = Oid4vciAuthorizationReceiptHttpAdapter.ID,
    mount = HttpAdapterMount(serverPrefix = "", adapterBasePath = Oid4vciAuthorizationReceiptHttpAdapter.BASE_PATH),
    endpoints = listOf(HttpEndpointDescriptor(
        method = HttpMethod.GET,
        pathPattern = Oid4vciAuthorizationReceiptHttpAdapter.BASE_PATH + "/callback",
        handlerCommandId = Oid4vciAuthorizationReceiptHttpAdapter.HANDLER_ID,
        operationId = "receiveWalletOid4vciAuthorizationResponse",
        produces = setOf(MediaType.Custom("text/html"), MediaType.TextPlain),
        authPolicy = EndpointAuthPolicy.PUBLIC,
        maxRequestBodyBytes = 0,
        tags = setOf("wallet-interaction"),
    )),
)

internal fun oid4vciAuthorizationReceipt(request: GenericHttpRequest): GenericHttpResponse {
    fun invalid() = GenericHttpResponse(400, receiptHeaders("text/plain; charset=utf-8"), "authorization_response_invalid")
    if (!request.method.equals("GET", ignoreCase = true)) {
        return GenericHttpResponse(405, receiptHeaders("text/plain; charset=utf-8") + ("Allow" to "GET"), "method_not_allowed")
    }
    val parameters = request.queryParameters
    if (parameters.size > 16 || parameters.entries.sumOf { it.key.length + (it.value?.length ?: 0) } > 32768 ||
        parameters.any { (key, value) -> key.any(::control) || value?.any(::control) == true }) return invalid()
    val state = parameters["state"]
    val code = parameters["code"]
    val error = parameters["error"]
    if (state.isNullOrBlank() || state.length > 4096 || (code != null) == (error != null) ||
        (code != null && (code.isBlank() || code.length > 16384)) ||
        (error != null && (error.isBlank() || error.length > 256)) ||
        (parameters["iss"]?.length ?: 0) > 2048 || (parameters["error_description"]?.length ?: 0) > 4096) return invalid()
    return GenericHttpResponse(200, receiptHeaders("text/html; charset=utf-8"), RECEIPT_PAGE)
}

private fun control(value: Char) = value.code < 0x20 || value.code in 0x7f..0x9f
private fun receiptHeaders(contentType: String) = mapOf(
    "Content-Type" to contentType,
    "Cache-Control" to "no-store",
    "Pragma" to "no-cache",
    "Referrer-Policy" to "no-referrer",
    "Content-Security-Policy" to "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options" to "nosniff",
)
private const val RECEIPT_PAGE = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Wallet</title></head>" +
    "<body><p>Authorization response received. Return to your wallet to continue.</p></body></html>"
