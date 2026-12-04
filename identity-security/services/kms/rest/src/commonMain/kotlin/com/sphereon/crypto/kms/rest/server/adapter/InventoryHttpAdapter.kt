/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.HttpAdapter
import com.sphereon.core.api.http.RoutedHttpAdapter
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.http.describe.httpRoutes
import com.sphereon.core.api.http.response.errorResponse
import com.sphereon.core.api.http.response.jsonResponse
import com.sphereon.crypto.core.agility.AlgorithmPolicyStatus
import com.sphereon.crypto.core.agility.CryptoInventoryAssetKind
import com.sphereon.crypto.core.agility.GetCryptoInventoryArgs
import com.sphereon.crypto.core.agility.GetCryptoInventoryCommand
import com.sphereon.crypto.core.agility.QuantumReadinessVerdict
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json

/** Thin HTTP adapter exposing GET /inventory backed by [GetCryptoInventoryCommand]. */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpAdapter>())
@StringKey(InventoryHttpAdapter.ID)
@ExposeImplBinding
class InventoryHttpAdapter(
    private val getCryptoInventoryCommand: GetCryptoInventoryCommand,
) : RoutedHttpAdapter() {
    companion object {
        const val ID: String = "KMS-INVENTORY"
    }

    override val id: String = ID

    override val mount: HttpAdapterMount = HttpAdapterMount(serverPrefix = "", adapterBasePath = "")

    override val routes =
        httpRoutes {
            get("/inventory") {
                operationId("getCryptoInventory")
                handlerCommandId(GetCryptoInventoryCommand.COMMAND_ID)
                produces(MediaType.ApplicationJson)
                handle { req -> handleGetInventory(req) }
            }
        }

    @ContributesTo(SessionScope::class)
    interface Graph {
        val inventoryHttpAdapter: InventoryHttpAdapter
    }

    // OpenAPI requires all 12 summary counters and `items` to always be present even when 0 / empty.
    private val json: Json =
        Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            prettyPrint = false
        }

    private suspend fun handleGetInventory(request: GenericHttpRequest): GenericHttpResponse {
        val providerId = request.queryParams["providerId"]?.takeIf { it.isNotBlank() }
        val assetKind =
            request.queryParams["assetKind"]?.takeIf { it.isNotBlank() }?.let { raw ->
                runCatching { CryptoInventoryAssetKind.valueOf(raw.uppercase()) }.getOrElse {
                    return errorResponse(400, "Invalid assetKind query parameter: $raw")
                }
            }
        val quantumReadiness =
            request.queryParams["quantumReadiness"]?.takeIf { it.isNotBlank() }?.let { raw ->
                runCatching { QuantumReadinessVerdict.valueOf(raw.uppercase()) }.getOrElse {
                    return errorResponse(400, "Invalid quantumReadiness query parameter: $raw")
                }
            }
        val policyStatus =
            request.queryParams["policyStatus"]?.takeIf { it.isNotBlank() }?.let { raw ->
                runCatching { AlgorithmPolicyStatus.valueOf(raw.uppercase()) }.getOrElse {
                    return errorResponse(400, "Invalid policyStatus query parameter: $raw")
                }
            }
        val result =
            getCryptoInventoryCommand.execute(
                GetCryptoInventoryArgs(
                    providerId = providerId,
                    assetKind = assetKind,
                    quantumReadiness = quantumReadiness,
                    policyStatus = policyStatus,
                ),
            )
        return result.fold(
            success = { report -> jsonResponse(200, json.encodeToString(report)) },
            failure = { error -> errorResponse(httpStatusForIdkError(error), error.message.defaultMessage ?: error.code) },
        )
    }
}
