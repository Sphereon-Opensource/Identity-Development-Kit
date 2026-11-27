/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.HttpAdapter
import com.sphereon.core.api.http.RoutedHttpAdapter
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.http.describe.httpRoutes
import com.sphereon.core.api.http.response.createdResponse
import com.sphereon.core.api.http.response.errorResponse
import com.sphereon.core.api.http.response.jsonResponse
import com.sphereon.core.api.http.response.noContentResponse
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.key.persistence.impl.ManagedKeyReferenceRegistrar
import com.sphereon.crypto.kms.rest.api.command.ProviderDeleteKeyInput
import com.sphereon.crypto.kms.rest.api.command.ProviderDeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ProviderImportKeyInput
import com.sphereon.crypto.kms.rest.api.command.ProviderImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.server.command.generateKeyWithBinding
import com.sphereon.crypto.kms.rest.server.command.keyBindingErrorMessage
import com.sphereon.crypto.kms.rest.server.command.keyBindingHttpStatus
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKey
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.GetKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKey
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.KeyProvider
import com.sphereon.crypto.kms.rest.api.generated.models.ListKeyProvidersResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ListKeysResponse
import com.sphereon.crypto.kms.rest.api.mapper.toRest
import com.sphereon.crypto.kms.rest.api.mapper.toRestResponse
import com.sphereon.crypto.kms.rest.api.mapper.toRestOrNull
import com.sphereon.crypto.kms.rest.server.service.KeyProviderInventoryRestService
import com.sphereon.crypto.kms.rest.server.service.KeyProviderPresentationSource
import com.sphereon.crypto.kms.rest.server.service.ProvidersRestService
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import com.sphereon.crypto.kms.rest.api.generated.models.KeyOperations as KeyOperationsRest
import dev.zacsweers.metro.ExposeImplBinding

/**
 * HTTP adapter for KMS Providers API.
 *
 * Handles all provider-related endpoints:
 * - GET /providers - List all providers
 * - GET /providers/{providerId} - Get provider details
 * - GET /providers/{providerId}/keys - List keys in provider
 * - GET /providers/{providerId}/keys/{aliasOrKid} - Get specific key
 * - POST /providers/{providerId}/keys - Generate key in provider
 * - POST /providers/{providerId}/keys/import - Import externally supplied key material into provider
 * - DELETE /providers/{providerId}/keys/{aliasOrKid} - Delete key from provider
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpAdapter>())
@StringKey(ProvidersHttpAdapter.ID)
@ExposeImplBinding
class ProvidersHttpAdapter(
    private val providersService: ProvidersRestService,
    private val presentation: KeyProviderPresentationSource,
    private val registrar: ManagedKeyReferenceRegistrar,
    private val importKeyCommand: ProviderImportKeyServiceCommand,
    private val deleteKeyCommand: ProviderDeleteKeyServiceCommand,
) : RoutedHttpAdapter() {
    companion object {
        const val ID = "KMS-PROVIDERS"
    }

    override val id: String = ID

    override val mount: HttpAdapterMount =
        HttpAdapterMount(
            serverPrefix = "",
            adapterBasePath = "/providers",
        )

    // Routes are relative to the mount (adapterBasePath = /providers)
    override val routes =
        httpRoutes {
            get("/") {
                operationId("listKeyProviders")
                handlerCommandId("kms.providers.list")
                produces(MediaType.ApplicationJson)
                handle { req -> handleListProviders(req) }
            }
            get("/{providerId}") {
                operationId("getKeyProvider")
                handlerCommandId("kms.providers.get")
                produces(MediaType.ApplicationJson)
                handle { req -> handleGetProvider(req) }
            }
            get("/{providerId}/keys") {
                operationId("providerListKeys")
                handlerCommandId("kms.providers.list-keys")
                produces(MediaType.ApplicationJson)
                handle { req -> handleListKeys(req) }
            }
            get("/{providerId}/keys/{aliasOrKid}") {
                operationId("providerGetKey")
                handlerCommandId("kms.providers.get-key")
                produces(MediaType.ApplicationJson)
                handle { req -> handleGetKey(req) }
            }
            post("/{providerId}/keys") {
                operationId("providerGenerateKey")
                handlerCommandId("kms.providers.generate-key")
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleGenerateKey(req) }
            }
            post("/{providerId}/keys/import") {
                operationId("providerImportKey")
                handlerCommandId(ProviderImportKeyServiceCommand.COMMAND_ID)
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleImportKey(req) }
            }
            delete("/{providerId}/keys/{aliasOrKid}") {
                operationId("providerDeleteKey")
                handlerCommandId(ProviderDeleteKeyServiceCommand.COMMAND_ID)
                handle { req -> handleDeleteKey(req) }
            }
        }

    /**
     * Contributes this adapter as a property to the SessionGraph.
     * Without this, @ContributesBinding only adds to a multibinding Set that isn't accessible.
     */
    @ContributesTo(SessionScope::class)
    interface Graph {
        val providersHttpAdapter: ProvidersHttpAdapter
    }

    private val json: Json get() = JsonConfig.instance

    private suspend fun handleListProviders(request: GenericHttpRequest): GenericHttpResponse {
        val providers =
            try {
                if (providersService is KeyProviderInventoryRestService) {
                    providersService.listKeyProviderViews()
                } else {
                    providersService.listKeyProviders()
                        .mapNotNull { it.toRestOrNull(presentation.presentationFor(it)) }
                        .toTypedArray()
                }
            } catch (expected: Exception) {
                return errorResponse(expected)
            }
        return jsonResponse(200, json.encodeToString<ListKeyProvidersResponse>(providers.toRestResponse()))
    }

    private suspend fun handleGetProvider(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/providers/{providerId}")
        val providerId =
            req.pathParams["providerId"]
                ?: return errorResponse(400, "Missing path parameter: providerId")

        val rendered =
            try {
                val provider = providersService.getKeyProvider(providerId)
                provider.toRest(presentation.presentationFor(provider))
            } catch (expected: Exception) {
                return errorResponse(expected)
            }
        return jsonResponse(200, json.encodeToString<KeyProvider>(rendered))
    }

    private suspend fun handleListKeys(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/providers/{providerId}/keys")
        val providerId =
            req.pathParams["providerId"]
                ?: return errorResponse(400, "Missing path parameter: providerId")

        val keyInfos =
            try {
                providersService.providerListKeys(providerId).map { it.toRest() }.toTypedArray()
            } catch (expected: Exception) {
                return errorResponse(expected)
            }
        return jsonResponse(200, json.encodeToString<ListKeysResponse>(keyInfos.toRestResponse()))
    }

    private suspend fun handleGetKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/providers/{providerId}/keys/{aliasOrKid}")
        val providerId =
            req.pathParams["providerId"]
                ?: return errorResponse(400, "Missing path parameter: providerId")
        val aliasOrKid =
            req.pathParams["aliasOrKid"]
                ?: return errorResponse(400, "Missing path parameter: aliasOrKid")

        val keyInfo =
            try {
                providersService.providerGetKey(providerId, aliasOrKid)
            } catch (expected: Exception) {
                return errorResponse(expected)
            }
        return jsonResponse(200, json.encodeToString<GetKeyResponse>(GetKeyResponse(keyInfo = keyInfo.toRest())))
    }

    private suspend fun handleImportKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/providers/{providerId}/keys/import")
        val providerId =
            req.pathParams["providerId"]
                ?: return errorResponse(400, "Missing path parameter: providerId")
        val body =
            req.body
                ?: return errorResponse(400, "Missing request body")

        val storeKeyRequest =
            try {
                json.decodeFromString<ImportKey>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }

        // The route runs as its own command, so the store command it reaches is not the one the
        // transport dispatched.
        val input =
            ProviderImportKeyInput(
                providerId = providerId,
                keyInfo = storeKeyRequest.keyInfo,
                certChain = storeKeyRequest.certChain?.toList(),
            )
        val response =
            importKeyCommand.execute(input).getOrElse { error ->
                return keyCommandErrorResponse(error)
            }
        return createdResponse(
            "/providers/$providerId/keys/${response.keyInfo.alias}",
            json.encodeToString<ImportKeyResponse>(response),
        )
    }

    private suspend fun handleGenerateKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/providers/{providerId}/keys")
        val providerId =
            req.pathParams["providerId"]
                ?: return errorResponse(400, "Missing path parameter: providerId")
        val body =
            req.body
                ?: return errorResponse(400, "Missing request body")

        val generateRequest =
            try {
                json.decodeFromString<GenerateKey>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }

        val generated =
            try {
                generateKeyWithBinding(registrar, generateRequest.binding) {
                    providersService.providerGenerateKey(
                        alias = generateRequest.alias,
                        providerId = providerId,
                        use = generateRequest.use?.let { JwkUse.valueOf(it.value) },
                        keyOperations =
                            generateRequest.keyOperations
                                ?.map<KeyOperationsRest, KeyOperations> {
                                    KeyOperations.fromValue(it.value)
                                }?.toTypedArray(),
                        alg = generateRequest.alg?.let { SignatureAlgorithm.fromValue(it.value) },
                    )
                }
            } catch (expected: Exception) {
                return errorResponse(expected)
            }
        val keyPair =
            generated.getOrElse { error ->
                return errorResponse(keyBindingHttpStatus(error), keyBindingErrorMessage(error))
            }
        return createdResponse(
            "/providers/$providerId/keys/${keyPair.alias}",
            json.encodeToString<GenerateKeyResponse>(GenerateKeyResponse(keyPair = keyPair.toRest())),
        )
    }

    private suspend fun handleDeleteKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/providers/{providerId}/keys/{aliasOrKid}")
        val providerId =
            req.pathParams["providerId"]
                ?: return errorResponse(400, "Missing path parameter: providerId")
        val aliasOrKid =
            req.pathParams["aliasOrKid"]
                ?: return errorResponse(400, "Missing path parameter: aliasOrKid")

        val output =
            deleteKeyCommand.execute(ProviderDeleteKeyInput(providerId = providerId, aliasOrKid = aliasOrKid)).getOrElse { error ->
                return keyCommandErrorResponse(error)
            }
        if (!output.deleted) {
            return keyDeleteNotFoundResponse(aliasOrKid)
        }
        return noContentResponse()
    }
}
