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
import com.sphereon.core.api.http.error.categoryToHttpStatus
import com.sphereon.core.api.http.response.createdResponse
import com.sphereon.core.api.http.response.errorResponse
import com.sphereon.core.api.http.response.jsonResponse
import com.sphereon.core.api.http.response.noContentResponse
import com.sphereon.core.api.http.response.ResponseBuilder
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.KeyBindingErrorCodes
import com.sphereon.crypto.core.KeyBindingScope
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.key.persistence.KeyReferenceResolutionException
import com.sphereon.crypto.key.persistence.KeyReferenceStoreErrorCodes
import com.sphereon.crypto.key.persistence.impl.ManagedKeyReferenceRegistrar
import com.sphereon.crypto.kms.rest.api.command.BindKeyInput
import com.sphereon.crypto.kms.rest.api.command.BindKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyInput
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ListKeysInput
import com.sphereon.crypto.kms.rest.api.command.UnbindKeyInput
import com.sphereon.crypto.kms.rest.api.command.UnbindKeyServiceCommand
import com.sphereon.crypto.kms.rest.server.command.bindingCriteria
import com.sphereon.crypto.kms.rest.server.command.generateKeyWithBinding
import com.sphereon.crypto.kms.rest.server.command.keyBindingErrorMessage
import com.sphereon.crypto.kms.rest.server.command.keyBindingHttpStatus
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceInput
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceResponse
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceServiceCommand
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyGlobal
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.GetKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKey
import com.sphereon.crypto.kms.rest.api.generated.models.ListKeysResponse
import com.sphereon.crypto.kms.rest.api.mapper.toRest
import com.sphereon.crypto.kms.rest.api.mapper.toSdk
import com.sphereon.crypto.kms.rest.server.service.KmsRestService
import com.sphereon.crypto.kms.rest.server.service.resolveKeyReference
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import com.sphereon.crypto.kms.rest.api.generated.models.KeyBinding as KeyBindingRest
import com.sphereon.crypto.kms.rest.api.generated.models.KeyOperations as KeyOperationsRest
import dev.zacsweers.metro.ExposeImplBinding

/**
 * HTTP adapter for KMS Keys API.
 *
 * Handles all key-related endpoints:
 * - GET /keys - List all keys
 * - GET /keys/{aliasOrKid} - Get specific key
 * - POST /keys - Generate a new key
 * - POST /keys/import - Import externally supplied key material
 * - POST /keys/register - Register an existing provider key for platform use
 * - DELETE /keys/{aliasOrKid} - Delete a key
 * - POST /keys/{aliasOrKid}/bindings - Bind a key to a protocol role
 * - DELETE /keys/{aliasOrKid}/bindings - Remove a binding from a key
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpAdapter>())
@StringKey(KeysHttpAdapter.ID)
@ExposeImplBinding
class KeysHttpAdapter(
    private val kmsService: KmsRestService,
    private val registerCommand: RegisterKeyReferenceServiceCommand,
    private val registrar: ManagedKeyReferenceRegistrar,
    private val bindCommand: BindKeyServiceCommand,
    private val unbindCommand: UnbindKeyServiceCommand,
    // These two are resolved through the session command registry. They are resolved on first use, so
    // a registry that cannot supply one fails that route alone and not every key route.
    private val importKeyCommand: Lazy<ImportKeyServiceCommand>,
    private val deleteKeyCommand: Lazy<DeleteKeyServiceCommand>,
) : RoutedHttpAdapter() {
    companion object {
        const val ID = "KMS-KEYS"
    }

    override val id: String = ID

    override val mount: HttpAdapterMount =
        HttpAdapterMount(
            serverPrefix = "",
            adapterBasePath = "/keys",
        )

    // Routes are relative to the mount (adapterBasePath = /keys)
    // The mount prefix is automatically prepended when matching requests
    override val routes =
        httpRoutes {
            get("/{aliasOrKid}") {
                operationId("getKey")
                handlerCommandId("kms.keys.get")
                produces(MediaType.ApplicationJson)
                handle { req -> handleGetKey(req) }
            }
            get("/") {
                operationId("listKeys")
                handlerCommandId("kms.keys.list")
                produces(MediaType.ApplicationJson)
                handle { req -> handleListKeys(req) }
            }
            post("/") {
                operationId("generateKey")
                handlerCommandId("kms.keys.generate")
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleGenerateKey(req) }
            }
            post("/import") {
                operationId("importKey")
                handlerCommandId(ImportKeyServiceCommand.COMMAND_ID)
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleImportKey(req) }
            }
            post("/register") {
                operationId("registerKeyReference")
                handlerCommandId("kms.keys.register")
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleRegisterKeyReference(req) }
            }
            delete("/{aliasOrKid}") {
                operationId("deleteKey")
                handlerCommandId(DeleteKeyServiceCommand.COMMAND_ID)
                handle { req -> handleDeleteKey(req) }
            }
            post("/{aliasOrKid}/bindings") {
                operationId("bindKey")
                handlerCommandId(BindKeyServiceCommand.COMMAND_ID)
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleBindKey(req) }
            }
            delete("/{aliasOrKid}/bindings") {
                operationId("unbindKey")
                handlerCommandId(UnbindKeyServiceCommand.COMMAND_ID)
                produces(MediaType.ApplicationJson)
                handle { req -> handleUnbindKey(req) }
            }
        }

    /**
     * This @ContributesTo interface is required to make the HttpAdapter accessible
     * as a property in the kotlin-inject SessionGraph.
     *
     * While @ContributesBinding generates provider methods, it doesn't create
     * a property getter for the implementation. The @ContributesTo interface
     * tells kotlin-inject to generate `val kmsHttpAdapter: KmsHttpAdapter` in
     * the graph, which allows the Spring scanner to find and resolve it.
     *
     * This is the standard kotlin-inject-anvil pattern for making @ContributesBinding
     * classes individually accessible (not just as part of a Set multibinding).
     */
    @ContributesTo(SessionScope::class)
    interface Graph {
        val kmsKeysHttpAdapter: KeysHttpAdapter
    }

    private val json: Json get() = JsonConfig.instance

    private suspend fun handleGetKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/keys/{aliasOrKid}")
        val aliasOrKid =
            req.pathParams["aliasOrKid"]
                ?: return errorResponse(400, "Missing path parameter: aliasOrKid")
        val providerId = req.queryParams["providerId"]

        val keyInfo =
            try {
                kmsService.getKey(aliasOrKid, providerId)
            } catch (expected: Exception) {
                return errorResponse(expected)
            }
        val reference =
            try {
                kmsService.resolveKeyReference(aliasOrKid, keyInfo)
            } catch (expected: Exception) {
                // Persisted lifecycle metadata is authoritative for ownership and DELETE
                // semantics. A store failure is an internal availability error, not a
                // caller-visible lifecycle conflict.
                return errorResponse(500, "Registered key reference lookup failed")
            }
        return jsonResponse(200, json.encodeToString(GetKeyResponse(keyInfo = keyInfo.toRest(reference))))
    }

    private suspend fun handleListKeys(request: GenericHttpRequest): GenericHttpResponse {
        val bound =
            when (val value = request.queryParams["bound"]) {
                null -> null
                "true" -> true
                "false" -> false
                else -> return errorResponse(400, "Invalid query parameter bound: $value")
            }
        val input =
            ListKeysInput(
                providerId = request.queryParams["providerId"],
                bindingScope = request.queryParams["bindingScope"],
                bindingResourceId = request.queryParams["bindingResourceId"],
                bound = bound,
            )
        val criteria =
            input.bindingCriteria().getOrElse { error ->
                return errorResponse(keyBindingHttpStatus(error), keyBindingErrorMessage(error))
            }
        val keyInfos =
            try {
                kmsService
                    .listKeysByBinding(
                        providerId = input.providerId,
                        bindingScope = criteria.scope,
                        bindingResourceId = criteria.resourceId,
                        bound = criteria.bound,
                    ).map { it.toRest() }
                    .toTypedArray()
            } catch (expected: Exception) {
                return errorResponse(expected)
            }
        return jsonResponse(200, json.encodeToString(ListKeysResponse(keyInfos = keyInfos)))
    }

    private suspend fun handleBindKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/keys/{aliasOrKid}/bindings")
        val aliasOrKid =
            req.pathParams["aliasOrKid"]
                ?: return errorResponse(400, "Missing path parameter: aliasOrKid")
        val body =
            req.body
                ?: return errorResponse(400, "Missing request body")
        val binding =
            try {
                json.decodeFromString<KeyBindingRest>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }
        val input =
            BindKeyInput(
                aliasOrKid = aliasOrKid,
                providerId = req.queryParams["providerId"],
                scope = binding.scope.toSdk(),
                resourceId = binding.resourceId,
                purpose = binding.purpose,
            )
        val response =
            bindCommand.execute(input).getOrElse { error ->
                return errorResponse(keyBindingHttpStatus(error), keyBindingErrorMessage(error))
            }
        return jsonResponse(200, json.encodeToString(response))
    }

    private suspend fun handleUnbindKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/keys/{aliasOrKid}/bindings")
        val aliasOrKid =
            req.pathParams["aliasOrKid"]
                ?: return errorResponse(400, "Missing path parameter: aliasOrKid")
        val scopeValue =
            req.queryParams["scope"]
                ?: return errorResponse(400, "Missing query parameter: scope")
        val scope =
            KeyBindingScope.fromValueOrNull(scopeValue)
                ?: return errorResponse(400, "Unknown scope: $scopeValue")
        val input =
            UnbindKeyInput(
                aliasOrKid = aliasOrKid,
                providerId = req.queryParams["providerId"],
                scope = scope,
                resourceId = req.queryParams["resourceId"],
                purpose = req.queryParams["purpose"],
            )
        val response =
            unbindCommand.execute(input).getOrElse { error ->
                return errorResponse(keyBindingHttpStatus(error), keyBindingErrorMessage(error))
            }
        return jsonResponse(200, json.encodeToString(response))
    }

    private suspend fun handleImportKey(request: GenericHttpRequest): GenericHttpResponse {
        val body =
            request.body
                ?: return errorResponse(400, "Missing request body")

        val storeKeyRequest =
            try {
                json.decodeFromString<ImportKey>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }

        // The route runs as its own command, so the store command it reaches is not the one the
        // transport dispatched.
        val response =
            importKeyCommand.value.execute(storeKeyRequest).getOrElse { error ->
                return keyCommandErrorResponse(error)
            }
        return createdResponse(
            "/keys/${response.keyInfo.alias}",
            json.encodeToString(response),
        )
    }

    private suspend fun handleGenerateKey(request: GenericHttpRequest): GenericHttpResponse {
        val body =
            request.body
                ?: return errorResponse(400, "Missing request body")

        val generateRequest =
            try {
                json.decodeFromString<GenerateKeyGlobal>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }

        val generated =
            try {
                generateKeyWithBinding(registrar, generateRequest.binding) {
                    kmsService.generateKey(
                        alias = generateRequest.alias,
                        use = generateRequest.use?.let { JwkUse.valueOf(it.value) },
                        keyOperations =
                            generateRequest.keyOperations
                                ?.map<KeyOperationsRest, KeyOperations> {
                                    KeyOperations.fromValue(it.value)
                                }?.toTypedArray(),
                        alg = generateRequest.alg?.let { SignatureAlgorithm.fromValue(it.value) },
                        providerId = generateRequest.providerId,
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
            "/keys/${keyPair.alias}",
            json.encodeToString(GenerateKeyResponse(keyPair = keyPair.toRest())),
        )
    }

    private suspend fun handleRegisterKeyReference(request: GenericHttpRequest): GenericHttpResponse {
        val body =
            request.body
                ?: return errorResponse(400, "Missing request body")

        val input =
            try {
                json.decodeFromString<RegisterKeyReferenceInput>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }

        val result = registerCommand.execute(input)

        val response =
            result.getOrElse { error ->
                return errorResponse(registrationHttpStatus(error), registrationErrorMessage(error))
            }

        return createdResponse(
            "/keys/${response.alias}",
            json.encodeToString(response),
        )
    }

    private suspend fun handleDeleteKey(request: GenericHttpRequest): GenericHttpResponse {
        val req = request.withExtractedParams("/keys/{aliasOrKid}")
        val aliasOrKid =
            req.pathParams["aliasOrKid"]
                ?: return errorResponse(400, "Missing path parameter: aliasOrKid")
        val providerId = req.queryParams["providerId"]

        val output =
            deleteKeyCommand.value.execute(DeleteKeyInput(aliasOrKid = aliasOrKid, providerId = providerId)).getOrElse { error ->
                return keyCommandErrorResponse(error, ::keyDeleteErrorResponse)
            }
        if (!output.deleted) {
            return keyDeleteNotFoundResponse(aliasOrKid)
        }
        return noContentResponse()
    }
}

/**
 * Answers a failed key route command. A failure the command caught keeps the response its cause had
 * before the route was backed by a command. A refusal raised before the command body ran, such as a
 * denied authorization or licence check, has no cause and is answered by its category with its own
 * code, so it is never reported as a missing key.
 */
internal fun keyCommandErrorResponse(
    error: IdkError,
    causeResponse: (Throwable) -> GenericHttpResponse = { cause -> errorResponse(cause) },
): GenericHttpResponse {
    error.exception?.let { cause -> return causeResponse(cause) }
    return ResponseBuilder.error(
        statusCode = categoryToHttpStatus(error.category),
        code = error.code,
        message = error.message.defaultMessage,
    )
}

internal fun registrationHttpStatus(error: IdkError): Int =
    when (error.code) {
        "ILLEGAL_ARGUMENT_ERROR",
        "KMS_LOGICAL_PROVIDER_ID_REQUIRED",
        "KMS_EXTERNAL_KEY_UNSUPPORTED",
        -> 400
        "NOT_FOUND_ERROR",
        "KMS_PROVIDER_NOT_FOUND",
        "KMS_PROVIDER_NOT_AVAILABLE",
        "KMS_EXTERNAL_KEY_NOT_FOUND",
        -> 404
        "KMS_EXTERNAL_KEY_IDENTITY_MISMATCH",
        "KMS_EXTERNAL_KEY_REGISTRATION_CONFLICT",
        KeyReferenceStoreErrorCodes.DURABLE_HISTORY_UNSUPPORTED,
        KeyBindingErrorCodes.CONFLICT,
        -> 409
        else -> 500
    }

/**
 * Says why a registration failed without echoing provider text. Validation and conflict errors
 * carry messages written by the registration code itself, so those are passed on; the provider
 * outcomes get a fixed sentence, and anything unclassified keeps the generic one.
 */
internal fun registrationErrorMessage(error: IdkError): String =
    when (error.code) {
        "NOT_FOUND_ERROR",
        "KMS_EXTERNAL_KEY_NOT_FOUND",
        -> "No key with this alias or kid exists in the KMS provider, or it is not assigned to this tenant"
        "KMS_PROVIDER_NOT_FOUND",
        "KMS_PROVIDER_NOT_AVAILABLE",
        -> "The KMS provider is not available to this tenant"
        "KMS_EXTERNAL_KEY_IDENTITY_MISMATCH" -> "The alias and kid resolve to different keys in the KMS provider"
        KeyReferenceStoreErrorCodes.DURABLE_HISTORY_UNSUPPORTED ->
            "Key registration requires a key reference store with durable ownership history"
        "ILLEGAL_ARGUMENT_ERROR",
        "KMS_LOGICAL_PROVIDER_ID_REQUIRED",
        "KMS_EXTERNAL_KEY_UNSUPPORTED",
        "KMS_EXTERNAL_KEY_REGISTRATION_CONFLICT",
        KeyBindingErrorCodes.CONFLICT,
        -> error.message.defaultMessage?.takeIf { it.isNotBlank() } ?: KEY_REGISTRATION_FAILED
        else -> KEY_REGISTRATION_FAILED
    }

private const val KEY_REGISTRATION_FAILED = "Key reference registration failed"

internal fun keyDeleteErrorResponse(error: Throwable): GenericHttpResponse {
    if (
        error is KeyReferenceResolutionException &&
        error.code in
            setOf(
                KeyReferenceStoreErrorCodes.AMBIGUOUS_REFERENCE,
                KeyReferenceStoreErrorCodes.DURABLE_HISTORY_UNSUPPORTED,
            )
    ) {
        return ResponseBuilder.error(
            statusCode = 409,
            code = error.code,
            message = error.message ?: "Key reference resolution conflict",
        )
    }
    // A refusal the store classified, for example a key that is still in use, is answered by its
    // category with its own code and message instead of as an internal failure.
    val category = (error as? KeyReferenceResolutionException)?.category
    if (error is KeyReferenceResolutionException && category != null) {
        return ResponseBuilder.error(
            statusCode = categoryToHttpStatus(category),
            code = error.code,
            message = error.message ?: "Key deletion rejected",
        )
    }
    return errorResponse(error)
}

internal fun keyDeleteNotFoundResponse(aliasOrKid: String): GenericHttpResponse =
    errorResponse(404, "Key not found: $aliasOrKid")
