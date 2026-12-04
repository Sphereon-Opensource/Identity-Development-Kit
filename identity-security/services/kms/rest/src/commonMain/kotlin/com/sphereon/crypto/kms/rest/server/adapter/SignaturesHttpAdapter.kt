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
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.http.describe.httpRoutes
import com.sphereon.core.api.http.response.errorResponse
import com.sphereon.core.api.http.response.jsonResponse
import com.sphereon.crypto.core.kms.command.CreateCompositeSignatureCommand
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyCommand
import com.sphereon.crypto.core.kms.command.VerifyCompositeSignatureCommand
import com.sphereon.crypto.kms.rest.api.generated.infrastructure.Base64ByteArray
import com.sphereon.crypto.kms.rest.api.generated.models.CreateRawSignature
import com.sphereon.crypto.kms.rest.api.generated.models.CreateRawSignatureResponse
import com.sphereon.crypto.kms.rest.api.generated.models.VerifyRawSignature
import com.sphereon.crypto.kms.rest.api.generated.models.VerifyRawSignatureResponse
import com.sphereon.crypto.kms.rest.api.mapper.toSdk
import com.sphereon.crypto.kms.rest.server.service.SignatureRestService
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Named
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import dev.zacsweers.metro.ExposeImplBinding

/**
 * HTTP adapter for KMS Signatures API.
 *
 * Handles all signature-related endpoints:
 * - POST /signatures/raw/create - Create a raw signature
 * - POST /signatures/raw/verify - Verify a raw signature
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpAdapter>())
@StringKey(SignaturesHttpAdapter.ID)
@ExposeImplBinding
class SignaturesHttpAdapter(
    private val signatureService: SignatureRestService,
) : RoutedHttpAdapter() {
    companion object {
        const val ID = "KMS-SIGNATURES"
    }

    override val id: String = ID

    override val mount: HttpAdapterMount =
        HttpAdapterMount(
            serverPrefix = "",
            adapterBasePath = "/signatures",
        )

    // Routes are relative to the mount (adapterBasePath = /signatures)
    override val routes =
        httpRoutes {
            post("/raw/create") {
                operationId("createRawSignature")
                handlerCommandId("kms.signatures.create-raw")
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleCreateRawSignature(req) }
            }
            post("/raw/verify") {
                operationId("verifyRawSignature")
                handlerCommandId("kms.signatures.verify-raw")
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleVerifyRawSignature(req) }
            }
            post("/composite/generate") {
                operationId("generateCompositeKeyPair")
                handlerCommandId(GenerateCompositeKeyCommand.COMMAND_ID)
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleCompositeGenerate(req) }
            }
            post("/composite/sign") {
                operationId("createCompositeSignature")
                handlerCommandId(CreateCompositeSignatureCommand.COMMAND_ID)
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleCompositeSign(req) }
            }
            post("/composite/verify") {
                operationId("verifyCompositeSignature")
                handlerCommandId(VerifyCompositeSignatureCommand.COMMAND_ID)
                consumes(MediaType.ApplicationJson)
                produces(MediaType.ApplicationJson)
                handle { req -> handleCompositeVerify(req) }
            }
        }

    /**
     * Contributes this adapter as a property to the SessionGraph.
     * Without this, @ContributesBinding only adds to a multibinding Set that isn't accessible.
     */
    @ContributesTo(SessionScope::class)
    interface Graph {
        val signaturesHttpAdapter: SignaturesHttpAdapter
    }

    private val json: Json get() = JsonConfig.instance

    private suspend fun handleCreateRawSignature(request: GenericHttpRequest): GenericHttpResponse {
        val body =
            request.body
                ?: return errorResponse(400, "Missing request body")

        val createRequest =
            try {
                json.decodeFromString<CreateRawSignature>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }

        val signature =
            signatureService.createRawSignature(
                keyInfo = createRequest.keyInfo.toSdk(),
                input = createRequest.input.value,
            )
        return jsonResponse(
            201,
            json.encodeToString<CreateRawSignatureResponse>(
                CreateRawSignatureResponse(Base64ByteArray(signature)),
            ),
        )
    }

    private suspend fun handleVerifyRawSignature(request: GenericHttpRequest): GenericHttpResponse {
        val body =
            request.body
                ?: return errorResponse(400, "Missing request body")

        val verifyRequest =
            try {
                json.decodeFromString<VerifyRawSignature>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }

        val isValid =
            signatureService.isValidRawSignature(
                keyInfo = verifyRequest.keyInfo.toSdk(),
                input = verifyRequest.input.value,
                signature = verifyRequest.signature.value,
            )
        return jsonResponse(
            200,
            json.encodeToString<VerifyRawSignatureResponse>(
                VerifyRawSignatureResponse(isValid = isValid),
            ),
        )
    }

    private suspend fun handleCompositeGenerate(request: GenericHttpRequest): GenericHttpResponse =
        handleCompositeBody<CompositeGenerateKeyPairRestRequest, CompositeGenerateKeyPairRestResponse>(request, 201) {
            signatureService.generateCompositeKeyPair(it)
        }

    private suspend fun handleCompositeSign(request: GenericHttpRequest): GenericHttpResponse =
        handleCompositeBody<CompositeSignRestRequest, CompositeSignRestResponse>(request, 201) {
            signatureService.createCompositeSignature(it)
        }

    private suspend fun handleCompositeVerify(request: GenericHttpRequest): GenericHttpResponse =
        handleCompositeBody<CompositeVerifyRestRequest, CompositeVerifyRestResponse>(request, 200) {
            signatureService.verifyCompositeSignature(it)
        }

    private suspend inline fun <reified T, reified O> handleCompositeBody(
        request: GenericHttpRequest,
        statusCode: Int,
        crossinline handler: suspend (T) -> O,
    ): GenericHttpResponse {
        val body = request.body ?: return errorResponse(400, "Missing request body")
        if (body.length > 1_048_576) {
            return errorResponse(413, "Request body exceeds maximum allowed size of 1048576 bytes")
        }
        val input =
            try {
                json.decodeFromString<T>(body)
            } catch (expected: Exception) {
                return errorResponse(400, "Invalid request body: ${expected.message}")
            }
        return try {
            jsonResponse(statusCode, json.encodeToString(handler(input)))
        } catch (expected: KmsRestErrorException) {
            errorResponse(expected.statusCode, expected.message)
        } catch (expected: Exception) {
            errorResponse(expected)
        }
    }
}
