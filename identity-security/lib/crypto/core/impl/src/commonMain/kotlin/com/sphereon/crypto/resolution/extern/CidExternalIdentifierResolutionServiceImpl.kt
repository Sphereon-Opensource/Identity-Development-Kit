/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0.
 */

@file:Suppress("TooGenericExceptionCaught")

package com.sphereon.crypto.resolution.extern

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.asErrorResult
import com.sphereon.core.api.asOkResult
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.generic.Multikey
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.resolution.IdentifierMethodDefaults
import com.sphereon.di.session.SessionScope
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.counterpartyEgress
import com.sphereon.ktor.http.client.provider.noRedirectFetchOptions
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.HttpResponse
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.utils.io.readAvailable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.coroutines.CancellationException

/** Resolves one exact method from the already-admitted issuer's canonical HTTPS CID URL. */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CidExternalIdentifierResolutionService>())
@ContributesIntoSet(SessionScope::class, binding = binding<ExternalIdentifierService>())
class CidExternalIdentifierResolutionServiceImpl(
    execution: SessionExecution,
    private val httpClientFactory: HttpClientFactory,
) : ExternalIdentifierServiceAdapter<ExternalIdentifierResult.Cid>(
        supportedIdentifierMethods = listOf(IdentifierMethodDefaults.CID),
        execution = execution,
        commandId = COMMAND_ID,
    ), CidExternalIdentifierResolutionService {
    override suspend fun doExecute(
        args: ExternalIdentifierOptsOrResult,
        applyDuring: (ExternalIdentifierOptsOrResult) -> ExternalIdentifierOptsOrResult,
    ): IdkResult<ExternalIdentifierResult.Cid, IdkErrorType> {
        val appliedArgs = try {
            applyDuring(args)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID options could not be transformed: ${expected.message}", throwable = expected).asErrorResult()
        }
        val options = appliedArgs as? ExternalIdentifierCidOpts
            ?: return IdkError.COMMAND_ARG_NOT_SUPPORTED_ERROR(message = "CID resolution requires exact external CID options").asErrorResult()
        val url = options.controllerDocumentUrl
        if (!isCanonicalPublicHttpsPrimaryUrl(url)) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID controller document URL must be a canonical public HTTPS primary URL").asErrorResult()
        }
        val expectedMethodId = "$url#key-${generateJwkThumbprint(options.admittedPublicKey)}"
        if (options.verificationMethodId != expectedMethodId || options.identifier != expectedMethodId) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID verification method is not the exact admitted issuer key reference").asErrorResult()
        }

        val client = try {
            httpClientFactory.createClient(
                noRedirectFetchOptions().counterpartyEgress(),
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            return IdkError.UNKNOWN_ERROR(message = "Unable to create the protected CID HTTP client", exception = expected).asErrorResult()
        }

        val result = try {
            resolveDocument(client, options)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID document resolution failed: ${expected.message}", throwable = expected).asErrorResult()
        } finally {
            runCatching { client.close() }
        }
        return result
    }

    private suspend fun resolveDocument(
        client: HttpClient,
        options: ExternalIdentifierCidOpts,
    ): IdkResult<ExternalIdentifierResult.Cid, IdkErrorType> {
        val response = client.get(options.controllerDocumentUrl)
        if (response.status != HttpStatusCode.OK) {
            return IdkError.UNKNOWN_ERROR(message = "CID controller document returned HTTP ${response.status.value}").asErrorResult()
        }
        val declaredLength = response.headers[HttpHeaders.ContentLength]?.toLongOrNull()
        if (declaredLength != null && declaredLength > MAX_CID_DOCUMENT_BYTES) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID controller document exceeds the byte limit").asErrorResult()
        }
        val bytes = readBoundedBody(response)
        val document = Json.parseToJsonElement(bytes.decodeToString()).jsonObject
        return selectAndValidate(document, options)
    }

    private suspend fun readBoundedBody(response: HttpResponse): ByteArray {
        val channel = response.bodyAsChannel()
        val chunks = mutableListOf<ByteArray>()
        val buffer = ByteArray(8 * 1024)
        var total = 0
        try {
            while (true) {
                val count = channel.readAvailable(buffer)
                if (count < 0) break
                if (count == 0) continue
                if (total > MAX_CID_DOCUMENT_BYTES - count) {
                    channel.cancel(IllegalArgumentException("CID controller document exceeds the byte limit"))
                    throw IllegalArgumentException("CID controller document exceeds the byte limit")
                }
                total += count
                chunks += buffer.copyOf(count)
            }
        } catch (expected: Exception) {
            runCatching { channel.cancel(expected) }
            throw expected
        }
        return ByteArray(total).also { output ->
            var offset = 0
            chunks.forEach { chunk ->
                chunk.copyInto(output, destinationOffset = offset)
                offset += chunk.size
            }
        }
    }

    private fun selectAndValidate(
        document: JsonObject,
        options: ExternalIdentifierCidOpts,
    ): IdkResult<ExternalIdentifierResult.Cid, IdkErrorType> {
        val url = options.controllerDocumentUrl
        val expectedMethodId = options.verificationMethodId
        if (document.stringValue("id") != url) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID document ID does not match its canonical retrieval URL").asErrorResult()
        }
        if (!document.hasCidContext()) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID document does not declare the CID v1 context").asErrorResult()
        }
        val methodArray = document["verificationMethod"].asArrayOrSingle()
        val methods = methodArray.mapNotNull { it as? JsonObject }.filter { it.stringValue("id") == expectedMethodId }
        if (methods.size != 1) {
            return IdkError.NOT_FOUND_ERROR(resource = expectedMethodId, message = "CID document must contain exactly one matching verification method").asErrorResult()
        }
        val method = methods.single()
        val controller = method.stringValue("controller")
        val type = method.stringValues("type")
        val multibase = method.stringValue("publicKeyMultibase")
        if (controller != url || "Multikey" !in type || multibase.isNullOrBlank()) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID verification method has an invalid controller or public Multikey representation").asErrorResult()
        }
        val relationships = document["assertionMethod"].asArrayOrSingle().mapNotNull { relation ->
            when (relation) {
                is JsonPrimitive -> relation.contentOrNull
                else -> null
            }
        }
        if (expectedMethodId !in relationships) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID verification method is not authorized for assertionMethod").asErrorResult()
        }
        val key = Multikey.toPublicKey(multibase).getOrElse { return it.asErrorResult() }
        if (!samePublicJwk(key, options.admittedPublicKey)) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "CID verification method key does not match admitted issuer key material").asErrorResult()
        }
        @Suppress("UNCHECKED_CAST")
        val keyInfo = ResolvedKeyInfo.fromKey(key) as ResolvedKeyInfoType<JwkType>
        return ExternalIdentifierResult.Cid(
            identifierOpts = options,
            jwks = arrayOf(keyInfo),
            keyInfo = keyInfo,
            documentId = url,
            verificationMethodId = expectedMethodId,
            controller = controller,
            verificationMethodType = "Multikey",
            publicKeyMultibase = multibase,
            assertionMethod = relationships,
        ).asOkResult()
    }

    override suspend fun supports(args: Any): Boolean =
        args is ExternalIdentifierCidOpts && args.method == IdentifierMethodDefaults.CID

    override suspend fun isSupportedIdentifier(identifier: Any): Boolean =
        identifier is String && identifier.startsWith("https://")

    override suspend fun resolve(opts: ExternalIdentifierOptsOrResult): IdkResult<ExternalIdentifierResult.Cid, IdkErrorType> = execute(opts)

    override suspend fun asSupportedOpts(opts: ExternalIdentifierOptsOrResult): IdkResult<ExternalIdentifierCidOpts, IdkErrorType> =
        if (isSupportedOpts(opts)) (opts as ExternalIdentifierCidOpts).asOkResult() else IdkError.COMMAND_ARG_NOT_SUPPORTED_ERROR().asErrorResult()

    private fun isCanonicalPublicHttpsPrimaryUrl(value: String): Boolean {
        if (value.isBlank() || value != value.trim() || value.any(Char::isWhitespace) || '#' in value || '?' in value) return false
        val parsed = runCatching { Url(value) }.getOrNull() ?: return false
        return parsed.protocol.name == "https" && parsed.host.isNotBlank() && parsed.user == null && parsed.password == null &&
            parsed.toString() == value
    }

    private fun samePublicJwk(left: JwkType, right: JwkType): Boolean =
        runCatching { generateJwkThumbprint(left) == generateJwkThumbprint(right) }.getOrDefault(false)

    private fun JsonObject.stringValue(name: String): String? = (this[name] as? JsonPrimitive)?.contentOrNull

    private fun JsonObject.stringValues(name: String): List<String> =
        when (val value = this[name]) {
            is JsonPrimitive -> listOfNotNull(value.contentOrNull)
            is JsonArray -> value.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            else -> emptyList()
        }

    private fun JsonElement?.asArrayOrSingle(): List<JsonElement> =
        when (this) {
            is JsonArray -> this
            null -> emptyList()
            else -> listOf(this)
        }

    private fun JsonObject.hasCidContext(): Boolean =
        when (val context = this["@context"]) {
            is JsonPrimitive -> context.contentOrNull == CID_V1_CONTEXT
            is JsonArray -> context.any { (it as? JsonPrimitive)?.contentOrNull == CID_V1_CONTEXT }
            else -> false
        }

    companion object {
        const val COMMAND_ID = "crypto.resolution.cid"
        const val MAX_CID_DOCUMENT_BYTES = 256 * 1024
        const val CID_V1_CONTEXT = "https://www.w3.org/ns/cid/v1"
    }
}

interface CidExternalIdentifierResolutionService : ExternalIdentifierService
