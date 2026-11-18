/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeUrlComponent
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.ktor.http.client.provider.UrlValidationPolicy
import com.sphereon.ktor.http.client.provider.counterpartyEgress
import com.sphereon.ktor.http.client.provider.isCounterpartyEgress
import com.sphereon.trust.eudi.wrp.WrpJson
import com.sphereon.trust.eudi.wrp.registry.SignedIntendedUseCheckResult
import com.sphereon.trust.eudi.wrp.registry.SignedWrp
import com.sphereon.trust.eudi.wrp.registry.SignedWrpArray
import com.sphereon.trust.eudi.wrp.registry.WrpIntendedUseCheckQuery
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryClient
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryKeyResolver
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryQuery
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryResponse
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject

/**
 * TS5 registrar read client over [HttpClientFactory]. A wallet calls registrars named in counterparty certificates
 * (`registry_uri`), so a call made under `withCounterpartyEgress` uses the counterparty egress URL policy; other calls
 * block private networks. Every response JWS is verified before its payload is decoded.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpRegistryClient>())
class DefaultWrpRegistryClient(
    private val httpClientFactory: HttpClientFactory,
    private val keyResolver: WrpRegistryKeyResolver,
) : WrpRegistryClient {
    private val serverClient: HttpClient by lazy {
        httpClientFactory.createClient(
            HttpClientOptions.createDefault().copy(followRedirects = false, urlValidation = UrlValidationPolicy.BLOCK_PRIVATE),
        )
    }
    private val counterpartyClient: HttpClient by lazy {
        httpClientFactory.createClient(HttpClientOptions.createDefault().copy(followRedirects = false).counterpartyEgress())
    }

    override suspend fun list(
        registryUri: String,
        query: WrpRegistryQuery,
    ): IdkResult<WrpRegistryResponse<SignedWrpArray>, IdkError> =
        fetch(
            registryUri,
            "/wrp" +
                queryString(
                    "identifier" to query.identifier,
                    "serviceIdentifier" to query.serviceIdentifier,
                    "legalName" to query.legalName,
                    "tradeName" to query.tradeName,
                    "policy" to query.policy,
                    "entitlement" to query.entitlement,
                    "providedAttestation" to query.providedAttestation,
                    "credentialMeta" to query.credentialMeta,
                    "credentialFormat" to query.credentialFormat,
                    "claimPath" to query.claimPath,
                    "usesIntermediary" to query.usesIntermediary,
                    "isIntermediary" to query.isIntermediary?.toString(),
                    "intendedUseIdentifier" to query.intendedUseIdentifier,
                    "limit" to query.limit?.toString(),
                    "cursor" to query.cursor,
                ),
            SignedWrpArray.serializer(),
        )

    override suspend fun get(
        registryUri: String,
        identifier: String,
    ): IdkResult<WrpRegistryResponse<SignedWrp>, IdkError> = fetch(registryUri, "/wrp/" + identifier.encodeUrlComponent(), SignedWrp.serializer())

    override suspend fun getService(
        registryUri: String,
        identifier: String,
        serviceIdentifier: String,
    ): IdkResult<WrpRegistryResponse<SignedWrp>, IdkError> =
        fetch(registryUri, "/wrp/" + identifier.encodeUrlComponent() + "/services/" + serviceIdentifier.encodeUrlComponent(), SignedWrp.serializer())

    override suspend fun checkIntendedUse(
        registryUri: String,
        query: WrpIntendedUseCheckQuery,
    ): IdkResult<WrpRegistryResponse<SignedIntendedUseCheckResult>, IdkError> =
        fetch(
            registryUri,
            "/wrp/check-intended-use" +
                queryString(
                    "identifier" to query.identifier,
                    "serviceIdentifier" to query.serviceIdentifier,
                    "intendedUseIdentifier" to query.intendedUseIdentifier,
                    "credentialFormat" to query.credentialFormat,
                    "claimPath" to query.claimPath,
                    "credentialMeta" to query.credentialMeta,
                    "policy" to query.policy,
                ),
            SignedIntendedUseCheckResult.serializer(),
        )

    private suspend fun <T> fetch(
        registryUri: String,
        path: String,
        deserializer: DeserializationStrategy<T>,
    ): IdkResult<WrpRegistryResponse<T>, IdkError> {
        val base = registryUri.trimEnd('/')
        val client = if (isCounterpartyEgress()) counterpartyClient else serverClient
        val response =
            try {
                client.get(base + path) { header("Accept", "application/jwt") }
            } catch (e: Exception) {
                if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                return Err(error("wrp_registry_unavailable", "The registrar at $base could not be reached: ${e.message}", ErrorCategory.UNAVAILABLE, e))
            }
        when (response.status.value) {
            200 -> Unit
            404 -> return Err(error("wrp_registry_not_found", "The registrar has no entry for $path", ErrorCategory.NOT_FOUND))
            400 -> return Err(error("wrp_registry_bad_request", "The registrar rejected the query $path", ErrorCategory.VALIDATION))
            else -> return Err(error("wrp_registry_error", "The registrar answered ${response.status.value}", ErrorCategory.UNAVAILABLE))
        }
        val jws = response.bodyAsText().trim()
        val jkuUrl = response.headers["x-jku-url"]
        return verifyAndDecode(base, jws, jkuUrl, deserializer)
    }

    private suspend fun <T> verifyAndDecode(
        registryUri: String,
        jws: String,
        jkuUrl: String?,
        deserializer: DeserializationStrategy<T>,
    ): IdkResult<WrpRegistryResponse<T>, IdkError> {
        val parts = jws.split('.')
        if (parts.size != 3 || parts.any { it.isEmpty() }) return Err(error("wrp_registry_response", "The registrar response is not a compact JWS"))
        val header: JsonObject
        val payload: JsonObject
        val signature: ByteArray
        try {
            header = WrpJson.parseToJsonElement(parts[0].decodeFromBase64Url().decodeToString()).jsonObject
            payload = WrpJson.parseToJsonElement(parts[1].decodeFromBase64Url().decodeToString()).jsonObject
            signature = parts[2].decodeFromBase64Url()
        } catch (e: Exception) {
            return Err(error("wrp_registry_response", "The registrar response cannot be decoded: ${e.message}", exception = e))
        }
        val alg = (header["alg"] as? JsonPrimitive)?.contentOrNull
        if (alg == null || alg !in WrpSignatures.SUPPORTED_ALGORITHMS) {
            return Err(error("wrp_registry_alg", "Unsupported registrar signature algorithm '$alg'"))
        }
        val keys = keyResolver.resolveKeys(registryUri, header, jkuUrl).getOrElse { return Err(it) }
        val signedBytes = (parts[0] + "." + parts[1]).encodeToByteArray()
        val kid = (header["kid"] as? JsonPrimitive)?.contentOrNull
        val candidates = if (kid != null && keys.any { it.kid == kid }) keys.filter { it.kid == kid } else keys
        val key =
            candidates.firstOrNull { WrpSignatures.verify(alg, it, signedBytes, signature) }
                ?: return Err(error("wrp_registry_signature", "The registrar response signature does not verify", ErrorCategory.UNAUTHORIZED))
        val decoded =
            try {
                WrpJson.decodeFromJsonElement(deserializer, payload)
            } catch (e: Exception) {
                return Err(error("wrp_registry_payload", "The registrar payload does not match TS5: ${e.message}", exception = e))
            }
        return Ok(WrpRegistryResponse(payload = decoded, protectedHeader = header, verificationKey = key, jkuUrl = jkuUrl))
    }

    private fun queryString(vararg parameters: Pair<String, String?>): String {
        val present = parameters.filter { it.second != null }
        if (present.isEmpty()) return ""
        return "?" + present.joinToString("&") { (name, value) -> name + "=" + value!!.encodeUrlComponent() }
    }

    private fun error(
        code: String,
        message: String,
        category: ErrorCategory = ErrorCategory.VALIDATION,
        exception: Exception? = null,
    ): IdkError = IdkError.fromString(code = code, message = message, category = category, exception = exception)
}
