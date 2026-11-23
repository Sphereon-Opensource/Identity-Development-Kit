/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.jsonld.loader.https

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.cache.CacheGetArgs
import com.sphereon.core.api.cache.CacheGetResult
import com.sphereon.core.api.cache.CacheInvalidateArgs
import com.sphereon.core.api.cache.CacheInvalidateResult
import com.sphereon.core.api.cache.CachePutArgs
import com.sphereon.core.api.cache.CachePutResult
import com.sphereon.core.api.cache.CacheRemoveArgs
import com.sphereon.core.api.cache.CacheRemoveResult
import com.sphereon.core.api.cache.CacheRequirements
import com.sphereon.core.api.cache.CacheSerializers
import com.sphereon.core.api.cache.CacheService
import com.sphereon.core.api.cache.CacheStatistics
import com.sphereon.core.api.cache.CacheTtlConfig
import com.sphereon.core.api.cache.MapCacheBackend
import com.sphereon.core.api.cache.ScopedCache
import com.sphereon.core.api.cache.ScopedCacheImpl
import com.sphereon.core.api.error.IdkError
import com.sphereon.ktor.http.client.provider.HttpClientEngineType
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.ktor.http.client.provider.UrlValidationPolicy
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headers

/**
 * A stand-in for the host that publishes JSON-LD documents: answers the configured addresses from memory and records
 * every request and the egress policy of every client the loader asked for. Nothing leaves the process.
 */
class StubContextHost(
    private val answers: Map<String, Answer>,
) : HttpClientFactory {
    class Answer(
        val body: String,
        val contentType: String,
        val status: HttpStatusCode = HttpStatusCode.OK,
        val headers: Map<String, String> = emptyMap(),
    )

    val requests = mutableListOf<String>()
    val urlValidations = mutableListOf<UrlValidationPolicy?>()

    override fun createClient(options: HttpClientOptions): HttpClient {
        urlValidations += options.urlValidation
        return HttpClient(
            MockEngine { request ->
                val url = request.url.toString()
                requests += url
                val answer = answers[url] ?: Answer("", "text/plain", HttpStatusCode.NotFound)
                respond(
                    content = answer.body,
                    status = answer.status,
                    headers = headers {
                        append(HttpHeaders.ContentType, answer.contentType)
                        answer.headers.forEach { (name, value) -> append(name, value) }
                    },
                )
            },
        ) {
            followRedirects = false
        }
    }

    override fun isSupportedOptions(options: HttpClientOptions): Boolean = true

    override fun getEngineTypesSupported(): List<HttpClientEngineType> = emptyList()

    override fun getEngineTypeDefault(): HttpClientEngineType = HttpClientEngineType.OKHTTP
}

/** The app cache the default loader asks for, kept in memory. */
class InMemoryCacheService : CacheService {
    private val cache: ScopedCache<String, String> =
        ScopedCacheImpl(
            namespace = "jsonld.context.test",
            backend = MapCacheBackend(),
            keySerializer = CacheSerializers.string,
            valueSerializer = CacheSerializers.string,
            ttlConfig = CacheTtlConfig.DEFAULT,
        )

    override fun getCache(requirements: CacheRequirements): ScopedCache<String, String> = cache

    override suspend fun get(args: CacheGetArgs): IdkResult<CacheGetResult, IdkError> = error("unused")

    override suspend fun put(args: CachePutArgs): IdkResult<CachePutResult, IdkError> = error("unused")

    override suspend fun remove(args: CacheRemoveArgs): IdkResult<CacheRemoveResult, IdkError> = error("unused")

    override suspend fun invalidate(args: CacheInvalidateArgs): IdkResult<CacheInvalidateResult, IdkError> = error("unused")

    override suspend fun invalidateTenant(tenantId: String): IdkResult<CacheInvalidateResult, IdkError> = error("unused")

    override suspend fun invalidatePrincipal(tenantId: String, principalId: String): IdkResult<CacheInvalidateResult, IdkError> = error("unused")

    override fun stats(): Map<String, CacheStatistics> = emptyMap()

    override suspend fun isHealthy(): Boolean = true
}
