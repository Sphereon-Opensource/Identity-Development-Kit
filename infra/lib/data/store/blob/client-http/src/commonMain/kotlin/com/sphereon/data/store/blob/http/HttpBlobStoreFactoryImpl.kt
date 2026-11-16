/*
 * Copyright 2023-2026 Sphereon International B.V.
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
 */

package com.sphereon.data.store.blob.http

import com.sphereon.core.api.conf.OpaqueSecretResolver
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.data.store.blob.BlobStore
import com.sphereon.data.store.blob.BlobStoreConfigBase
import com.sphereon.data.store.blob.BlobStoreFactory
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.plugins.auth.Auth
import io.ktor.client.plugins.auth.providers.BearerTokens
import io.ktor.client.plugins.auth.providers.bearer
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.forms.submitForm
import io.ktor.http.Parameters
import io.ktor.serialization.kotlinx.json.json
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Factory for creating [HttpBlobStoreAdapter] instances backed by [HttpBlobServiceClient].
 *
 * Uses [HttpClientFactory] to create the underlying HTTP client with proper platform engine.
 * For CLIENT_CREDENTIALS auth mode, installs Ktor Auth plugin for automatic token management.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<BlobStoreFactory>())
class HttpBlobStoreFactoryImpl(
    private val httpClientFactory: HttpClientFactory,
    private val opaqueSecretResolver: OpaqueSecretResolver,
) : BlobStoreFactory {
    override val backendId: String = HttpBlobServiceClientConfig.BACKEND_ID

    override fun create(
        config: BlobStoreConfigBase,
        execution: SessionExecution?,
    ): BlobStore {
        require(config.backendId.equals(backendId, ignoreCase = true)) {
            "HttpBlobStoreFactory cannot create backend '${config.backendId}'. Supported: '$backendId'"
        }

        val typedConfig =
            config as? HttpBlobServiceClientConfig
                ?: throw IllegalArgumentException(
                    "HTTP blob store requires HttpBlobServiceClientConfig, got ${config::class.simpleName}. " +
                        "Ensure 'blob.stores.${config.id}.type=http' is set in config.",
                )

        require(typedConfig.baseUrl.isNotBlank()) {
            "HTTP blob store config '${config.id}' must have a non-blank 'baseUrl'"
        }
        require(typedConfig.remoteStoreId.isNotBlank()) {
            "HTTP blob store config '${config.id}' must name the remote store in 'blob.stores.${config.id}.remoteStoreId'"
        }

        val httpClient = createHttpClient(typedConfig)
        val client =
            HttpBlobServiceClient(
                config = typedConfig,
                http = httpClient,
                execution = execution,
                opaqueSecretResolver = opaqueSecretResolver,
            )

        val tenantId =
            try {
                execution?.sessionContext?.context?.tenant?.tenantId?.takeIf {
                    it.isNotBlank() && it != "<anonymous>"
                } ?: "default"
            } catch (_: Exception) {
                // Ignored: session context not available for tenant resolution
                "default"
            }

        return HttpBlobStoreAdapter(client = client, tenantId = tenantId)
    }

    private fun createHttpClient(config: HttpBlobServiceClientConfig): HttpClient {
        val baseClient =
            httpClientFactory.createClient(
                HttpClientOptions(
                    enableContentNegotiation = true,
                ),
            )

        return when (config.auth.mode) {
            HttpBlobAuthMode.BEARER, HttpBlobAuthMode.STATIC_TOKEN -> {
                // Auth headers applied per-request by HttpBlobServiceClient.applyAuth()
                baseClient
            }

            HttpBlobAuthMode.CLIENT_CREDENTIALS -> {
                val tokenUri =
                    config.auth.tokenUri
                        ?: throw IllegalArgumentException("HTTP blob client credentials requires 'auth.tokenUri'")
                val clientId =
                    config.auth.clientId
                        ?: throw IllegalArgumentException("HTTP blob client credentials requires 'auth.clientId'")
                val clientSecretId =
                    config.auth.clientSecretId
                        ?: throw IllegalArgumentException("HTTP blob client credentials requires 'auth.clientSecretId'")
                val scopes = config.auth.scopes

                // Create a new client with the Auth plugin wrapping the factory-created engine
                HttpClient(baseClient.engine) {
                    install(ContentNegotiation) {
                        json(
                            Json {
                                encodeDefaults = true
                                ignoreUnknownKeys = true
                            },
                        )
                    }
                    install(Auth) {
                        bearer {
                            loadTokens {
                                fetchToken(tokenUri, clientId, clientSecretId, scopes)
                            }
                            refreshTokens {
                                fetchToken(tokenUri, clientId, clientSecretId, scopes)
                            }
                        }
                    }
                }
            }
        }
    }

    private suspend fun fetchToken(
        tokenUri: String,
        clientId: String,
        clientSecretId: String,
        scopes: List<String>,
    ): BearerTokens {
        val clientSecret = resolveCredential(clientSecretId)
        val tokenClient =
            httpClientFactory.createClient(
                HttpClientOptions(enableContentNegotiation = true),
            )
        try {
            val response =
                tokenClient.submitForm(
                    url = tokenUri,
                    formParameters =
                        Parameters.build {
                            append("grant_type", "client_credentials")
                            append("client_id", clientId)
                            append("client_secret", clientSecret)
                            if (scopes.isNotEmpty()) {
                                append("scope", scopes.joinToString(" "))
                            }
                        },
                )
            val body = response.body<JsonObject>()
            val accessToken =
                checkNotNull((body["access_token"] as? JsonPrimitive)?.content) {
                    "Token endpoint did not return access_token"
                }
            return BearerTokens(accessToken = accessToken, refreshToken = "")
        } finally {
            tokenClient.close()
        }
    }

    private suspend fun resolveCredential(secretId: String): String {
        secretId.requireOpaqueSecretId("clientSecretId")
        val result = opaqueSecretResolver.resolve(secretId)
        if (result.isErr || result.value.isBlank()) {
            throw IllegalStateException("HTTP blob credential is unavailable")
        }
        return result.value
    }
}
