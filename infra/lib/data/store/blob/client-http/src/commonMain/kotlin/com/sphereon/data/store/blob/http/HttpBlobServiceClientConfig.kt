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

import com.sphereon.data.store.blob.AbstractBlobStoreConfig
import com.sphereon.data.store.blob.BlobStoreConfigBase
import com.sphereon.data.store.blob.BlobStoreScopeBinding
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Authentication mode for outbound HTTP blob service calls.
 */
@Serializable
enum class HttpBlobAuthMode {
    /** Forward session JWT. Server extracts tenant/principal from OIDC claims. */
    BEARER,

    /** OAuth2 client credentials grant for M2M tokens. */
    CLIENT_CREDENTIALS,

    /** Static bearer token (dev/testing). */
    STATIC_TOKEN,
}

/**
 * Authentication configuration for HTTP blob service calls.
 */
@Serializable
data class HttpBlobAuthConfig(
    val mode: HttpBlobAuthMode = HttpBlobAuthMode.BEARER,
    /** Opaque ID for the static bearer token. The token itself is never serialized. */
    @SerialName("tokenSecretId")
    val tokenSecretId: String? = null,
    /** OAuth2 token endpoint URL (CLIENT_CREDENTIALS mode) */
    @SerialName("tokenUri")
    val tokenUri: String? = null,
    /** OAuth2 client ID (CLIENT_CREDENTIALS mode) */
    @SerialName("clientId")
    val clientId: String? = null,
    /** Opaque ID for the OAuth2 client secret. The secret itself is never serialized. */
    @SerialName("clientSecretId")
    val clientSecretId: String? = null,
    /** OAuth2 scopes to request */
    val scopes: List<String> = emptyList(),
) {
    init {
        tokenSecretId?.requireOpaqueSecretId("tokenSecretId")
        clientSecretId?.requireOpaqueSecretId("clientSecretId")

        when (mode) {
            HttpBlobAuthMode.BEARER -> {
                require(tokenSecretId == null && clientSecretId == null) {
                    "BEARER authentication derives credentials from the authenticated session"
                }
            }

            HttpBlobAuthMode.STATIC_TOKEN -> {
                require(tokenSecretId != null && clientSecretId == null) {
                    "STATIC_TOKEN authentication requires only tokenSecretId"
                }
            }

            HttpBlobAuthMode.CLIENT_CREDENTIALS -> {
                require(clientSecretId != null && tokenSecretId == null) {
                    "CLIENT_CREDENTIALS authentication requires only clientSecretId"
                }
            }
        }
    }
}

internal fun String.requireOpaqueSecretId(fieldName: String) {
    require(OPAQUE_SECRET_ID_PATTERN.matches(this)) {
        "$fieldName must be an opaque server-generated secret ID"
    }
}

private val OPAQUE_SECRET_ID_PATTERN = Regex("""^sec_[A-Za-z0-9_-]{16,128}$""")

/**
 * Configuration for an HTTP blob service client connecting to service-data's blob REST API.
 *
 * ```properties
 * blob.stores.remote.type=http
 * blob.stores.remote.baseUrl=http://service-data:8080
 * blob.stores.remote.remoteStoreId=documents
 * blob.stores.remote.auth.mode=BEARER
 * ```
 */
@Serializable
@SerialName("http")
data class HttpBlobServiceClientConfig(
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    override val id: String = "http",
    @SerialName("scopebinding")
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    override val scopeBinding: BlobStoreScopeBinding = BlobStoreScopeBinding.TENANT,
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    override val enabled: Boolean = true,
    /** Base URL of the blob service (e.g., http://service-data:8080) */
    @SerialName("baseUrl")
    val baseUrl: String = "",
    /** Store id on the remote blob service that this client reads and writes. Required; there is no default store. */
    @SerialName("remoteStoreId")
    val remoteStoreId: String,
    /** Authentication configuration */
    val auth: HttpBlobAuthConfig = HttpBlobAuthConfig(),
    /** Connection timeout in milliseconds */
    @SerialName("connectionTimeoutMs")
    val connectionTimeoutMs: Long = 10_000,
    /** Request timeout in milliseconds */
    @SerialName("requestTimeoutMs")
    val requestTimeoutMs: Long = 60_000,
) : AbstractBlobStoreConfig(),
    BlobStoreConfigBase {
    @EncodeDefault(EncodeDefault.Mode.ALWAYS)
    override val backendId: String = BACKEND_ID

    companion object {
        const val BACKEND_ID = "http"
    }
}
