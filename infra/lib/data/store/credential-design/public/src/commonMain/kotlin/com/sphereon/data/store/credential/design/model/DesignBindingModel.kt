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

package com.sphereon.data.store.credential.design.model

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.Json
import kotlin.jvm.JvmOverloads
import kotlin.time.Instant
import kotlin.uuid.Uuid

@JsExportCompat
@Serializable
enum class CredentialTypeFormat {
    SD_JWT_VC,
    MSO_MDOC,
    W3C_VC,
}

@JsExportCompat
@Serializable
data class CredentialTypeDescriptor
    @JvmOverloads
    constructor(
        val format: CredentialTypeFormat,
        val vct: String? = null,
        val docType: String? = null,
        @SerialName("type")
        val type: String? = null,
        @SerialName("@context")
        val context: String? = null,
    )

@JsExportCompat
@Serializable
data class DesignBinding
    @JvmOverloads
    constructor(
        val vct: String? = null,
        val vctHostingMode: VctHostingMode = VctHostingMode.NONE,
        val credentialConfigurationId: String? = null,
        val schemaId: String? = null,
        val docType: String? = null,
        @SerialName("type")
        val type: String? = null,
        /**
         * Ordered JSON-LD contexts of the credential, in document order. A binding written with a
         * single `@context` string stays readable as a one-element list, and a one-element list is
         * written back as that string, so stored and exchanged data keep their existing shape.
         */
        @SerialName("@context")
        @Serializable(with = DesignBindingContextsSerializer::class)
        val context: List<String>? = null,
        val issuerId: String? = null,
        val issuerDid: String? = null,
        val issuerUri: String? = null,
        val verifierClientId: String? = null,
        val ocaSaid: String? = null,
        val credentialType: CredentialTypeDescriptor? = null,
        val credentialDesignId: Uuid? = null,
        val credentialDesignVersion: Int? = null,
        val activeFrom: Instant? = null,
        val activeUntil: Instant? = null,
    )

@JsExportCompat
@Serializable
enum class DesignBindingKey {
    VCT,
    VCT_HOSTING_MODE,
    CREDENTIAL_CONFIGURATION_ID,
    SCHEMA_ID,
    DOC_TYPE,
    TYPE,
    CONTEXT,
    ISSUER_ID,
    ISSUER_DID,
    ISSUER_URI,
    VERIFIER_CLIENT_ID,
    OCA_SAID,
    CREDENTIAL_TYPE_FORMAT,
    CREDENTIAL_DESIGN_ID,
    CREDENTIAL_DESIGN_VERSION,
}

/**
 * Serializer of [DesignBinding.context]. It reads either a single `@context` string or an ordered
 * array of strings, and writes a single context as a plain string and several as an array, so a
 * binding with one context serializes exactly as it did when the field was a single string.
 */
object DesignBindingContextsSerializer : KSerializer<List<String>> {
    private val delegate = ListSerializer(String.serializer())
    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(
        encoder: Encoder,
        value: List<String>,
    ) {
        if (encoder is JsonEncoder) {
            encoder.encodeJsonElement(
                if (value.size == 1) JsonPrimitive(value.single()) else JsonArray(value.map(::JsonPrimitive)),
            )
        } else {
            delegate.serialize(encoder, value)
        }
    }

    override fun deserialize(decoder: Decoder): List<String> {
        if (decoder !is JsonDecoder) return delegate.deserialize(decoder)
        return when (val element: JsonElement = decoder.decodeJsonElement()) {
            is JsonPrimitive -> {
                require(element.isString) { "@context must be a string or an array of strings" }
                listOf(element.content)
            }
            is JsonArray ->
                element.map {
                    val primitive = it as? JsonPrimitive
                    require(primitive != null && primitive.isString) { "@context entries must be strings" }
                    primitive.content
                }
            else -> throw IllegalArgumentException("@context must be a string or an array of strings")
        }
    }
}

/**
 * Text form of a binding's ordered contexts in a single text column: one context is stored as the
 * plain string, as before, and several as a JSON array. An IRI never starts with `[`, so the two
 * forms cannot be confused.
 */
object DesignBindingContexts {
    fun encode(contexts: List<String>?): String? =
        when {
            contexts.isNullOrEmpty() -> null
            contexts.size == 1 -> contexts.single()
            else -> Json.encodeToString(ListSerializer(String.serializer()), contexts)
        }

    fun decode(stored: String?): List<String>? =
        when {
            stored.isNullOrEmpty() -> null
            stored.startsWith("[") -> Json.decodeFromString(ListSerializer(String.serializer()), stored)
            else -> listOf(stored)
        }
}
