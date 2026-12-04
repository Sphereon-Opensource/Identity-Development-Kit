/*
 * Copyright 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.openid.oid4vp.common

import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkSet
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Ignores unsupported verifier keys per RFC 7517 section 5, using the existing JWK parser. */
internal object ClientMetadataJwkSetSerializer : KSerializer<JwkSet> {
    private val delegate = JwkSet.serializer()
    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(encoder: Encoder, value: JwkSet) = delegate.serialize(encoder, value)

    override fun deserialize(decoder: Decoder): JwkSet {
        if (decoder !is JsonDecoder) return delegate.deserialize(decoder)
        val set = decoder.decodeJsonElement() as? JsonObject ?: throw SerializationException("JWKS must be an object")
        val keys = set["keys"] as? JsonArray ?: throw SerializationException("JWKS keys must be an array")
        val supported =
            keys.mapNotNull { value ->
                val key = value as? JsonObject ?: throw SerializationException("Each JWKS key must be an object")
                try {
                    val parsed = Jwk.tryFromJsonObject(key).getOrNull() ?: return@mapNotNull null
                    // If the wire JWK declared a non-null string `crv` that did not resolve, or an
                    // AKP key whose mandatory `alg` did not resolve, treat the key as unsupported
                    // per RFC 7517 section 5 / RFC 9964 section 3.1.
                    val rawCrv = (key["crv"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    val rawAlg = (key["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    if ((rawCrv != null && parsed.crv == null) ||
                        (parsed.kty == com.sphereon.crypto.core.jose.JwaKeyType.AKP && rawAlg != null && parsed.alg == null)
                    ) {
                        return@mapNotNull null
                    }
                    parsed
                } catch (_: IllegalArgumentException) {
                    // Unknown key types, algorithms and curves cannot be used by this implementation.
                    null
                }
            }
        return JwkSet(supported.toTypedArray())
    }
}
