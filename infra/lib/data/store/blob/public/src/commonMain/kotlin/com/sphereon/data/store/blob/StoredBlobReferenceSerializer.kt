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

package com.sphereon.data.store.blob

import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.nullable
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Serializer for an optional [BlobInfo] reference kept inside a persisted record.
 *
 * Records written before every blob reference named its store hold references without a `storeId`.
 * Such a reference cannot select a store, so it decodes as null instead of failing the whole record;
 * the consumer that owns the record reads its bytes through its own configured store. References with
 * a store id decode unchanged.
 */
object StoredBlobReferenceSerializer : KSerializer<BlobInfo?> {
    private val delegate: KSerializer<BlobInfo?> = BlobInfo.serializer().nullable

    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(
        encoder: Encoder,
        value: BlobInfo?,
    ) = delegate.serialize(encoder, value)

    override fun deserialize(decoder: Decoder): BlobInfo? {
        if (decoder !is JsonDecoder) return delegate.deserialize(decoder)
        val element = decoder.decodeJsonElement()
        val storeId = ((element as? JsonObject)?.get("storeId") as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (storeId.isNullOrBlank()) return null
        return decoder.json.decodeFromJsonElement(BlobInfo.serializer(), element)
    }
}
