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
 */

package com.sphereon.statuslist

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals

class CredentialStatusReferenceWireTest {
    private val json = Json { encodeDefaults = false }

    private fun reference(
        identifier: ByteArray? = byteArrayOf(1, 2, -3, 4),
        certificate: ByteArray? = byteArrayOf(-1, 0, 127),
    ) = CredentialStatusReference(
        mechanism = "mdoc_identifier_list",
        uri = "https://issuer.example/status/1",
        index = 3,
        identifier = identifier,
        certificate = certificate,
    )

    @Test
    fun referencesWithTheSameBytesAreEqualAndHashEqual() {
        val first = reference()
        val second = reference(identifier = byteArrayOf(1, 2, -3, 4), certificate = byteArrayOf(-1, 0, 127))
        assertEquals(first, second)
        assertEquals(first.hashCode(), second.hashCode())
    }

    @Test
    fun referencesWithDifferentBytesAreNotEqual() {
        assertNotEquals(reference(), reference(identifier = byteArrayOf(9)))
        assertNotEquals(reference(), reference(certificate = null))
    }

    @Test
    fun binaryFieldsEncodeAsUnpaddedBase64UrlStrings() {
        val encoded = json.encodeToJsonElement(CredentialStatusReference.serializer(), reference()).jsonObject
        assertEquals(JsonPrimitive("AQL9BA"), encoded["identifier"])
        assertEquals(JsonPrimitive("_wB_"), encoded["certificate"])
    }

    @Test
    fun encodedReferenceRoundTripsAndEqualsTheOriginal() {
        val original = reference()
        val text = json.encodeToString(CredentialStatusReference.serializer(), original)
        assertEquals(original, json.decodeFromString(CredentialStatusReference.serializer(), text))
    }

    @Test
    fun paddedBase64UrlIsAcceptedOnDecode() {
        val text = """{"mechanism":"m","uri":"u","index":1,"identifier":"AQL9BA=="}"""
        assertEquals(byteArrayOf(1, 2, -3, 4).toList(), json.decodeFromString(CredentialStatusReference.serializer(), text).identifier?.toList())
    }

    @Test
    fun nullBinaryFieldsAreOmitted() {
        val encoded = json.encodeToJsonElement(CredentialStatusReference.serializer(), reference(identifier = null, certificate = null)).jsonObject
        assertFalse("identifier" in encoded)
        assertFalse("certificate" in encoded)
    }
}
