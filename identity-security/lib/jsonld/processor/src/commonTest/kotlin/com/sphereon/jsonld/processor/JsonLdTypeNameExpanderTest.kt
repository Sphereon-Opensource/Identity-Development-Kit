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

package com.sphereon.jsonld.processor

import com.sphereon.core.api.Err
import com.sphereon.core.api.Ok
import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.LinkedDataDocument
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class JsonLdTypeNameExpanderTest {
    private val definitions = "https://example.org/contexts/definitions"
    private val vocabulary = "https://example.org/contexts/vocabulary"
    private val vocab = "https://example.org/vocab#"

    private val contexts: Map<String, JsonElement> =
        mapOf(
            definitions to
                buildJsonObject {
                    putJsonObject("@context") {
                        putJsonObject("Degree") { put("@id", "https://example.org/terms#Degree") }
                    }
                },
            vocabulary to buildJsonObject { putJsonObject("@context") { put("@vocab", vocab) } },
        )

    private val loader =
        LinkedDataDocumentLoader { iri ->
            contexts[iri]?.let { Ok(LinkedDataDocument(iri, it)) } ?: Err(JsonLdError.LoadingDocumentFailed(iri, "not served"))
        }

    private val expander = JsonLdTypeNameExpander(loader)

    @Test
    fun shouldExpandDefinedTermsInOrder() =
        runTest {
            val result = expander.expand(listOf(definitions, vocabulary), listOf("Degree", "Other"))

            assertEquals(listOf("https://example.org/terms#Degree", "${vocab}Other"), result.getOrNull())
        }

    @Test
    fun shouldPassAbsoluteIrisThrough() =
        runTest {
            val result = expander.expand(listOf(definitions), listOf("https://types.example/Custom"))

            assertEquals(listOf("https://types.example/Custom"), result.getOrNull())
        }

    @Test
    fun shouldRefuseANameThatStaysRelativeAndNameIt() =
        runTest {
            val result = expander.expand(listOf(definitions), listOf("Degree", "Unknown"))

            assertTrue(result.isErr)
            assertTrue(result.error.message.defaultMessage.contains("'Unknown'"))
        }

    @Test
    fun shouldRefuseWhenAContextCannotBeLoaded() =
        runTest {
            val result = expander.expand(listOf("https://example.org/missing"), listOf("Degree"))

            assertTrue(result.isErr)
            assertTrue(result.error.message.defaultMessage.contains("'Degree'"))
        }
}
