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
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.jsonld.Iri
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive

/**
 * Expands type names, as an author writes them, to the type IRIs a node with the given `@context` would carry.
 *
 * Each name is expanded on its own with [JsonLdTypeExpander], so the result keeps the caller's order and a failure can
 * name the type that caused it. A name that already is an absolute IRI is returned unchanged. A name that does not
 * expand to an absolute IRI under the contexts, because none of them defines it and none declares a vocabulary, is
 * refused: a type that stays relative cannot be compared with the expanded types of a node.
 */
class JsonLdTypeNameExpander(
    loader: LinkedDataDocumentLoader,
) {
    private val expander = JsonLdTypeExpander(loader)

    /**
     * @param contexts the ordered `@context` IRIs to expand under
     * @param names the type names, compact terms or absolute IRIs
     * @return the expanded IRIs in the order of [names], or an error naming the first name that does not expand
     */
    suspend fun expand(
        contexts: List<String>,
        names: List<String>,
    ): IdkResult<List<String>, IdkError> {
        val context = JsonArray(contexts.map(::JsonPrimitive))
        val expanded = ArrayList<String>(names.size)
        for (name in names) {
            if (isAbsoluteIri(name)) {
                expanded += name
                continue
            }
            val result = expander.expandedRootTypes(context, JsonPrimitive(name))
            if (result.isErr) {
                return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(
                        message = "Credential type '$name' could not be expanded under $contexts: ${result.error.message.defaultMessage}",
                    ),
                )
            }
            val iri = result.value.singleOrNull()?.takeIf(::isAbsoluteIri)
                ?: return Err(
                    IdkError.ILLEGAL_ARGUMENT_ERROR(
                        message = "Credential type '$name' does not expand to an absolute IRI under $contexts",
                    ),
                )
            expanded += iri
        }
        return Ok(expanded)
    }

    private fun isAbsoluteIri(value: String): Boolean = Iri.tryParse(value)?.isAbsolute == true
}
