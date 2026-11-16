/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.data.store.credential.design.model

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class DesignBindingContextTest {
    private val json = Json

    @Test
    fun aLegacySingleContextStringReadsAsAOneElementList() {
        val binding = json.decodeFromString<DesignBinding>("""{"type":"Award","@context":"https://example.org/ctx/v1"}""")
        assertEquals(listOf("https://example.org/ctx/v1"), binding.context)
    }

    @Test
    fun anArrayOfContextsKeepsItsOrder() {
        val binding =
            json.decodeFromString<DesignBinding>(
                """{"type":"Award","@context":["https://www.w3.org/ns/credentials/v2","https://example.org/ctx/v1"]}""",
            )
        assertEquals(listOf("https://www.w3.org/ns/credentials/v2", "https://example.org/ctx/v1"), binding.context)
    }

    @Test
    fun aMissingContextStaysNull() {
        assertNull(json.decodeFromString<DesignBinding>("""{"type":"Award"}""").context)
    }

    @Test
    fun aSingleContextIsWrittenAsTheStringItWasBefore() {
        val written = json.encodeToJsonElement(DesignBinding.serializer(), DesignBinding(context = listOf("https://example.org/ctx/v1")))
        assertEquals(JsonPrimitive("https://example.org/ctx/v1"), written.jsonObject["@context"])
    }

    @Test
    fun severalContextsAreWrittenAsAnOrderedArray() {
        val written =
            json.encodeToJsonElement(
                DesignBinding.serializer(),
                DesignBinding(context = listOf("https://www.w3.org/ns/credentials/v2", "https://example.org/ctx/v1")),
            )
        assertEquals(
            JsonArray(listOf(JsonPrimitive("https://www.w3.org/ns/credentials/v2"), JsonPrimitive("https://example.org/ctx/v1"))),
            (written as JsonObject)["@context"],
        )
    }

    @Test
    fun roundTripsBothShapes() {
        for (contexts in listOf(listOf("https://example.org/a"), listOf("https://example.org/a", "https://example.org/b"))) {
            val binding = DesignBinding(type = "Award", context = contexts)
            assertEquals(binding, json.decodeFromString<DesignBinding>(json.encodeToString(DesignBinding.serializer(), binding)))
        }
    }

    @Test
    fun refusesAContextThatIsNeitherAStringNorAnArrayOfStrings() {
        assertFailsWith<Exception> { json.decodeFromString<DesignBinding>("""{"@context":42}""") }
        assertFailsWith<Exception> { json.decodeFromString<DesignBinding>("""{"@context":["https://example.org/a",1]}""") }
    }

    @Test
    fun textColumnFormKeepsOneContextPlainAndSeveralAsAnArray() {
        assertNull(DesignBindingContexts.encode(null))
        assertNull(DesignBindingContexts.encode(emptyList()))
        assertEquals("https://example.org/a", DesignBindingContexts.encode(listOf("https://example.org/a")))
        val several = listOf("https://example.org/a", "https://example.org/b")
        assertEquals("""["https://example.org/a","https://example.org/b"]""", DesignBindingContexts.encode(several))

        assertNull(DesignBindingContexts.decode(null))
        assertEquals(listOf("https://example.org/a"), DesignBindingContexts.decode("https://example.org/a"))
        assertEquals(several, DesignBindingContexts.decode(DesignBindingContexts.encode(several)))
    }
}
