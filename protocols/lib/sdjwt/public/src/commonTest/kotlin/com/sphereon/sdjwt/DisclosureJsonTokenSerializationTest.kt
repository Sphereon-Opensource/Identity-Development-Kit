/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.sdjwt

import com.sphereon.core.api.decodeFromBase64Url
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals

class DisclosureJsonTokenSerializationTest {
    @Test
    fun objectPropertyPreservesParsedNestedNumericTokensAndJsonEscaping() {
        val value =
            Json.parseToJsonElement(
                """{"nested":[[9007199254740993.010,9007199254740992.009]],"text":"quote: \" slash: \\"}""",
            )

        val disclosure = Disclosure.objectProperty(FixedSaltProvider, "amount", value)

        assertEquals(
            """["fixed-salt","amount",{"nested":[[9007199254740993.010,9007199254740992.009]],"text":"quote: \" slash: \\"}]""",
            disclosure.encoded.decodeFromBase64Url().decodeToString(),
        )
    }

    @Test
    fun arrayElementPreservesParsedNestedNumericTokensAndPrimitiveKinds() {
        val value = Json.parseToJsonElement("""[[9007199254740993.010],{"enabled":true,"missing":null}]""")

        val disclosure = Disclosure.arrayElement(FixedSaltProvider, value)

        assertEquals(
            """["fixed-salt",[[9007199254740993.010],{"enabled":true,"missing":null}]]""",
            disclosure.encoded.decodeFromBase64Url().decodeToString(),
        )
    }

    private object FixedSaltProvider : SaltProvider {
        override fun generateSalt(length: Int): String = "fixed-salt"
    }
}
