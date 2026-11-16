package com.sphereon.data.store.credential.design.model

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

class ClaimCardinalityTest {
    @Test
    fun decodeRequiresNonnegativeOrderedBoundsAndAllowsEmptyArrays() {
        assertEquals(ClaimCardinality(min = 0, max = 0), Json.decodeFromString(ClaimCardinality.serializer(), """{"min":0,"max":0}"""))
        assertEquals(ClaimCardinality(min = 1, max = null), Json.decodeFromString(ClaimCardinality.serializer(), """{"min":1}"""))
        assertFails { Json.decodeFromString(ClaimCardinality.serializer(), """{"min":-1}""") }
        assertFails { Json.decodeFromString(ClaimCardinality.serializer(), """{"max":-1}""") }
        assertFails { Json.decodeFromString(ClaimCardinality.serializer(), """{"min":2,"max":1}""") }
    }
}