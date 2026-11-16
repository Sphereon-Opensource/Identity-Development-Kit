package com.sphereon.core.api.time

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

class InstantPrecisionTest {
    @Test
    fun dropsSubMicrosecondDigits() {
        assertEquals(
            Instant.parse("2026-11-05T05:46:00.123456Z"),
            Instant.parse("2026-11-05T05:46:00.123456789Z").truncatedToMicroseconds(),
        )
    }

    @Test
    fun neverRoundsUpLikeDatabaseStorage() {
        val captured = Instant.parse("2026-11-05T05:46:00.123456999Z")
        val truncated = captured.truncatedToMicroseconds()
        assertTrue(truncated <= captured)
        assertEquals(Instant.parse("2026-11-05T05:46:00.123456Z"), truncated)
    }

    @Test
    fun keepsMicrosecondInstantsAndPreEpochValues() {
        val exact = Instant.parse("2026-11-05T05:46:00.123456Z")
        assertSame(exact, exact.truncatedToMicroseconds())
        assertEquals(
            Instant.parse("1969-12-31T23:59:59.999999Z"),
            Instant.parse("1969-12-31T23:59:59.999999999Z").truncatedToMicroseconds(),
        )
    }

    @Test
    fun clockReadsAtMicrosecondPrecision() {
        val clock = object : Clock {
            override fun now(): Instant = Instant.parse("2026-11-05T05:46:00.123456789Z")
        }
        assertEquals(Instant.parse("2026-11-05T05:46:00.123456Z"), clock.nowAtMicroseconds())
    }
}
