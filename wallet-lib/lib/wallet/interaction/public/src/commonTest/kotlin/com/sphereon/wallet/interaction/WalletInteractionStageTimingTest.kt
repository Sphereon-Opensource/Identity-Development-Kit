/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction

import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class WalletInteractionStageTimingTest {
    private val stageLine = Regex("^WALLET_INTERACTION_STAGE stage=oid4vci\\.token elapsedMs=(\\d+)$")
    private val failedStageLine = Regex("^WALLET_INTERACTION_STAGE stage=oid4vci\\.token elapsedMs=(\\d+) failed=true$")

    @Test
    fun stageLogsNameAndElapsedOnceAndReturnsTheBlockResult() =
        runTest {
            val lines = mutableListOf<String>()
            val result =
                walletInteractionStage("oid4vci.token", sink = { lines += it }) {
                    yield()
                    "value"
                }
            assertEquals("value", result)
            assertEquals(1, lines.size)
            val match = assertNotNull(stageLine.matchEntire(lines.single()), "unexpected line: ${lines.single()}")
            assertTrue(match.groupValues[1].toLong() >= 0)
        }

    @Test
    fun stagePropagatesTheSameExceptionAndLogsItAsFailed() {
        val lines = mutableListOf<String>()
        val thrown = IllegalStateException("boom")
        val caught =
            assertFailsWith<IllegalStateException> {
                walletInteractionStage("oid4vci.token", sink = { lines += it }) { throw thrown }
            }
        assertSame(thrown, caught)
        assertEquals(1, lines.size)
        assertTrue(failedStageLine.matches(lines.single()), "unexpected line: ${lines.single()}")
    }

    @Test
    fun stageEndsNormallyOnNonLocalReturn() {
        val lines = mutableListOf<String>()

        fun earlyExit(): String {
            walletInteractionStage("oid4vci.token", sink = { lines += it }) { return "early" }
        }

        assertEquals("early", earlyExit())
        assertEquals(1, lines.size)
        assertTrue(stageLine.matches(lines.single()), "unexpected line: ${lines.single()}")
    }

    @Test
    fun failingSinkDoesNotChangeTheResult() {
        val result = walletInteractionStage("oid4vci.token", sink = { error("sink down") }) { 42 }
        assertEquals(42, result)
    }

    @Test
    fun clockSumsItsStagesAndWritesOneSummaryLine() =
        runTest {
            val lines = mutableListOf<String>()
            val clock = WalletInteractionStageClock("submit-action", sink = { lines += it })
            assertEquals(1, clock.stage("oid4vci.token") { 1 })
            val thrown = IllegalArgumentException("bad")
            val caught = assertFailsWith<IllegalArgumentException> { clock.stage("oid4vci.token") { throw thrown } }
            assertSame(thrown, caught)
            clock.finish()

            assertEquals(3, lines.size)
            assertTrue(stageLine.matches(lines[0]), "unexpected line: ${lines[0]}")
            assertTrue(failedStageLine.matches(lines[1]), "unexpected line: ${lines[1]}")
            val summary =
                assertNotNull(
                    Regex("^WALLET_INTERACTION_COMMAND command=submit-action totalMs=(\\d+) stagesMs=(\\d+) unaccountedMs=(-?\\d+)$")
                        .matchEntire(lines[2]),
                    "unexpected line: ${lines[2]}",
                )
            val total = summary.groupValues[1].toLong()
            val stages = summary.groupValues[2].toLong()
            val stageSum =
                lines.take(2).sumOf { line -> Regex("elapsedMs=(\\d+)").find(line)!!.groupValues[1].toLong() }
            assertEquals(stageSum, stages)
            assertEquals(total - stages, summary.groupValues[3].toLong())
        }
}
