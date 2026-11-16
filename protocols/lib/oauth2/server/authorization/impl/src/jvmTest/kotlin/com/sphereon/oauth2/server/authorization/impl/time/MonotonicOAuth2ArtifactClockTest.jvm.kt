/*
 * (c) 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.oauth2.server.authorization.impl.time

import com.sphereon.oauth2.server.authorization.time.MonotonicOAuth2ArtifactClock
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlin.time.TestTimeSource

class MonotonicOAuth2ArtifactClockTest {
    @Test
    fun `backwards wall clock correction does not extend artifact lifetime`() {
        val initial = Instant.parse("2026-07-19T06:00:00Z")
        val wallClock = MutableClock(initial)
        val monotonic = TestTimeSource()
        val clock = MonotonicOAuth2ArtifactClock(wallClock, monotonic)

        wallClock.instant = initial - 30.seconds
        monotonic += 62.seconds

        assertEquals(initial + 62.seconds, clock.now())
    }

    @Test
    fun wallClockStampIsNeverInTheArtifactClockFuture() {
        val initial = Instant.parse("2026-07-19T06:00:00Z")
        val wallClock = MutableClock(initial)
        val monotonic = TestTimeSource()
        val clock = MonotonicOAuth2ArtifactClock(wallClock, monotonic)

        // The wall clock ticks ahead of the anchored monotonic reading, as a coarse tick or rate drift does.
        monotonic += 10.seconds
        wallClock.instant = initial + 10.seconds + 2.milliseconds
        val issuedAt = wallClock.now()

        assertTrue(issuedAt <= clock.now())
        assertEquals(initial + 10.seconds + 2.milliseconds, clock.now())
    }

    @Test
    fun forwardWallLeadIsKeptWhenTheWallClockStepsBack() {
        val initial = Instant.parse("2026-07-19T06:00:00Z")
        val wallClock = MutableClock(initial)
        val monotonic = TestTimeSource()
        val clock = MonotonicOAuth2ArtifactClock(wallClock, monotonic)

        wallClock.instant = initial + 5.milliseconds
        val ahead = clock.now()
        wallClock.instant = initial - 30.seconds
        monotonic += 1.seconds

        assertEquals(initial + 5.milliseconds, ahead)
        assertEquals(initial + 1.seconds + 5.milliseconds, clock.now())
    }
}

private class MutableClock(
    var instant: Instant,
) : Clock {
    override fun now(): Instant = instant
}
