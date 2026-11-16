package com.sphereon.core.api.time

import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Drops the sub-microsecond part of this instant.
 *
 * PostgreSQL stores `timestamp` and `timestamptz` values with microsecond precision and rounds
 * any finer digits to the nearest microsecond, so a value can come back slightly later than it was
 * written. A platform clock can report 100-nanosecond digits while advancing only once per tick
 * (about 1 to 16 ms on Windows). An instant that is written, read back and compared with a fresh
 * `now()` in the same tick then looks like it lies in the future, and a strict check such as
 * `validFrom <= now` fails intermittently.
 *
 * Truncate an instant when it is captured, before it is persisted or compared, so the value in
 * memory equals the stored one. Truncation never moves an instant forward and keeps the order of
 * any two instants, so `a <= b` still holds for the truncated values.
 */
fun Instant.truncatedToMicroseconds(): Instant {
    val nanos = nanosecondsOfSecond
    val truncated = nanos - nanos % NANOS_PER_MICROSECOND
    return if (truncated == nanos) this else Instant.fromEpochSeconds(epochSeconds, truncated)
}

/** The current instant of this clock, truncated to microseconds; see [truncatedToMicroseconds]. */
fun Clock.nowAtMicroseconds(): Instant = now().truncatedToMicroseconds()

private const val NANOS_PER_MICROSECOND = 1_000
