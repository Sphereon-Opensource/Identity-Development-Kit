/* (c) 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.oauth2.server.authorization.time

import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Named
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Clock
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlin.time.TimeSource

/** DI qualifier for the common expiry clock used by durable and in-process OAuth artifact stores. */
const val OAUTH2_ARTIFACT_CLOCK: String = "oauth2-artifact-clock"

/**
 * A wall-clock-compatible clock whose elapsed time cannot move backwards while the process runs.
 *
 * Authorization codes and PAR request URIs express absolute expiry instants in their storage
 * contracts, but their security lifetime is relative to issuance. Anchoring an instant once and
 * advancing it from the platform monotonic source prevents a backwards NTP/VM clock correction
 * from extending those lifetimes. A process restart deliberately re-anchors to the current wall
 * clock so persisted absolute instants remain meaningful.
 *
 * Instants stamped from the wall clock, such as a token's or a session's issue time, must never
 * lie in this clock's future. The anchored monotonic reading alone does not guarantee that: the
 * wall clock advances in ticks, so the anchor can be up to one tick behind, and the wall clock
 * runs at a slightly different rate than the monotonic source while it is being disciplined.
 * Each reading therefore takes the lead of the wall clock over the monotonic reading into
 * account. That lead only grows: a forward wall correction moves this clock forward, which can
 * only shorten a lifetime, and a backward one is ignored.
 */
@OptIn(ExperimentalAtomicApi::class)
class MonotonicOAuth2ArtifactClock(
    private val wallClock: Clock = Clock.System,
    private val timeSource: TimeSource.WithComparableMarks = TimeSource.Monotonic,
) : Clock {
    private val anchorMark = timeSource.markNow()
    private val anchorInstant = wallClock.now()
    private val wallLeadNanos = AtomicLong(0L)

    override fun now(): Instant {
        val monotonic = anchorInstant + anchorMark.elapsedNow()
        val wallLead = (wallClock.now() - monotonic).inWholeNanoseconds
        while (true) {
            val lead = wallLeadNanos.load()
            if (wallLead <= lead) return monotonic + lead.nanoseconds
            if (wallLeadNanos.compareAndSet(lead, wallLead)) return monotonic + wallLead.nanoseconds
        }
    }
}

/**
 * The artifact clock, provided next to its qualifier: every module that stores OAuth artifacts depends on this one, so the
 * durable stores get the clock without also assembling the authorization server implementation.
 */
@ContributesTo(AppScope::class)
interface OAuth2ArtifactClockModule {
    @Provides
    @SingleIn(AppScope::class)
    @Named(OAUTH2_ARTIFACT_CLOCK)
    fun provideOAuth2ArtifactClock(): Clock = MonotonicOAuth2ArtifactClock()
}
