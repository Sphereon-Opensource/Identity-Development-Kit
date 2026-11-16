package com.sphereon.wallet.history.impl

import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RecordClaimSegmentsTest {
    @Test
    fun typedClaimPathsTakeTheSegmentFormOfDisclosedRequestPaths() {
        val path = listOf(ClaimPathSegment.Property("degrees"), ClaimPathSegment.Index(2), ClaimPathSegment.AnyArrayElement, ClaimPathSegment.Property("a/b"))

        val segments = path.recordSegments()

        assertEquals(listOf("degrees", "2", "*", "a/b"), segments)
        assertEquals(segments, claimPathOf(claimPathKey(segments)))
    }

    @Test
    fun anyArrayElementMatchesEveryIndexOfARecordedValue() {
        val path = listOf(ClaimPathSegment.Property("degrees"), ClaimPathSegment.AnyArrayElement).recordSegments()

        assertTrue(pathMatches(path, claimPathKey(listOf("degrees", "0"))))
        assertTrue(pathMatches(path, claimPathKey(listOf("degrees", "1", "name"))))
    }
}
