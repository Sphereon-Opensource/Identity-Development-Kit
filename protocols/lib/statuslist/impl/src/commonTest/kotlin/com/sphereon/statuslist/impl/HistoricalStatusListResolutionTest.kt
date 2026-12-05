/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.statuslist.impl

import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.di.context.NoOpSessionContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import com.sphereon.core.api.error.IdkError
import com.sphereon.statuslist.AllocateEntryArgs
import com.sphereon.statuslist.CreateStatusListArgs
import com.sphereon.statuslist.EntryRef
import com.sphereon.statuslist.MIN_BITSTRING_STATUS_LIST_ENTRIES
import com.sphereon.statuslist.StatusListContentTypes
import com.sphereon.statuslist.StatusListErrors
import com.sphereon.statuslist.StatusListRef
import com.sphereon.statuslist.StatusListSpec
import com.sphereon.statuslist.StatusListToken
import com.sphereon.statuslist.StatusProofFormat
import com.sphereon.statuslist.StatusPurpose
import com.sphereon.statuslist.StatusValues
import com.sphereon.statuslist.UpdateEntryStatusArgs
import com.sphereon.statuslist.impl.codec.StatusListCodec
import com.sphereon.statuslist.impl.driver.InMemoryStatusListDriver
import com.sphereon.statuslist.impl.driver.InMemoryStatusListStore
import com.sphereon.statuslist.impl.resolve.appendHistoricalTimeQueryParam
import com.sphereon.statuslist.impl.resolve.validateGenericCwtTemporalClaims
import com.sphereon.statuslist.impl.resolve.validateJwtStatusListTemporalClaims
import com.sphereon.statuslist.impl.resolve.validateMdocStatusListTemporalClaims
import com.sphereon.statuslist.spi.SignStatusListTokenArgs
import com.sphereon.statuslist.spi.StatusListSigner
import kotlinx.coroutines.test.runTest
import kotlinx.datetime.Instant
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class HistoricalStatusListResolutionTest {
    @Test
    fun `appendHistoricalTimeQueryParam appends unix timestamp safely and rejects conflicts`() {
        assertEquals(
            "https://example.com/statuslists/1?time=1686925000",
            appendHistoricalTimeQueryParam("https://example.com/statuslists/1", 1686925000L),
        )
        assertEquals(
            "https://example.com/statuslists/1?tenant=a&time=1686925000",
            appendHistoricalTimeQueryParam("https://example.com/statuslists/1?tenant=a", 1686925000L),
        )
        assertEquals(
            "https://example.com/statuslists/1?time=1686925000",
            appendHistoricalTimeQueryParam("https://example.com/statuslists/1?time=1686925000", 1686925000L),
        )
        assertFailsWith<IllegalArgumentException> {
            appendHistoricalTimeQueryParam("https://example.com/statuslists/1?time=100", 200L)
        }
        assertFailsWith<IllegalArgumentException> {
            appendHistoricalTimeQueryParam("https://example.com/statuslists/1", -1L)
        }
    }

    @Test
    fun `historical JWT Token Status List checks requested time within iat and exp and rejects CDN current token`() {
        val t0 = 1_700_000_000L
        val tExp = t0 + 3600L
        val nowFarInFuture = t0 + 86_400L * 365L // token is expired relative to now, which is expected for historical lookups!
        val historicalPayload = buildJsonObject {
            put("iat", t0)
            put("exp", tExp)
        }
        // Within [iat, exp) passes even when now > exp
        val ok = validateJwtStatusListTemporalClaims(
            payload = historicalPayload,
            spec = StatusListSpec.TOKEN_STATUS_LIST,
            nowEpochSeconds = nowFarInFuture,
            requestedHistoricalEpochSeconds = t0 + 1800L,
        )
        assertTrue(ok.isOk)
        assertEquals(t0, ok.value.issuedAtEpochSeconds)
        assertEquals(tExp, ok.value.expiresAtEpochSeconds)

        // CDN ignored ?time= and returned a newer current token (iat > requestedTime) -> MUST reject!
        val cdnCurrent = buildJsonObject {
            put("iat", t0 + 7200L)
            put("exp", t0 + 10_800L)
        }
        assertTrue(
            validateJwtStatusListTemporalClaims(
                payload = cdnCurrent,
                spec = StatusListSpec.TOKEN_STATUS_LIST,
                nowEpochSeconds = nowFarInFuture,
                requestedHistoricalEpochSeconds = t0 + 1800L,
            ).isErr,
        )

        // Missing exp or iat -> MUST reject for historical lookup!
        assertTrue(
            validateJwtStatusListTemporalClaims(
                payload = buildJsonObject { put("iat", t0) },
                spec = StatusListSpec.TOKEN_STATUS_LIST,
                nowEpochSeconds = nowFarInFuture,
                requestedHistoricalEpochSeconds = t0 + 1800L,
            ).isErr,
        )
    }

    @Test
    fun `historical W3C Bitstring Status List checks requested time within validFrom and validUntil`() {
        val t0 = Instant.parse("2025-01-01T00:00:00Z")
        val tExp = Instant.parse("2025-01-02T00:00:00Z")
        val nowFarInFuture = Instant.parse("2026-12-04T00:00:00Z").epochSeconds
        val payload = buildJsonObject {
            put("validFrom", t0.toString())
            put("validUntil", tExp.toString())
        }
        val ok = validateJwtStatusListTemporalClaims(
            payload = payload,
            spec = StatusListSpec.BITSTRING_STATUS_LIST,
            nowEpochSeconds = nowFarInFuture,
            requestedHistoricalEpochSeconds = Instant.parse("2025-01-01T12:00:00Z").epochSeconds,
        )
        assertTrue(ok.isOk)
        assertEquals(t0.epochSeconds, ok.value.issuedAtEpochSeconds)
        assertEquals(tExp.epochSeconds, ok.value.expiresAtEpochSeconds)

        // Before validFrom (CDN served newer snapshot) -> MUST reject
        assertTrue(
            validateJwtStatusListTemporalClaims(
                payload = payload,
                spec = StatusListSpec.BITSTRING_STATUS_LIST,
                nowEpochSeconds = nowFarInFuture,
                requestedHistoricalEpochSeconds = Instant.parse("2024-12-31T23:59:59Z").epochSeconds,
            ).isErr,
        )
        // Missing validUntil -> MUST reject
        assertTrue(
            validateJwtStatusListTemporalClaims(
                payload = buildJsonObject { put("validFrom", t0.toString()) },
                spec = StatusListSpec.BITSTRING_STATUS_LIST,
                nowEpochSeconds = nowFarInFuture,
                requestedHistoricalEpochSeconds = Instant.parse("2025-01-01T12:00:00Z").epochSeconds,
            ).isErr,
        )
    }

    @Test
    fun `historical CWT and mdoc CWT temporal validation verifies iat and exp window`() {
        val iat = 1_700_000_000L
        val exp = iat + 3600L
        val farFutureNow = iat + 10_000_000L
        assertTrue(validateGenericCwtTemporalClaims(exp, farFutureNow, iat, iat + 60L).isOk)
        assertTrue(validateGenericCwtTemporalClaims(exp, farFutureNow, iat, iat - 1L).isErr)
        assertTrue(validateGenericCwtTemporalClaims(exp, farFutureNow, null, iat + 60L).isErr)
        assertTrue(validateMdocStatusListTemporalClaims(exp, iat, 300L, farFutureNow, iat + 60L).isOk)
        assertTrue(validateMdocStatusListTemporalClaims(exp, iat, 300L, farFutureNow, exp).isErr)
    }

    @Test
    fun `in-memory driver tracks entry timestamps, entry history, and serves historical snapshots for TSL and Bitstring`() = runTest {
        val store = InMemoryStatusListStore()
        val fakeSigner = object : StatusListSigner {
            override suspend fun signStatusListToken(args: SignStatusListTokenArgs) =
                Ok(
                    StatusListToken(
                        token = "${args.spec.value}|${args.issuedAtEpochSeconds}|${args.expiresAtEpochSeconds}|${args.encodedList}",
                        contentType = args.proofFormat.contentType,
                        ttlSeconds = args.ttlSeconds,
                        issuedAt = Instant.fromEpochSeconds(args.issuedAtEpochSeconds),
                        expiresAt = args.expiresAtEpochSeconds?.let { Instant.fromEpochSeconds(it) },
                    ),
                )
        }
        val testExecution = object : SessionExecution {
            override val sessionContext: SessionContext = NoOpSessionContext
            override val sessionContextManager: SessionContextManager
                get() = error("not used")
            override val log: SessionLogService
                get() = error("not used")
            override val conf: ContextConfig
                get() = error("not used")
        }
        val driver = InMemoryStatusListDriver(store, fakeSigner, testExecution)

        val tCreate = Instant.parse("2026-01-01T00:00:00Z")
        val tAlloc = Instant.parse("2026-01-01T01:00:00Z")
        val tRevoke = Instant.parse("2026-01-01T02:00:00Z")

        for ((spec, format, length) in listOf(
            Triple(StatusListSpec.TOKEN_STATUS_LIST, StatusProofFormat.JWT, 1024),
            Triple(StatusListSpec.BITSTRING_STATUS_LIST, StatusProofFormat.VC_JWT, MIN_BITSTRING_STATUS_LIST_ENTRIES),
        )) {
            val cid = "hist-${spec.value}"
            val uri = "https://example.com/public/statuslists/$cid"
            val created = driver.createStatusList(
                CreateStatusListArgs(
                    correlationId = cid,
                    spec = spec,
                    proofFormat = format,
                    issuer = "https://example.com",
                    statusListUri = uri,
                    length = length,
                    validFrom = tCreate,
                    ttlSeconds = 86_400L,
                    historicalResolutionEnabled = true,
                ),
            ).getOrThrow()
            assertTrue(created.historicalResolutionEnabled)

            val allocated = driver.allocateEntry(
                AllocateEntryArgs(
                    statusList = StatusListRef(id = created.id),
                    explicitIndex = 7,
                    credentialId = "cred-7",
                    initialValue = StatusValues.VALID,
                    effectiveAt = tAlloc,
                ),
            ).getOrThrow()
            assertEquals(tAlloc, allocated.createdAt)
            assertEquals(tAlloc, allocated.updatedAt)

            val revoked = driver.updateEntryStatus(
                UpdateEntryStatusArgs(
                    entry = EntryRef(statusListId = created.id, credentialId = "cred-7"),
                    value = StatusValues.INVALID,
                    effectiveAt = tRevoke,
                ),
            ).getOrThrow()
            assertEquals(tAlloc, revoked.createdAt)
            assertEquals(tRevoke, revoked.updatedAt)

            // Entry history returns transitions newest-first with exact datetimes
            val history = driver.listEntryHistory(EntryRef(statusListId = created.id, credentialId = "cred-7")).getOrThrow()
            assertEquals(2, history.size)
            assertEquals(StatusValues.INVALID, history[0].value)
            assertEquals(tRevoke, history[0].effectiveAt)
            assertEquals(StatusValues.VALID, history[1].value)
            assertEquals(tAlloc, history[1].effectiveAt)

            // Historical token BEFORE revocation (tAlloc + 10 min) -> bit at index 7 is VALID (0)
            val beforeRevoke = driver.getStatusListToken(
                StatusListRef(statusListUri = uri, atTime = Instant.parse("2026-01-01T01:10:00Z")),
            ).getOrThrow()
            assertNotNull(beforeRevoke)
            assertEquals(tAlloc, beforeRevoke.issuedAt)
            val beforeBitset = StatusListCodec.decode(beforeRevoke.token.substringAfterLast('|'), 1, spec)
            assertEquals(StatusValues.VALID, beforeBitset.get(7))

            // Historical token AFTER revocation (tRevoke + 10 min) -> bit at index 7 is INVALID (1)
            val afterRevoke = driver.getStatusListToken(
                StatusListRef(statusListUri = uri, atTime = Instant.parse("2026-01-01T02:10:00Z")),
            ).getOrThrow()
            assertNotNull(afterRevoke)
            assertEquals(tRevoke, afterRevoke.issuedAt)
            val afterBitset = StatusListCodec.decode(afterRevoke.token.substringAfterLast('|'), 1, spec)
            assertEquals(StatusValues.INVALID, afterBitset.get(7))

            // Historical time before list existed -> 404 (CODE_HISTORICAL_TIME_NOT_FOUND)
            val tooEarly = driver.getStatusListToken(
                StatusListRef(statusListUri = uri, atTime = Instant.parse("2025-12-31T00:00:00Z")),
            )
            assertTrue(tooEarly.isErr)
            assertEquals(StatusListErrors.CODE_HISTORICAL_TIME_NOT_FOUND, tooEarly.error.code)
        }

        // List with historicalResolutionEnabled = false -> 501 (CODE_HISTORICAL_RESOLUTION_NOT_SUPPORTED)
        driver.createStatusList(
            CreateStatusListArgs(
                correlationId = "no-hist",
                spec = StatusListSpec.TOKEN_STATUS_LIST,
                proofFormat = StatusProofFormat.JWT,
                issuer = "https://example.com",
                statusListUri = "https://example.com/public/statuslists/no-hist",
                length = 1024,
                historicalResolutionEnabled = false,
            ),
        ).getOrThrow()
        val unsupported = driver.getStatusListToken(
            StatusListRef(statusListUri = "https://example.com/public/statuslists/no-hist", atTime = tAlloc),
        )
        assertTrue(unsupported.isErr)
        assertEquals(StatusListErrors.CODE_HISTORICAL_RESOLUTION_NOT_SUPPORTED, unsupported.error.code)
    }
}
