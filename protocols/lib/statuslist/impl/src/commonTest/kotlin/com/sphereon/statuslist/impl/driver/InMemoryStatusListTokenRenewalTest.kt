/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.statuslist.impl.driver

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.di.context.NoOpSessionContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import com.sphereon.statuslist.CreateStatusListArgs
import com.sphereon.statuslist.RenewDueStatusListTokensArgs
import com.sphereon.statuslist.StatusListRef
import com.sphereon.statuslist.StatusListSpec
import com.sphereon.statuslist.StatusListToken
import com.sphereon.statuslist.StatusListTokenRenewal
import com.sphereon.statuslist.StatusProofFormat
import com.sphereon.statuslist.StatusPurpose
import com.sphereon.statuslist.spi.SignStatusListTokenArgs
import com.sphereon.statuslist.spi.StatusListSigner
import kotlinx.coroutines.test.runTest
import kotlinx.datetime.Clock
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class InMemoryStatusListTokenRenewalTest {
    private class CountingSigner : StatusListSigner {
        val issuedAt = mutableListOf<Long>()

        override suspend fun signStatusListToken(args: SignStatusListTokenArgs): IdkResult<StatusListToken, IdkError> {
            issuedAt += args.issuedAtEpochSeconds
            return Ok(
                StatusListToken(
                    token = "signed:${issuedAt.size}:${args.encodedList}",
                    contentType = args.proofFormat.contentType,
                    ttlSeconds = args.ttlSeconds,
                ),
            )
        }
    }

    private class Execution(override val tenantId: String) : SessionExecution {
        override val sessionContext: SessionContext = NoOpSessionContext
        override val sessionContextManager: SessionContextManager get() = throw NotImplementedError()
        override val log: SessionLogService get() = throw NotImplementedError()
        override val conf: ContextConfig get() = throw NotImplementedError()
    }

    private fun args(correlationId: String, ttlSeconds: Long?, issuedSecondsAgo: Long) = CreateStatusListArgs(
        correlationId = correlationId,
        spec = StatusListSpec.TOKEN_STATUS_LIST,
        purposes = listOf(StatusPurpose.REVOCATION),
        proofFormat = StatusProofFormat.CWT,
        issuer = "did:example:issuer",
        statusListUri = "https://issuer.example/public/statuslists/$correlationId",
        length = 8,
        signingKeyAlias = "key-1",
        ttlSeconds = ttlSeconds,
        validFrom = Clock.System.now() - issuedSecondsAgo.seconds,
    )

    @Test
    fun aListPastHalfItsFreshnessIsSignedAgainAndOneWithTimeLeftIsNot() = runTest {
        val store = InMemoryStatusListStore()
        val signer = CountingSigner()
        val driver = InMemoryStatusListDriver(store, signer, Execution("tenant-a"))
        assertTrue(driver.createStatusList(args("stale", ttlSeconds = 300, issuedSecondsAgo = 200)).isOk)
        assertTrue(driver.createStatusList(args("fresh", ttlSeconds = 300, issuedSecondsAgo = 10)).isOk)
        assertTrue(driver.createStatusList(args("no-ttl", ttlSeconds = null, issuedSecondsAgo = 10_000)).isOk)
        val before = assertNotNull(driver.getStatusListToken(StatusListRef(correlationId = "stale")).value)

        val run = driver.renewDueStatusListTokens(RenewDueStatusListTokensArgs())

        assertTrue(run.isOk)
        assertEquals(1, run.value.renewed)
        assertEquals(0, run.value.failed)
        val after = assertNotNull(driver.getStatusListToken(StatusListRef(correlationId = "stale")).value)
        assertTrue(after.token != before.token)
        val now = Clock.System.now()
        assertTrue(assertNotNull(after.issuedAt) >= now - 5.seconds, "renewed iat is now")
        assertFalse(StatusListTokenRenewal.isDue(assertNotNull(after.issuedAt), after.ttlSeconds, now))
        // The next due time is the fresh list's: issued 10 seconds ago, due 150 seconds after that.
        val nextDueAt = assertNotNull(run.value.nextDueAt)
        assertTrue(nextDueAt > now && nextDueAt <= now + 141.seconds, "next due $nextDueAt")

        // A second pass finds nothing due and signs nothing.
        val signed = signer.issuedAt.size
        val again = driver.renewDueStatusListTokens(RenewDueStatusListTokensArgs())
        assertEquals(0, again.value.renewed)
        assertEquals(signed, signer.issuedAt.size)
    }

    @Test
    fun anotherTenantsListsAreNotRenewed() = runTest {
        val store = InMemoryStatusListStore()
        val owner = InMemoryStatusListDriver(store, CountingSigner(), Execution("tenant-a"))
        assertTrue(owner.createStatusList(args("stale", ttlSeconds = 300, issuedSecondsAgo = 200)).isOk)

        val other = InMemoryStatusListDriver(store, CountingSigner(), Execution("tenant-b"))
        assertEquals(0, other.renewDueStatusListTokens(RenewDueStatusListTokensArgs()).value.renewed)
        assertEquals(1, owner.renewDueStatusListTokens(RenewDueStatusListTokensArgs()).value.renewed)
    }
}
