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

package com.sphereon.oauth2.server.authorization.impl.config

import com.sphereon.core.api.log.LogLevel
import com.sphereon.oauth2.common.config.DefaultOAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The binder reports one timing line per actual bind of the servers configuration and none for a
 * read it answers from the configuration it already bound for the same revision.
 */
class OAuth2ServersConfigBinderTimingTest {
    private val prefix = OAuth2ServerInstanceConfig.CONFIG_PREFIX

    private val properties: Map<String, Any> =
        mapOf(
            "$prefix.default-server" to "primary",
            "$prefix.primary.issuer" to "https://as.example/as/primary",
            "$prefix.second.issuer" to "https://as.example/as/second",
        )

    private fun timingLines(log: RecordingSessionLogService): List<String> =
        log.messages.map { it.message }.filter { it.startsWith("OAUTH2_SERVERS_CONFIG_TIMING ") }

    @Test
    fun firstReadReportsOneLineWithNumbersOnly() {
        val log = RecordingSessionLogService()
        val binder =
            OAuth2ServersConfigBinder(
                TestSessionExecution(TypeAwarePrincipalConfigService(properties), log = log),
                DefaultOAuth2ServerInstanceIdProvider(),
            )

        val config = binder.getConfig()

        assertEquals(setOf("primary", "second"), config.servers.keys)
        val lines = timingLines(log)
        assertEquals(1, lines.size, "one line for the one bind: $lines")
        assertTrue(LINE_FORMAT.matches(lines.single()), "unexpected line: ${lines.single()}")
        assertTrue(lines.single().endsWith(" servers=2"))
        assertTrue(log.messages.single { it.message == lines.single() }.level == LogLevel.DEBUG)
    }

    @Test
    fun secondReadOfTheSameRevisionReportsNothingAndReturnsTheSameConfig() {
        val log = RecordingSessionLogService()
        val binder =
            OAuth2ServersConfigBinder(
                TestSessionExecution(TypeAwarePrincipalConfigService(properties), log = log),
                DefaultOAuth2ServerInstanceIdProvider(),
            )

        val first = binder.getConfig()
        val linesAfterFirst = timingLines(log)
        val second = binder.getConfig()

        assertSame(first, second, "the same revision is answered from the configuration already bound")
        assertEquals(linesAfterFirst, timingLines(log), "a read without a bind reports nothing")
        assertEquals(1, linesAfterFirst.size)
    }

    @Test
    fun aNewRevisionBindsAgainAndReportsAgain() {
        val log = RecordingSessionLogService()
        val configService = TypeAwarePrincipalConfigService(properties)
        val binder =
            OAuth2ServersConfigBinder(
                TestSessionExecution(configService, log = log),
                DefaultOAuth2ServerInstanceIdProvider(),
            )

        binder.getConfig()
        configService.putProperty("$prefix.third.issuer", "https://as.example/as/third")
        val rebound = binder.getConfig()

        assertEquals(setOf("primary", "second", "third"), rebound.servers.keys)
        val lines = timingLines(log)
        assertEquals(2, lines.size, "one line per bind: $lines")
        assertTrue(lines.last().endsWith(" servers=3"))
    }

    private companion object {
        val LINE_FORMAT = Regex("^OAUTH2_SERVERS_CONFIG_TIMING revisionRefreshMs=[0-9]+ bindMs=[0-9]+ servers=[0-9]+$")
    }
}
