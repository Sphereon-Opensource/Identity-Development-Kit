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
import kotlin.test.assertTrue

/**
 * Passkey sign-in no longer reads attestation, user verification, transports or backup state from server configuration.
 * A server that still sets them is warned about it instead of having them ignored without notice.
 */
class OAuth2ServersConfigBinderRetiredWebAuthnKeysTest {
    private val prefix = OAuth2ServerInstanceConfig.CONFIG_PREFIX

    private fun bind(extra: Map<String, Any>): RecordingSessionLogService {
        val log = RecordingSessionLogService()
        val properties = mapOf<String, Any>(
            "$prefix.default-server" to "primary",
            "$prefix.primary.issuer" to "https://as.example/as/primary",
            "$prefix.primary.webauthn.enabled" to true,
            "$prefix.primary.webauthn.rp-id" to "as.example",
        ) + extra
        OAuth2ServersConfigBinder(
            TestSessionExecution(TypeAwarePrincipalConfigService(properties), log = log),
            DefaultOAuth2ServerInstanceIdProvider(),
        ).getConfig()
        return log
    }

    private fun warnings(log: RecordingSessionLogService) =
        log.messages.filter { it.level == LogLevel.WARN && "no longer apply" in it.message }

    @Test
    fun aServerSettingRetiredKeysIsWarnedOnceNamingThem() {
        val log = bind(mapOf(
            "$prefix.primary.webauthn.attestation-policy" to "direct",
            "$prefix.primary.webauthn.backup-state-policy" to "forbid-backed-up",
        ))

        val warning = warnings(log).single()
        assertTrue("attestation-policy" in warning.message && "backup-state-policy" in warning.message, warning.message)
        assertTrue("allowed-transports" !in warning.message, "only the keys that are set are named: ${warning.message}")
        assertTrue("account passkey settings" in warning.message, warning.message)
    }

    @Test
    fun aServerWithoutRetiredKeysIsNotWarned() {
        val unexpected = warnings(bind(emptyMap()))
        assertTrue(unexpected.isEmpty(), "no warning without retired keys: ${unexpected.map { it.message }}")
    }
}
