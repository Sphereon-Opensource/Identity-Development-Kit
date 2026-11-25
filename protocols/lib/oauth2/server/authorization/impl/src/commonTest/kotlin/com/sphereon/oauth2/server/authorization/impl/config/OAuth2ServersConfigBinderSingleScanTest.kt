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

import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.oauth2.common.config.AuthorizationServerMode
import com.sphereon.oauth2.common.config.ClientRegistrySourcePrecedence
import com.sphereon.oauth2.common.config.DefaultOAuth2ServerInstanceIdProvider
import com.sphereon.oauth2.common.config.FeaturePolicy
import com.sphereon.oauth2.common.config.FederatedAuthorizationRequestMode
import com.sphereon.oauth2.common.config.InternalClientConfig
import com.sphereon.oauth2.common.config.LoginInteraction
import com.sphereon.oauth2.common.config.LoginMethod
import com.sphereon.oauth2.common.config.LoginPageConfig
import com.sphereon.oauth2.common.config.LoginRenderer
import com.sphereon.oauth2.common.config.OAuth2ServerInstanceConfig
import com.sphereon.oauth2.common.config.OAuth2ServersConfig
import com.sphereon.oauth2.common.config.SessionConfig
import com.sphereon.oauth2.common.config.TokenFormat
import com.sphereon.oauth2.common.config.WebAuthnLoginConfig
import com.sphereon.oauth2.common.model.GrantType
import kotlin.reflect.KClass
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The servers configuration is bound from one scan of the `oauth2.servers` keyspace.
 *
 * The fixture has three servers (the default one, a hosted slug with a hyphen in its id and one
 * that uses an issuer template), typed internal clients with grant types, tenant ids, audiences
 * and token-exchange authority, opaque client definitions without a secret and unrelated client
 * keys. The expected configuration is written out from the binder's documented read rules
 * (defaults, trimming, enum parsing, list splitting, key normalization, issuer-derived ids), and
 * it is also compared with a bind that reads every key through the config service.
 */
class OAuth2ServersConfigBinderSingleScanTest {
    private val root = OAuth2ServerInstanceConfig.CONFIG_PREFIX

    @Test
    fun scannedBindEqualsTheRecordedConfigurationForEveryKeyFormAndValueForm() {
        for (normalizeKeys in listOf(false, true)) {
            for (typed in listOf(false, true)) {
                val bound = bind(fixture(typed), normalizeKeys).binder.getConfig()
                val expected = expectedConfig(normalizeKeys)
                val mode = "normalizeKeys=$normalizeKeys typed=$typed"
                assertEquals(expected.defaultServer, bound.defaultServer, mode)
                assertEquals(expected.explicitlyConfigured, bound.explicitlyConfigured, mode)
                assertEquals(expected.servers.keys, bound.servers.keys, mode)
                for ((serverId, server) in expected.servers) {
                    val actual = bound.servers.getValue(serverId)
                    assertEquals(server.internalClients, actual.internalClients, "$mode internalClients of $serverId")
                    assertEquals(server.login, actual.login, "$mode login of $serverId")
                    assertEquals(server.webAuthn, actual.webAuthn, "$mode webAuthn of $serverId")
                    assertEquals(server.session, actual.session, "$mode session of $serverId")
                    assertEquals(server, actual, "$mode server $serverId")
                }
                assertEquals(expected, bound, mode)
            }
        }
    }

    @Test
    fun scannedBindEqualsTheSingleReadBindForEveryServer() {
        for (normalizeKeys in listOf(false, true)) {
            for (typed in listOf(false, true)) {
                val scanned = bind(fixture(typed), normalizeKeys).binder.getConfig()
                for (serverId in listOf("primary", "wallet-proxy", "tenant-eu")) {
                    // With the servers keyspace scan hidden, the binder reads every key of the
                    // selected default server through the config service, one call per key, the
                    // way it bound before the single scan.
                    val singleRead = bind(fixture(typed, defaultServer = serverId), normalizeKeys, hideServersKeyspace = true)
                    val singleReadConfig = singleRead.binder.getConfig()
                    val mode = "normalizeKeys=$normalizeKeys typed=$typed server=$serverId"
                    assertEquals(setOf(serverId), singleReadConfig.servers.keys, mode)
                    assertTrue(singleRead.service.singleReads.size > 50, "$mode must take the single-read path")
                    assertEquals(singleReadConfig.servers.getValue(serverId), scanned.getServer(serverId), mode)
                }
            }
        }
    }

    @Test
    fun oneBindPerformsOneKeyspaceScanAndReadsOnlySecretsSingly() {
        for (normalizeKeys in listOf(false, true)) {
            for (typed in listOf(false, true)) {
                val recording = bind(fixture(typed), normalizeKeys)
                val first = recording.binder.getConfig()
                val mode = "normalizeKeys=$normalizeKeys typed=$typed"

                assertEquals(listOf(setOf(root)), recording.service.subPropertyScans, "$mode scans")
                val tenantEu = if (normalizeKeys) "tenant.eu" else "tenant-eu"
                val expectedSecretReads =
                    setOf(
                        "$root.primary.client-secret",
                        "$root.wallet-proxy.client-secret",
                        "$root.$tenantEu.client-secret",
                        // Internal client secrets are read for every role that has a client id,
                        // including the opaque role that has a secret id but no secret.
                        "$root.primary.internal-clients.authorization.server.client-secret",
                        "$root.primary.internal-clients.issuer.client-secret",
                        "$root.primary.internal-clients.kms.client-secret",
                        "$root.primary.internal-clients.kms.tenant.one.client-secret",
                        "$root.wallet-proxy.internal-clients.verifier.client-secret",
                    )
                assertEquals(expectedSecretReads, recording.service.singleReads.toSet(), "$mode single reads")
                assertEquals(expectedSecretReads.size, recording.service.singleReads.size, "$mode each secret is read once")

                val scansAfterFirst = recording.service.subPropertyScans.size
                val readsAfterFirst = recording.service.singleReads.size
                assertSame(first, recording.binder.getConfig(), "$mode same revision reuses the bind")
                assertEquals(scansAfterFirst, recording.service.subPropertyScans.size, "$mode no rescan")
                assertEquals(readsAfterFirst, recording.service.singleReads.size, "$mode no reread")
            }
        }
    }

    @Test
    fun nonCanonicalValueFormsAreConvertedByTheConfigServiceAsBefore() {
        val properties =
            fixture(typed = true) +
                mapOf(
                    // The test service trims and accepts yes/no; another config service may not.
                    // Either way the config service converts these forms, not the scan.
                    "$root.primary.access-token-lifetime-seconds" to " 900 ",
                    "$root.primary.refresh-token-rotation" to "no",
                    "$root.primary.dpop-nonce-required" to "TRUE",
                    // An Int where a Long is read is not converted by the test service.
                    "$root.primary.webauthn.challenge-ttl-seconds" to 120,
                    // A non-string value where a string is read.
                    "$root.primary.login-notice" to 42,
                )
        for (normalizeKeys in listOf(false, true)) {
            val recording = bind(properties, normalizeKeys)
            val server = recording.binder.getConfig().getServer("primary")!!
            val mode = "normalizeKeys=$normalizeKeys"

            assertEquals(900, server.accessTokenLifetimeSeconds, mode)
            assertEquals(false, server.refreshTokenRotation, mode)
            assertEquals(true, server.dpopNonceRequired, mode)
            assertEquals(WebAuthnLoginConfig().challengeTtlSeconds, server.webAuthn.challengeTtlSeconds, mode)
            assertEquals("42", server.loginNotice, mode)
            assertTrue(
                recording.service.singleReads.containsAll(
                    listOf(
                        "$root.primary.access-token-lifetime-seconds",
                        "$root.primary.refresh-token-rotation",
                        "$root.primary.dpop-nonce-required",
                        "$root.primary.webauthn.challenge-ttl-seconds",
                        "$root.primary.login-notice",
                    ),
                ),
                "$mode non-canonical forms go to the config service",
            )

            val singleRead = bind(properties, normalizeKeys, hideServersKeyspace = true).binder.getConfig()
            assertEquals(singleRead.getServer("primary"), server, "$mode equals the single-read bind")
        }
    }

    private class Recording(
        val service: ReadRecordingPrincipalConfigService,
        val binder: OAuth2ServersConfigBinder,
    )

    private fun bind(
        properties: Map<String, Any>,
        normalizeKeys: Boolean,
        hideServersKeyspace: Boolean = false,
    ): Recording {
        val service =
            ReadRecordingPrincipalConfigService(
                TypeAwarePrincipalConfigService(properties, normalizeKeys = normalizeKeys),
                hideServersKeyspace = hideServersKeyspace,
            )
        return Recording(service, OAuth2ServersConfigBinder(TestSessionExecution(service), DefaultOAuth2ServerInstanceIdProvider()))
    }

    private fun fixture(
        typed: Boolean,
        defaultServer: String = "primary",
    ): Map<String, Any> {
        fun int(value: Int): Any = if (typed) value else value.toString()

        fun long(value: Long): Any = if (typed) value else value.toString()

        fun bool(value: Boolean): Any = if (typed) value else value.toString()
        val primary = "$root.primary"
        val walletProxy = "$root.wallet-proxy"
        val tenantEu = "$root.tenant-eu"
        return mapOf(
            "$root.default-server" to defaultServer,
            // Default server, hosted.
            "$primary.mode" to "hosted",
            "$primary.issuer" to "https://as.example/primary",
            "$primary.client-registry-source-precedence" to "configuration-primary",
            "$primary.trust-forwarded-headers" to bool(false),
            "$primary.access-token-lifetime-seconds" to int(1800),
            "$primary.refresh-token-lifetime-seconds" to int(7200),
            "$primary.authorization-code-lifetime-seconds" to int(120),
            "$primary.token-format" to "opaque",
            "$primary.refresh-token-rotation" to bool(false),
            "$primary.refresh-token-retry-grace-period-seconds" to int(15),
            "$primary.grant-types-enabled" to "authorization_code, refresh_token ,client_credentials",
            "$primary.response-types-supported" to "code, code id_token",
            "$primary.scopes-supported" to "openid, profile,,email",
            "$primary.authorization-details-types-supported" to "openid_credential",
            "$primary.oidc" to "required",
            "$primary.require-redirect-uri-in-pushed-authorization-requests" to bool(true),
            "$primary.logout" to "SUPPORTED",
            "$primary.id-token-lifetime-seconds" to int(900),
            "$primary.embed-userinfo-claims-in-id-token" to bool(true),
            "$primary.subject-types-supported" to "public, pairwise",
            "$primary.claims-supported" to "sub, email",
            "$primary.userinfo-signing-alg-values-supported" to "ES256",
            "$primary.introspection" to "DISABLED",
            "$primary.revocation" to "disabled",
            "$primary.par" to "REQUIRED",
            "$primary.federation-automatic-registration-mode" to "signed_jar_or_authenticated_par",
            "$primary.token-exchange" to "supported",
            "$primary.dpop" to "REQUIRED",
            "$primary.dpop-nonce-required" to bool(true),
            "$primary.pkce-methods-supported" to "S256",
            "$primary.token-endpoint-auth-methods-supported" to "private_key_jwt, client_secret_basic",
            "$primary.dpop-signing-alg-values-supported" to "ES256, EdDSA",
            "$primary.signing-algorithms-supported" to "ES256",
            "$primary.jarm-expiration-seconds" to long(600L),
            "$primary.login-notice" to "Demo deployment",
            "$primary.session.idle-ttl-seconds" to int(600),
            "$primary.session.absolute-ttl-seconds" to int(3600),
            "$primary.webauthn.enabled" to bool(true),
            "$primary.webauthn.rp-id" to "login.example",
            "$primary.webauthn.allowed-origins" to "https://login.example, ,https://alt.example",
            "$primary.webauthn.attestation-policy" to "direct",
            "$primary.webauthn.user-verification" to "preferred",
            "$primary.webauthn.allowed-transports" to "internal,hybrid",
            "$primary.webauthn.backup-state-policy" to "require-backed-up",
            "$primary.webauthn.challenge-ttl-seconds" to long(120L),
            "$primary.webauthn.level3-prf-enabled" to bool(true),
            "$primary.login.interaction" to " chooser ",
            "$primary.login.renderer" to "neutral",
            "$primary.login.theme-resolution-enabled" to bool(false),
            "$primary.login.methods.password" to bool(false),
            "$primary.login.methods.wallet" to bool(true),
            "$primary.login.wallet.authorization-url" to " https://wallet.example/start ",
            "$primary.login.default-method" to "wallet",
            // Typed internal clients.
            "$primary.internal-clients.issuer.client-id" to "issuer-service",
            "$primary.internal-clients.issuer.client-secret" to "issuer-secret",
            "$primary.internal-clients.issuer.grant-types" to "client_credentials, urn:ietf:params:oauth:grant-type:token-exchange, not-a-grant",
            "$primary.internal-clients.issuer.tenant-id" to " tenant-a ",
            "$primary.internal-clients.issuer.default-access-token-audience" to " platform ",
            "$primary.internal-clients.issuer.allowed-access-token-audiences" to "kms, wallet,,",
            "$primary.internal-clients.issuer.token-exchange.mode" to "operator-delegation",
            "$primary.internal-clients.issuer.token-exchange.allowed-actors" to " a,b ",
            "$primary.internal-clients.kms.client-id" to "kms-service",
            "$primary.internal-clients.kms.client-secret" to "kms-secret",
            "$primary.internal-clients.kms.grant-types" to "not-a-grant",
            "$primary.internal-clients.kms.tenant-id" to "  ",
            // A hyphenated role name. A config service that normalizes keys binds it under the
            // normalized role key; one that matches keys exactly does not find its secret.
            "$primary.internal-clients.authorization-server.client-id" to "as-service",
            "$primary.internal-clients.authorization-server.client-secret" to "as-secret",
            // Opaque client definitions: a secret id but no secret, never bound here.
            "$primary.internal-clients.kms-tenant-one.client-id" to "kms-client-one",
            "$primary.internal-clients.kms-tenant-one.client-secret-id" to "sec_kms_tenant_one",
            "$primary.internal-clients.kms-tenant-one.tenant-id" to "tenant-one",
            "$primary.internal-clients.issuer-tenant-two.tenant-id" to "tenant-two",
            "$primary.internal-clients.issuer-tenant-two.client-secret-id" to "sec_issuer_tenant_two",
            // Hosted slug with a hyphen in its id.
            "$walletProxy.mode" to "HOSTED",
            "$walletProxy.issuer" to "https://as.example/wallet-proxy",
            "$walletProxy.oidc" to "SUPPORTED",
            "$walletProxy.dpop" to "REQUIRED",
            "$walletProxy.pkce" to "SUPPORTED",
            "$walletProxy.iae" to "SUPPORTED",
            "$walletProxy.access-token-lifetime-seconds" to int(300),
            "$walletProxy.introspection-endpoint-auth-methods-supported" to "private_key_jwt",
            "$walletProxy.revocation-endpoint-auth-methods-supported" to "client_secret_post",
            "$walletProxy.request-object-signing-alg-values-supported" to "PS256",
            "$walletProxy.id-token-signing-alg-values-supported" to "ES256",
            "$walletProxy.internal-clients.verifier.client-id" to "verifier-service",
            "$walletProxy.internal-clients.verifier.client-secret" to "verifier-secret",
            "$walletProxy.internal-clients.verifier.grant-types" to "client_credentials",
            // External server addressed through an issuer template.
            "$tenantEu.mode" to "EXTERNAL",
            "$tenantEu.issuer-template" to "https://as.example/eu/{tenant-id}",
            "$tenantEu.token-endpoint-auth-method" to "private_key_jwt",
            "$tenantEu.client-id" to "eu-client",
            "$tenantEu.client-secret" to "eu-secret",
            "$tenantEu.token-endpoint" to "https://eu.example/token",
            "$tenantEu.introspection-endpoint" to "https://eu.example/introspect",
            "$tenantEu.revocation-endpoint" to "https://eu.example/revoke",
            "$tenantEu.jwks-uri" to "https://eu.example/jwks",
            "$tenantEu.token-exchange" to "REQUIRED",
            "$tenantEu.device-flow" to "SUPPORTED",
            "$tenantEu.device-code-lifetime-seconds" to int(600),
            "$tenantEu.device-poll-interval-seconds" to int(10),
            "$tenantEu.mtls" to "SUPPORTED",
            "$tenantEu.tls-client-certificate-bound-access-tokens" to bool(true),
            "$tenantEu.mtls-endpoint-host-override" to "mtls.as.example",
            "$tenantEu.jar" to "DISABLED",
            "$tenantEu.require-request-uri-registration" to bool(true),
            "$tenantEu.attestation" to "SUPPORTED",
            "$tenantEu.attestation-challenge-required" to bool(true),
            "$tenantEu.client-attestation-signing-alg-values-supported" to "ES256",
            "$tenantEu.client-attestation-pop-signing-alg-values-supported" to "ES256, ES384",
            "$tenantEu.attestation-max-lifetime-seconds" to int(1200),
            "$tenantEu.attestation-pop-max-age-seconds" to int(60),
            "$tenantEu.attestation-pop-jti-replay-window-seconds" to int(300),
            "$tenantEu.wallet-instance-attestation" to "SUPPORTED",
            "$tenantEu.preferred-client-status-period-seconds" to int(3600),
            "$tenantEu.jarm" to "SUPPORTED",
            "$tenantEu.authorization-signing-alg-values-supported" to "ES256",
            "$tenantEu.authorization-encryption-alg-values-supported" to "ECDH-ES",
            "$tenantEu.authorization-encryption-enc-values-supported" to "A256GCM",
            // Unrelated client definitions outside the servers keyspace.
            "oauth2.clients.portal.client-id" to "portal",
            "oauth2.clients.portal.grant-types" to "authorization_code",
            "oauth2.serversets.unrelated.mode" to "EXTERNAL",
        )
    }

    private fun expectedConfig(normalizeKeys: Boolean): OAuth2ServersConfig {
        val primaryClients =
            buildMap {
                put(
                    "issuer",
                    InternalClientConfig(
                        clientId = "issuer-service",
                        clientSecret = "issuer-secret",
                        grantTypes = setOf(GrantType.CLIENT_CREDENTIALS, GrantType.TOKEN_EXCHANGE),
                        tenantId = "tenant-a",
                        defaultAccessTokenAudience = "platform",
                        allowedAccessTokenAudiences = setOf("kms", "wallet"),
                        tokenExchangeAuthority = mapOf("mode" to "operator-delegation", "allowed.actors" to "a,b"),
                    ),
                )
                put("kms", InternalClientConfig(clientId = "kms-service", clientSecret = "kms-secret"))
                if (normalizeKeys) {
                    put("authorization.server", InternalClientConfig(clientId = "as-service", clientSecret = "as-secret"))
                }
            }
        val primary =
            OAuth2ServerInstanceConfig(
                mode = AuthorizationServerMode.HOSTED,
                issuer = "https://as.example/primary",
                clientRegistrySourcePrecedence = ClientRegistrySourcePrecedence.CONFIGURATION_PRIMARY,
                trustForwardedHeaders = false,
                accessTokenLifetimeSeconds = 1800,
                refreshTokenLifetimeSeconds = 7200,
                authorizationCodeLifetimeSeconds = 120,
                tokenFormat = TokenFormat.OPAQUE,
                refreshTokenRotation = false,
                refreshTokenRetryGracePeriodSeconds = 15,
                grantTypesEnabled = setOf("authorization_code", "refresh_token", "client_credentials"),
                responseTypesSupported = setOf("code", "code id_token"),
                scopesSupported = listOf("openid", "profile", "email"),
                authorizationDetailsTypesSupported = listOf("openid_credential"),
                oidc = FeaturePolicy.REQUIRED,
                requireRedirectUriInPushedAuthorizationRequests = true,
                logout = FeaturePolicy.SUPPORTED,
                idTokenLifetimeSeconds = 900,
                embedUserinfoClaimsInIdToken = true,
                subjectTypesSupported = listOf("public", "pairwise"),
                claimsSupported = listOf("sub", "email"),
                userinfoSigningAlgValuesSupported = setOf("ES256"),
                introspection = FeaturePolicy.DISABLED,
                revocation = FeaturePolicy.DISABLED,
                par = FeaturePolicy.REQUIRED,
                federationAutomaticRegistrationMode = FederatedAuthorizationRequestMode.SIGNED_JAR_OR_AUTHENTICATED_PAR,
                tokenExchange = FeaturePolicy.SUPPORTED,
                dpop = FeaturePolicy.REQUIRED,
                dpopNonceRequired = true,
                pkceMethodsSupported = setOf("S256"),
                tokenEndpointAuthMethodsSupported = setOf("private_key_jwt", "client_secret_basic"),
                dpopSigningAlgValuesSupported = setOf("ES256", "EdDSA"),
                signingAlgorithmsSupported = setOf("ES256"),
                jarmExpirationSeconds = 600L,
                loginNotice = "Demo deployment",
                internalClients = primaryClients,
                session = SessionConfig(idleTtlSeconds = 600, absoluteTtlSeconds = 3600),
                webAuthn =
                    WebAuthnLoginConfig(
                        enabled = true,
                        rpId = "login.example",
                        allowedOrigins = setOf("https://login.example", "https://alt.example"),
                        attestationPolicy = "direct",
                        userVerification = "preferred",
                        allowedTransports = setOf("internal", "hybrid"),
                        backupStatePolicy = "require-backed-up",
                        challengeTtlSeconds = 120L,
                        level3PrfEnabled = true,
                    ),
                login =
                    LoginPageConfig(
                        interaction = LoginInteraction.CHOOSER,
                        renderer = LoginRenderer.NEUTRAL,
                        themeResolutionEnabled = false,
                        showPasswordForm = false,
                        showFederation = true,
                        showWallet = true,
                        walletAuthorizationUrl = "https://wallet.example/start",
                        defaultMethod = LoginMethod.WALLET,
                    ),
            )
        val walletProxy =
            OAuth2ServerInstanceConfig(
                mode = AuthorizationServerMode.HOSTED,
                issuer = "https://as.example/wallet-proxy",
                oidc = FeaturePolicy.SUPPORTED,
                dpop = FeaturePolicy.REQUIRED,
                pkce = FeaturePolicy.SUPPORTED,
                iae = FeaturePolicy.SUPPORTED,
                accessTokenLifetimeSeconds = 300,
                introspectionEndpointAuthMethodsSupported = setOf("private_key_jwt"),
                revocationEndpointAuthMethodsSupported = setOf("client_secret_post"),
                requestObjectSigningAlgValuesSupported = setOf("PS256"),
                idTokenSigningAlgValuesSupported = setOf("ES256"),
                internalClients =
                    mapOf(
                        "verifier" to
                            InternalClientConfig(
                                clientId = "verifier-service",
                                clientSecret = "verifier-secret",
                                grantTypes = setOf(GrantType.CLIENT_CREDENTIALS),
                            ),
                    ),
            )
        val tenantEu =
            OAuth2ServerInstanceConfig(
                mode = AuthorizationServerMode.EXTERNAL,
                issuerTemplate = "https://as.example/eu/{tenant-id}",
                tokenEndpointAuthMethod = "private_key_jwt",
                clientId = "eu-client",
                clientSecret = "eu-secret",
                tokenEndpoint = "https://eu.example/token",
                introspectionEndpoint = "https://eu.example/introspect",
                revocationEndpoint = "https://eu.example/revoke",
                jwksUri = "https://eu.example/jwks",
                tokenExchange = FeaturePolicy.REQUIRED,
                deviceFlow = FeaturePolicy.SUPPORTED,
                deviceCodeLifetimeSeconds = 600,
                devicePollIntervalSeconds = 10,
                mtls = FeaturePolicy.SUPPORTED,
                tlsClientCertificateBoundAccessTokens = true,
                mtlsEndpointHostOverride = "mtls.as.example",
                jar = FeaturePolicy.DISABLED,
                requireRequestUriRegistration = true,
                attestation = FeaturePolicy.SUPPORTED,
                attestationChallengeRequired = true,
                clientAttestationSigningAlgValuesSupported = setOf("ES256"),
                clientAttestationPopSigningAlgValuesSupported = setOf("ES256", "ES384"),
                attestationMaxLifetimeSeconds = 1200,
                attestationPopMaxAgeSeconds = 60,
                attestationPopJtiReplayWindowSeconds = 300,
                walletInstanceAttestation = FeaturePolicy.SUPPORTED,
                preferredClientStatusPeriodSeconds = 3600,
                jarm = FeaturePolicy.SUPPORTED,
                authorizationSigningAlgValuesSupported = setOf("ES256"),
                authorizationEncryptionAlgValuesSupported = setOf("ECDH-ES"),
                authorizationEncryptionEncValuesSupported = setOf("A256GCM"),
            )
        // The issuer template carries no server id, so a source that presents normalized keys
        // yields the normalized key segment as the id; the wallet-proxy issuer path recovers its
        // hyphenated spelling in both key forms.
        val tenantEuId = if (normalizeKeys) "tenant.eu" else "tenant-eu"
        return OAuth2ServersConfig(
            defaultServer = "primary",
            servers = mapOf("primary" to primary, "wallet-proxy" to walletProxy, tenantEuId to tenantEu),
            explicitlyConfigured = true,
        )
    }
}

/**
 * Records every call the binder makes on the principal config service. With
 * [hideServersKeyspace] the scan of the whole `oauth2.servers` keyspace returns nothing, which
 * makes the binder read each key of the selected default server through the config service.
 */
internal class ReadRecordingPrincipalConfigService(
    private val delegate: TypeAwarePrincipalConfigService,
    private val hideServersKeyspace: Boolean = false,
) : PrincipalConfigService by delegate {
    val subPropertyScans = mutableListOf<Set<String>>()
    val singleReads = mutableListOf<String>()

    override fun containsProperty(key: String): Boolean {
        singleReads += key
        return delegate.containsProperty(key)
    }

    override fun <T : Any> getProperty(
        key: String,
        targetType: KClass<T>,
        defaultValue: T?,
    ): T? {
        singleReads += key
        return delegate.getProperty(key, targetType, defaultValue)
    }

    override fun getPropertyAsString(
        key: String,
        defaultValue: String?,
    ): String? {
        singleReads += key
        return delegate.getPropertyAsString(key, defaultValue)
    }

    override fun getSubProperties(
        prefixes: Set<String>,
        stripPrefix: Boolean,
    ): Map<String, Any> {
        subPropertyScans += prefixes
        if (hideServersKeyspace && prefixes == setOf(OAuth2ServerInstanceConfig.CONFIG_PREFIX)) {
            return emptyMap()
        }
        return delegate.getSubProperties(prefixes, stripPrefix)
    }
}
