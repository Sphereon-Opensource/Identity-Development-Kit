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

package com.sphereon.openid.oid4vci.issuer.config

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlinx.serialization.Serializable

/**
 * Per-credential-configuration issuance policy.
 *
 * The grant fields come from the issuer's own credential configuration settings, `grants.preAuthorizedCode.enabled`,
 * `grants.preAuthorizedCode.txCode.enabled` and `grants.authorizationCode.enabled`, else its credential defaults (see
 * [Oid4vciIssuerConfigProvider.credentialOfferGrantPolicy]); unset, a grant is allowed and asks no transaction code.
 * The remaining fields are loaded from ConfigService under `oid4vci.issuer.credentials.[<credentialConfigurationId>]`:
 *
 * | Config key (relative to namespace) | Property | Default |
 * |---|---|---|
 * | `nonce.ttl-seconds` | [nonceTtlSeconds] | `300` |
 * | `deferred.retry-interval-seconds` | [deferredRetryIntervalSeconds] | `5` |
 * | `encryption.response-required` | [encryptionResponseRequired] | `false` |
 */
@JsExportCompat
@Serializable
data class CredentialIssuancePolicyConfig(
    /** Whether the pre-authorized_code grant is permitted for this credential type. */
    val preAuthorizedCodeAllowed: Boolean = true,
    /** Whether a transaction code (tx_code) is required for the pre-authorized_code grant. */
    val txCodeRequired: Boolean = false,
    /** Whether the authorization_code grant is permitted for this credential type. */
    val authorizationCodeAllowed: Boolean = true,
    /** Lifetime of c_nonce values issued for this credential type, in seconds. */
    val nonceTtlSeconds: Long = 300,
    /** Retry interval hint returned in deferred credential responses, in seconds. */
    val deferredRetryIntervalSeconds: Int = 5,
    /** Whether credential response encryption is required from the wallet. */
    val encryptionResponseRequired: Boolean = false,
) {
    companion object {
        /** Config namespace prefix. Append `.<credentialConfigurationId>` to form the full prefix. */
        const val CONFIG_NAMESPACE = "oid4vci.issuer.credentials"
    }
}

/**
 * The offer grants a credential configuration allows, as the issuer's configuration states them (the configuration's
 * own `grants` settings, else the issuer's credential defaults). A null field is unset.
 */
@JsExportCompat
@Serializable
data class CredentialOfferGrantPolicy(
    val preAuthorizedCodeEnabled: Boolean? = null,
    val txCodeRequired: Boolean? = null,
    val authorizationCodeEnabled: Boolean? = null,
)

/**
 * Resolves [CredentialIssuancePolicyConfig] for a given credential configuration ID.
 *
 * Implementations read policy from ConfigService; callers fall back to defaults when no
 * implementation is present (the interface is injected as optional).
 */
@JsExportCompat
interface CredentialIssuancePolicyResolver {
    /**
     * Resolves the issuance policy for [credentialConfigurationId].
     *
     * Never throws — returns a config with all defaults when no properties are configured.
     */
    suspend fun resolve(credentialConfigurationId: String): CredentialIssuancePolicyConfig
}

/**
 * Exposes [CredentialIssuancePolicyResolver] as an optional graph accessor so that consumers
 * declaring `CredentialIssuancePolicyResolver? = null` constructor parameters resolve cleanly
 * under the Metro `nullable type key`. The IDK
 * [com.sphereon.openid.oid4vci.issuer.impl.config.DefaultCredentialIssuancePolicyResolver] adds a
 * second `@ContributesBinding(SessionScope::class, binding = binding<CredentialIssuancePolicyResolver?>())`
 * so this default `null` body is overridden whenever the issuer-impl module is on the classpath.
 */
@ContributesTo(SessionScope::class)
interface CredentialIssuancePolicyResolverOptionalProvider {
    @OptionalBinding
    val optionalCredentialIssuancePolicyResolver: CredentialIssuancePolicyResolver? get() = null
}
