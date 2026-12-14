/*
 * Copyright 2026 Sphereon International B.V.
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

package com.sphereon.oauth2.server.authorization.impl.clientkey

import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.model.Origin
import com.sphereon.crypto.core.ResourceControlMode
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.tryGenerateJwkThumbprint
import com.sphereon.crypto.core.kms.KeyStorageType
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.model.ClientKeyCustodyEvidence
import com.sphereon.oauth2.server.authorization.model.ClientKeyCustodySource
import com.sphereon.oauth2.server.authorization.model.ClientKeyHardwareBinding
import com.sphereon.oauth2.server.authorization.model.ClientRegistration
import com.sphereon.oauth2.server.authorization.model.registeredKeyThumbprints
import com.sphereon.oauth2.server.authorization.storage.ClientKeyCustodyVerification
import com.sphereon.oauth2.server.authorization.storage.ClientKeyCustodyVerifier
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlin.time.Clock

/**
 * Proves hardware custody of a client's registered keys in one of two ways, and refuses everything
 * else:
 *
 * 1. **Key attestation.** The evidence is a key attestation in the OpenID for Verifiable Credential
 *    Issuance 1.0 key attestation format (`typ` `key-attestation+jwt`, appendix D): an `x5c` signed
 *    JWT with `iat`, `exp`, `attested_keys` and `key_storage`. There is no finished standard for
 *    attesting an OAuth client's own key: draft-ietf-oauth-attestation-based-client-auth attests a
 *    client instance and its `cnf` key, not a registered JWKS, and WIMSE attests workload identity.
 *    The OID4VCI format is the standard one that states where keys are stored, so it is used here.
 *    The chain must end at one of the tenant's client key attestation roots
 *    (`oauth2.client-key-attestation.trust-anchors`, PEM), which are separate from every other trust
 *    anchor. Every registered key must be among `attested_keys`, and `key_storage` must name an
 *    accepted level (`oauth2.client-key-attestation.accepted-key-storage`, default `iso_18045_high`).
 *    The binding expires with the attestation.
 * 2. **Platform-managed key.** The evidence names a key reference of the tenant. The reference must
 *    be live, created by the platform (origin `MANAGED`) and under platform control
 *    (`PLATFORM_MANAGED`; a BYOK registration is `EXTERNALLY_MANAGED` and never qualifies), its
 *    public key must be the client's only registered key, and its KMS provider must store keys in
 *    hardware only and refuse key export and private key access.
 *
 * Registered keys are the inline JWKS. A `jwks_uri` client has none, because its keys can change
 * without a registration, so it is always refused.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<ClientKeyCustodyVerifier>())
class DefaultClientKeyCustodyVerifier(
    private val execution: SessionExecution,
    private val attestationSignatureVerifier: ClientKeyAttestationSignatureVerifier,
    private val managedKeyCustodyLookup: ManagedKeyCustodyLookup,
    private val clock: Clock = Clock.System,
) : ClientKeyCustodyVerifier {
    private data class AttestationCacheKey(
        val tenantId: String,
        val jwtSha256: String,
        val registeredThumbprints: Set<String>,
        val anchors: List<String>,
        val acceptedKeyStorage: List<String>,
    )

    private data class CachedAttestation(
        val binding: ClientKeyHardwareBinding,
        val cacheUntilEpochSeconds: Long,
    )

    private val attestationCacheMutex = Mutex()
    private val attestationCache = LinkedHashMap<AttestationCacheKey, CachedAttestation>()

    override suspend fun verifyForTenant(tenantId: String, registration: ClientRegistration): ClientKeyCustodyVerification {
        if (tenantId.isBlank() || tenantId != execution.tenantId) return refused("client key custody requires the target tenant session")
        return verify(registration)
    }

    override suspend fun verify(registration: ClientRegistration): ClientKeyCustodyVerification {
        val evidence = registration.keyCustodyEvidence ?: return refused("no key custody evidence was presented")
        val registeredThumbprints = registration.registeredKeyThumbprints()
        if (registeredThumbprints.isEmpty()) {
            return refused("key custody needs inline registered keys and no jwks_uri")
        }
        return when (evidence) {
            is ClientKeyCustodyEvidence.KeyAttestation -> verifyKeyAttestation(evidence.keyAttestationJwt, registeredThumbprints)
            is ClientKeyCustodyEvidence.PlatformManagedKey -> verifyPlatformManagedKey(evidence.keyReferenceId, registeredThumbprints)
        }
    }

    @Suppress("ReturnCount")
    private suspend fun verifyKeyAttestation(
        jwt: String,
        registeredThumbprints: Set<String>,
    ): ClientKeyCustodyVerification {
        val header = decodeHeader(jwt) ?: return refused("key attestation is not a compact JWS")
        val typ = (header["typ"] as? JsonPrimitive)?.contentOrNull
        if (typ != KEY_ATTESTATION_TYP) return refused("key attestation typ must be '$KEY_ATTESTATION_TYP'")

        val anchors = extractPemCertificates(principalProperty(TRUST_ANCHORS_PROPERTY).orEmpty())
        if (anchors.isEmpty()) return refused("the tenant has no client key attestation roots")

        val accepted =
            principalProperty(ACCEPTED_KEY_STORAGE_PROPERTY)
                ?.split(',')
                ?.map(String::trim)
                ?.filter(String::isNotEmpty)
                ?.takeIf { it.isNotEmpty() }
                ?: DEFAULT_ACCEPTED_KEY_STORAGE

        val jwtSha256 = sha256Hex(jwt)
        val cacheKey =
            AttestationCacheKey(
                tenantId = execution.tenantId,
                jwtSha256 = jwtSha256,
                registeredThumbprints = registeredThumbprints,
                anchors = anchors,
                acceptedKeyStorage = accepted,
            )
        val nowBeforeCheck = clock.now().epochSeconds
        cachedAttestation(cacheKey, nowBeforeCheck)?.let { return ClientKeyCustodyVerification.Verified(it) }

        val claims =
            when (val check = attestationSignatureVerifier.verify(jwt, header, anchors)) {
                is KeyAttestationSignatureCheck.Valid -> check.claims
                is KeyAttestationSignatureCheck.Invalid -> return refused("key attestation: ${check.reason}")
            }

        val now = clock.now().epochSeconds
        val iat = (claims["iat"] as? JsonPrimitive)?.longOrNull ?: return refused("key attestation has no iat")
        if (iat > now + CLOCK_SKEW_SECONDS) return refused("key attestation iat is in the future")
        val exp = (claims["exp"] as? JsonPrimitive)?.longOrNull ?: return refused("key attestation has no exp")
        if (exp <= now) return refused("key attestation has expired")

        val attestedKeys = claims["attested_keys"] as? JsonArray
        if (attestedKeys == null || attestedKeys.isEmpty()) return refused("key attestation has no attested_keys")
        val attestedThumbprints =
            attestedKeys
                .map { element -> jwkThumbprint(element) ?: return refused("key attestation attested_keys holds an invalid JWK") }
                .toSet()
        if (!attestedThumbprints.containsAll(registeredThumbprints)) {
            return refused("key attestation does not cover every registered key")
        }

        val keyStorage = stringValues(claims["key_storage"])
        if (keyStorage.none { it in accepted }) {
            return refused("key attestation key_storage $keyStorage names no accepted level $accepted")
        }

        val binding =
            ClientKeyHardwareBinding(
                source = ClientKeyCustodySource.KEY_ATTESTATION,
                evidenceReference = "$KEY_ATTESTATION_REFERENCE_PREFIX$jwtSha256",
                keyThumbprints = registeredThumbprints,
                verifiedAt = now,
                expiresAt = exp,
                keyStorage = keyStorage,
            )
        cacheAttestation(cacheKey, binding, minOf(now + ATTESTATION_CACHE_TTL_SECONDS, exp))
        return ClientKeyCustodyVerification.Verified(binding)
    }

    private suspend fun cachedAttestation(key: AttestationCacheKey, nowEpochSeconds: Long): ClientKeyHardwareBinding? =
        attestationCacheMutex.withLock {
            val entry = attestationCache[key] ?: return null
            val bindingExp = entry.binding.expiresAt
            if (nowEpochSeconds >= entry.cacheUntilEpochSeconds || (bindingExp != null && nowEpochSeconds >= bindingExp)) {
                attestationCache.remove(key)
                return null
            }
            entry.binding
        }

    private suspend fun cacheAttestation(
        key: AttestationCacheKey,
        binding: ClientKeyHardwareBinding,
        cacheUntilEpochSeconds: Long,
    ) {
        attestationCacheMutex.withLock {
            attestationCache.remove(key)
            if (attestationCache.size >= ATTESTATION_CACHE_MAX_ENTRIES) {
                val oldestKey = attestationCache.keys.firstOrNull()
                if (oldestKey != null) attestationCache.remove(oldestKey)
            }
            attestationCache[key] = CachedAttestation(binding, cacheUntilEpochSeconds)
        }
    }

    @Suppress("ReturnCount")
    private suspend fun verifyPlatformManagedKey(
        keyReferenceId: String,
        registeredThumbprints: Set<String>,
    ): ClientKeyCustodyVerification {
        val tenantId = execution.tenantId
        val custody =
            managedKeyCustodyLookup.lookup(tenantId, keyReferenceId)
                ?: return refused("key reference is not readable for this tenant")
        val record = custody.record
        if (record.tenantId != tenantId) return refused("key reference belongs to another tenant")
        if (record.deletedAt != null) return refused("key reference is deleted")
        // Ownership comes only from the persisted record: a BYOK registration is EXTERNALLY_MANAGED
        // (or EXTERNAL origin), and the platform cannot vouch for how such a key was created.
        if (record.origin != Origin.MANAGED || record.controlMode != ResourceControlMode.PLATFORM_MANAGED) {
            return refused("key was not created and is not managed by the platform")
        }
        val publicJwk = record.publicKeyJwk ?: return refused("key reference has no public key")
        val keyThumbprint =
            runCatching { Json.parseToJsonElement(publicJwk) }.getOrNull()?.let(::jwkThumbprint)
                ?: return refused("key reference public key is not a valid JWK")
        if (registeredThumbprints != setOf(keyThumbprint)) {
            return refused("the client's registered keys are not exactly the platform-managed key")
        }
        val capabilities = custody.providerCapabilities
        val hardwareOnly = capabilities.storageTypes.isNotEmpty() && capabilities.storageTypes.all { it == KeyStorageType.HARDWARE }
        val hardwareCustody = custody.nonExportableHardwareSigningKey ?: hardwareOnly
        if (!hardwareCustody || !capabilities.supportsHardwareBacking || capabilities.supportsKeyExport || capabilities.exposePrivateKeys) {
            return refused("KMS provider '${record.providerId}' does not hold keys in non-exportable hardware")
        }
        return ClientKeyCustodyVerification.Verified(
            ClientKeyHardwareBinding(
                source = ClientKeyCustodySource.PLATFORM_MANAGED_KEY,
                evidenceReference = "$KMS_KEY_REFERENCE_PREFIX$keyReferenceId",
                keyThumbprints = registeredThumbprints,
                verifiedAt = clock.now().epochSeconds,
            ),
        )
    }

    private fun principalProperty(key: String): String? =
        execution.conf
            .conf(ConfigLevel.PRINCIPAL)
            .getPropertyAsString(key, null)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }

    private fun refused(reason: String): ClientKeyCustodyVerification = ClientKeyCustodyVerification.Refused(reason)

    companion object {
        const val KEY_ATTESTATION_TYP: String = "key-attestation+jwt"
        const val TRUST_ANCHORS_PROPERTY: String = "oauth2.client-key-attestation.trust-anchors"
        const val ACCEPTED_KEY_STORAGE_PROPERTY: String = "oauth2.client-key-attestation.accepted-key-storage"
        const val KEY_ATTESTATION_REFERENCE_PREFIX: String = "key-attestation:sha-256:"
        const val KMS_KEY_REFERENCE_PREFIX: String = "kms-key-reference:"
        val DEFAULT_ACCEPTED_KEY_STORAGE: List<String> = listOf("iso_18045_high")
        private const val CLOCK_SKEW_SECONDS = 60L
        private const val ATTESTATION_CACHE_TTL_SECONDS = 300L
        private const val ATTESTATION_CACHE_MAX_ENTRIES = 512
        private const val PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
        private const val PEM_END = "-----END CERTIFICATE-----"

        internal fun decodeHeader(jwt: String): JsonObject? {
            val parts = jwt.split('.')
            if (parts.size != 3) return null
            return runCatching { Json.parseToJsonElement(parts[0].decodeFromBase64Url().decodeToString()).jsonObject }.getOrNull()
        }

        internal fun jwkThumbprint(element: JsonElement): String? {
            val jwkObject = element as? JsonObject ?: return null
            val jwk = runCatching { Jwk.fromJsonObject(jwkObject) }.getOrNull() ?: return null
            return tryGenerateJwkThumbprint(jwk).getOrNull()
        }

        internal fun extractPemCertificates(value: String): List<String> {
            // Properties often carry line breaks escaped; restore them so the PEM bodies parse.
            val content = value.replace("\\n", "\n")
            val certificates = mutableListOf<String>()
            var start = content.indexOf(PEM_BEGIN)
            while (start != -1) {
                val end = content.indexOf(PEM_END, start)
                if (end == -1) break
                certificates += content.substring(start, end + PEM_END.length)
                start = content.indexOf(PEM_BEGIN, end)
            }
            return certificates
        }

        private fun stringValues(element: JsonElement?): List<String> =
            when (element) {
                is JsonArray -> element.mapNotNull { (it as? JsonPrimitive)?.takeIf { value -> value.isString }?.content }
                is JsonPrimitive -> listOfNotNull(element.takeIf { it.isString }?.content)
                else -> emptyList()
            }

        private fun sha256Hex(value: String): String =
            hash(value.encodeToByteArray(), DigestAlg.SHA256).joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
    }
}
