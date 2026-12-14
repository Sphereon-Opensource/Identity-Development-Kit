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

import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.model.Origin
import com.sphereon.crypto.core.ResourceControlMode
import com.sphereon.crypto.core.jose.JwkSet
import com.sphereon.crypto.core.kms.KeyStorageType
import com.sphereon.crypto.core.kms.KmsProviderCapabilities
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.oauth2.common.model.ClientAuthenticationMethod
import com.sphereon.oauth2.common.model.GrantType
import com.sphereon.oauth2.server.authorization.impl.config.TestSessionExecution
import com.sphereon.oauth2.server.authorization.impl.config.TypeAwarePrincipalConfigService
import com.sphereon.oauth2.server.authorization.model.ClientKeyCustodyEvidence
import com.sphereon.oauth2.server.authorization.model.ClientKeyCustodySource
import com.sphereon.oauth2.server.authorization.model.ClientRegistration
import com.sphereon.oauth2.server.authorization.model.ClientType
import com.sphereon.oauth2.server.authorization.model.registeredKeyThumbprints
import com.sphereon.oauth2.server.authorization.storage.ClientKeyCustodyVerification
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Hardware custody of a client key is recorded only when it is proven: by a key attestation chained
 * to a tenant root that covers every registered key at an accepted storage level, or by a
 * non-exportable hardware key the platform itself created. Everything else is refused.
 */
class DefaultClientKeyCustodyVerifierTest {
    private val now = Clock.System.now().epochSeconds
    private val workloadKeys = JwkSet.fromJsonString(WORKLOAD_JWKS).keys.toList()
    private val rotatedKeys = JwkSet.fromJsonString(ROTATED_JWKS).keys.toList()
    private val workloadKeyJson = (Json.parseToJsonElement(WORKLOAD_JWKS).jsonObject["keys"] as JsonArray)[0]

    @Test
    fun aKeyAttestationChainedToATenantRootThatCoversTheKeysAtHighStorageIsVerified() =
        runTest {
            val signatures = StubSignatureVerifier()
            val exp = now + 3600
            val jwt = attestation(attestedKeys = JsonArray(listOf(workloadKeyJson)), keyStorage = listOf("iso_18045_high"), exp = exp)

            val result = verifier(signatures = signatures).verify(attested(jwt))

            val binding = assertIs<ClientKeyCustodyVerification.Verified>(result).binding
            assertEquals(ClientKeyCustodySource.KEY_ATTESTATION, binding.source)
            assertTrue(binding.evidenceReference.startsWith("key-attestation:sha-256:"))
            assertEquals(attested(jwt).registeredKeyThumbprints(), binding.keyThumbprints)
            assertEquals(exp, binding.expiresAt)
            assertEquals(listOf("iso_18045_high"), binding.keyStorage)
            assertEquals(listOf(ROOT_PEM), signatures.anchorsSeen, "only the tenant's client key attestation roots are trusted")
        }

    @Test
    fun aKeyAttestationIsRefusedWhenNothingAboutItIsProven() =
        runTest {
            val good = attestation(attestedKeys = JsonArray(listOf(workloadKeyJson)), keyStorage = listOf("iso_18045_high"))

            assertRefused(verifier(properties = emptyMap()).verify(attested(good)), "no tenant roots")
            assertRefused(verifier(signatures = StubSignatureVerifier(valid = false)).verify(attested(good)), "chain or signature")
            assertRefused(verifier().verify(attested(attestation(typ = "oauth-client-attestation+jwt"))), "wrong typ")
            assertRefused(verifier().verify(attested("not-a-jws")), "not a JWS")
            assertRefused(verifier().verify(attested(attestation(exp = now - 1))), "expired")
            assertRefused(verifier().verify(attested(attestation(iat = now + 3600))), "issued in the future")
            assertRefused(
                verifier().verify(attested(attestation(attestedKeys = JsonArray(listOf(rotatedKeyJson()))))),
                "the attested key is not the registered key",
            )
            assertRefused(
                verifier().verify(attested(attestation(keyStorage = listOf("iso_18045_moderate")))),
                "moderate is not accepted by default",
            )
            assertRefused(
                verifier().verify(attested(good).copy(jwksUri = "https://workload.example.com/jwks")),
                "a jwks_uri client's keys can change without a registration",
            )
            assertRefused(verifier().verify(attested(good).copy(jwks = null)), "no registered keys")
        }

    @Test
    fun aTenantMayAcceptAnotherStorageLevel() =
        runTest {
            val properties = baseProperties + ("oauth2.client-key-attestation.accepted-key-storage" to "iso_18045_high, iso_18045_moderate")
            val result =
                verifier(properties = properties)
                    .verify(attested(attestation(keyStorage = listOf("iso_18045_moderate"))))
            assertIs<ClientKeyCustodyVerification.Verified>(result)
        }

    @Test
    fun aNonExportableHardwareKeyThePlatformCreatedIsVerified() =
        runTest {
            val result = verifier(custody = custody()).verify(managed())

            val binding = assertIs<ClientKeyCustodyVerification.Verified>(result).binding
            assertEquals(ClientKeyCustodySource.PLATFORM_MANAGED_KEY, binding.source)
            assertEquals("kms-key-reference:kms-ref-1", binding.evidenceReference)
            assertEquals(null, binding.expiresAt)
        }

    @Test
    fun hostedClientCustodyRequiresTheAddressedTenantSession() = runTest {
        val verifier = verifier(custody = custody())
        assertRefused(verifier.verifyForTenant("another-tenant", managed()), "another tenant must verify its own key")
        assertIs<ClientKeyCustodyVerification.Verified>(verifier.verifyForTenant(TENANT_ID, managed()))
    }

    @Test
    fun aKeyThePlatformDidNotCreateOrCannotKeepInHardwareIsRefused() =
        runTest {
            assertRefused(verifier(custody = null).verify(managed()), "unknown key reference")
            assertRefused(
                verifier(custody = custody(record(controlMode = ResourceControlMode.EXTERNALLY_MANAGED))).verify(managed()),
                "a BYOK registration is externally managed",
            )
            assertRefused(verifier(custody = custody(record(origin = Origin.EXTERNAL))).verify(managed()), "an external key")
            assertRefused(verifier(custody = custody(record(tenantId = "tenant-two"))).verify(managed()), "another tenant's key")
            assertRefused(verifier(custody = custody(record(deletedAt = Instant.fromEpochSeconds(now)))).verify(managed()), "a deleted key")
            assertRefused(verifier(custody = custody(record(publicKeyJwk = null))).verify(managed()), "no public key on record")
            assertRefused(verifier(custody = custody()).verify(managed().copy(jwks = rotatedKeys)), "the registered key is another key")
            assertRefused(
                verifier(custody = custody()).verify(managed().copy(jwks = workloadKeys + rotatedKeys)),
                "a second registered key is not covered",
            )
            assertRefused(
                verifier(custody = custody(capabilities = capabilities(storage = arrayOf(KeyStorageType.PERSISTENT)))).verify(managed()),
                "a software key store",
            )
            assertRefused(
                verifier(custody = custody(capabilities = capabilities(exportable = true))).verify(managed()),
                "an exportable key",
            )
            assertRefused(
                verifier(custody = custody(capabilities = capabilities(exposesPrivateKeys = true))).verify(managed()),
                "a provider that exposes private keys",
            )
        }

    @Test
    fun aMixedStorageProviderMustProveCustodyForTheRegisteredKey() =
        runTest {
            val mixed = custody(capabilities = capabilities(storage = arrayOf(KeyStorageType.HARDWARE, KeyStorageType.PERSISTENT)))
            assertRefused(verifier(custody = mixed).verify(managed()), "per-key custody is unknown")
            assertRefused(verifier(custody = mixed.copy(nonExportableHardwareSigningKey = false)).verify(managed()), "key is not in hardware")
            assertIs<ClientKeyCustodyVerification.Verified>(
                verifier(custody = mixed.copy(nonExportableHardwareSigningKey = true)).verify(managed()),
            )
            assertRefused(
                verifier(custody = custody().copy(nonExportableHardwareSigningKey = false)).verify(managed()),
                "an explicit refusal overrides the provider's general capability",
            )
        }

    @Test
    fun aRegistrationWithoutEvidenceIsNeverVerified() =
        runTest {
            assertRefused(verifier().verify(managed().copy(keyCustodyEvidence = null)), "no evidence")
        }

    @Test
    fun verifiedAttestationIsCachedUntilTtlOrExpiry() =
        runTest {
            var currentEpoch = now
            val mutableClock = object : kotlin.time.Clock {
                override fun now(): Instant = Instant.fromEpochSeconds(currentEpoch)
            }
            val stub = StubSignatureVerifier()
            val v = verifier(signatures = stub, clock = mutableClock)
            val jwt = attestation(iat = now - 10, exp = now + 600)

            assertIs<ClientKeyCustodyVerification.Verified>(v.verify(attested(jwt)))
            assertIs<ClientKeyCustodyVerification.Verified>(v.verify(attested(jwt)))
            assertEquals(1, stub.callCount, "Second verification within TTL must hit the cache")

            // Advance past 300s cache TTL while still before exp (600s) -> re-verifies
            currentEpoch = now + 301
            assertIs<ClientKeyCustodyVerification.Verified>(v.verify(attested(jwt)))
            assertEquals(2, stub.callCount, "Verification after cache TTL must re-verify")

            // Advance past attestation exp -> must not serve cached binding and must refuse
            currentEpoch = now + 601
            assertRefused(v.verify(attested(jwt)), "expired attestation must be refused")
            assertEquals(3, stub.callCount)
        }

    @Test
    fun refusedAttestationIsNeverCached() =
        runTest {
            val stub = StubSignatureVerifier(valid = false)
            val v = verifier(signatures = stub)
            val jwt = attestation()
            assertRefused(v.verify(attested(jwt)), "first refusal")
            assertRefused(v.verify(attested(jwt)), "second refusal")
            assertEquals(2, stub.callCount, "Refused attestations must never be cached")
        }

    private fun assertRefused(
        result: ClientKeyCustodyVerification,
        case: String,
    ) {
        assertIs<ClientKeyCustodyVerification.Refused>(result, case)
    }

    private val baseProperties: Map<String, Any> =
        mapOf("oauth2.client-key-attestation.trust-anchors" to ROOT_PEM)

    private fun verifier(
        properties: Map<String, Any> = baseProperties,
        signatures: ClientKeyAttestationSignatureVerifier = StubSignatureVerifier(),
        custody: ManagedKeyCustody? = null,
        clock: kotlin.time.Clock = kotlin.time.Clock.System,
    ) = DefaultClientKeyCustodyVerifier(
        execution = TestSessionExecution(TypeAwarePrincipalConfigService(properties = properties, normalizeKeys = true), tenantId = TENANT_ID),
        attestationSignatureVerifier = signatures,
        managedKeyCustodyLookup =
            object : ManagedKeyCustodyLookup {
                override suspend fun lookup(
                    tenantId: String,
                    keyReferenceId: String,
                ): ManagedKeyCustody? = custody?.takeIf { keyReferenceId == custody.record.id }
            },
        clock = clock,
    )

    private fun registration(evidence: ClientKeyCustodyEvidence) =
        ClientRegistration(
            clientId = "workload",
            clientType = ClientType.CONFIDENTIAL,
            grantTypes = listOf(GrantType.CLIENT_CREDENTIALS),
            tokenEndpointAuthMethod = ClientAuthenticationMethod.PRIVATE_KEY_JWT,
            jwks = workloadKeys,
            keyCustodyEvidence = evidence,
        )

    private fun attested(jwt: String) = registration(ClientKeyCustodyEvidence.KeyAttestation(jwt))

    private fun managed() = registration(ClientKeyCustodyEvidence.PlatformManagedKey("kms-ref-1"))

    private fun rotatedKeyJson() = (Json.parseToJsonElement(ROTATED_JWKS).jsonObject["keys"] as JsonArray)[0]

    private fun attestation(
        typ: String = "key-attestation+jwt",
        attestedKeys: JsonArray = JsonArray(listOf(workloadKeyJson)),
        keyStorage: List<String> = listOf("iso_18045_high"),
        iat: Long = now - 10,
        exp: Long = now + 3600,
    ): String {
        val header =
            buildJsonObject {
                put("typ", typ)
                put("alg", "ES256")
                put("x5c", JsonArray(listOf(JsonPrimitive("MIIBleaf"), JsonPrimitive("MIIBintermediate"))))
            }
        val payload =
            buildJsonObject {
                put("iat", iat)
                put("exp", exp)
                put("attested_keys", attestedKeys)
                put("key_storage", JsonArray(keyStorage.map { JsonPrimitive(it) }))
            }
        fun segment(json: JsonObject) = json.toString().encodeToByteArray().encodeToBase64Url()
        return "${segment(header)}.${segment(payload)}.c2lnbmF0dXJl"
    }

    private fun record(
        tenantId: String = TENANT_ID,
        origin: Origin = Origin.MANAGED,
        controlMode: ResourceControlMode = ResourceControlMode.PLATFORM_MANAGED,
        deletedAt: Instant? = null,
        publicKeyJwk: String? = workloadKeyJson.toString(),
    ) = KeyReferenceRecord(
        id = "kms-ref-1",
        tenantId = tenantId,
        alias = "workload-signing",
        kid = "arn:aws:kms:eu-west-1:000000000000:key/workload",
        providerId = "aws",
        origin = origin,
        publicKeyJwk = publicKeyJwk,
        createdAt = Instant.fromEpochSeconds(now - 60),
        updatedAt = Instant.fromEpochSeconds(now - 60),
        deletedAt = deletedAt,
        controlMode = controlMode,
    )

    private fun custody(
        record: KeyReferenceRecord = record(),
        capabilities: KmsProviderCapabilities = capabilities(),
    ) = ManagedKeyCustody(record, capabilities)

    private fun capabilities(
        storage: Array<KeyStorageType> = arrayOf(KeyStorageType.HARDWARE),
        exportable: Boolean = false,
        exposesPrivateKeys: Boolean = false,
    ) = KmsProviderCapabilities(
        providerId = "aws",
        providerType = "aws_kms",
        storageTypes = storage,
        supportsKeyImport = false,
        supportsKeyExport = exportable,
        exposePrivateKeys = exposesPrivateKeys,
        operations = emptyArray(),
        supportedKeyTypes = emptyArray(),
        supportedCurves = emptyArray(),
        supportedCryptoAlgorithms = emptyArray(),
        supportedDigestAlgorithms = emptyArray(),
        signatureAlgorithms = emptyArray(),
        supportsX509 = true,
        supportsAttestation = false,
        supportsHardwareBacking = true,
        supportsPublicKeyResolution = true,
        resolutionMethods = emptyArray(),
    )

    /** Stands in for the x5c chain and signature check: the payload it returns is the JWT's own. */
    private class StubSignatureVerifier(
        private val valid: Boolean = true,
    ) : ClientKeyAttestationSignatureVerifier {
        var anchorsSeen: List<String> = emptyList()
        var callCount: Int = 0

        override suspend fun verify(
            jwt: String,
            header: JsonObject,
            trustAnchorPems: List<String>,
        ): KeyAttestationSignatureCheck {
            callCount++
            anchorsSeen = trustAnchorPems
            if (!valid) return KeyAttestationSignatureCheck.Invalid("chain does not end at a tenant root")
            val payload = jwt.split('.')[1]
            val claims = Json.parseToJsonElement(payload.decodeFromBase64Url().decodeToString()).jsonObject
            return KeyAttestationSignatureCheck.Valid(claims)
        }
    }

    private companion object {
        const val TENANT_ID = "tenant-one"
        const val ROOT_PEM = "-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----"

        /** RFC 7517 appendix A.1 EC public key. */
        const val WORKLOAD_JWKS =
            """{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"""

        /** RFC 7515 appendix A.3 EC public key. */
        const val ROTATED_JWKS =
            """{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"""
    }
}
