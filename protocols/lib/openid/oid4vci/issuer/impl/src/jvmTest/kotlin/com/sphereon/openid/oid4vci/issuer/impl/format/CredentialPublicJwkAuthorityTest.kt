package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.DefaultIssuerKeyIdResolver
import com.sphereon.openid.oid4vci.issuer.spi.IssuerPublicJwkSource
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import java.lang.reflect.Proxy
import kotlin.test.*

class CredentialPublicJwkAuthorityTest {
    @Test
    fun configuredCredentialSourceSuppliesOnlyPublicHeaderMaterialWithoutCallerKms() = runTest {
        var selected: Pair<String, String>? = null
        val source = object : IssuerPublicJwkSource {
            override suspend fun resolvePublicJwk(keyName: String): JsonObject? = error("metadata fallback is forbidden")
            override suspend fun resolveCredentialPublicJwk(keyName: String, credentialConfigurationId: String, issuerInstanceId: String?): JsonObject {
                assertEquals(ISSUER_ID, issuerInstanceId)
                selected = keyName to credentialConfigurationId
                return publicKey().let { JsonObject(it + ("d" to JsonPrimitive("private-never-export"))) }
            }
        }
        val header = resolveIssuerSigningHeader(kms, resolver(source), "selected-key", SigningKeyMode.Jwk,
            signingVerificationMethodId = null, credentialConfigurationId = "credential-a", issuerInstanceId = ISSUER_ID).getOrThrow()!!
        assertEquals("selected-key" to "credential-a", selected)
        val jwk = header.getValue("jwk").jsonObject
        assertEquals(setOf("kty", "crv", "x", "y"), jwk.keys)
        assertNull(jwk["d"])
    }

    @Test
    fun legacyOnlySourceCannotFallBackToMetadataOrCallerKmsForACredential() = runTest {
        val source = object : IssuerPublicJwkSource {
            override suspend fun resolvePublicJwk(keyName: String): JsonObject = error("metadata fallback is forbidden")
        }
        val result = resolveIssuerSigningHeader(kms, resolver(source), "selected-key", SigningKeyMode.Jwk,
            signingVerificationMethodId = null, credentialConfigurationId = "credential-a", issuerInstanceId = ISSUER_ID)
        assertTrue(result.isErr)
    }

    @Test
    fun malformedOrMissingCredentialMaterialRefusesWithoutAnotherKeyLookup() = runTest {
        for (material in listOf(null, buildJsonObject { put("kty", "EC"); put("crv", "P-256"); put("x", "AQ"); put("y", "Ag") })) {
            val source = object : IssuerPublicJwkSource {
                override suspend fun resolvePublicJwk(keyName: String): JsonObject? = error("metadata fallback is forbidden")
                override suspend fun resolveCredentialPublicJwk(keyName: String, credentialConfigurationId: String, issuerInstanceId: String?) = material
            }
            val result = resolveIssuerSigningHeader(kms, resolver(source), "selected-key", SigningKeyMode.Jwk,
                signingVerificationMethodId = null, credentialConfigurationId = "credential-a", issuerInstanceId = ISSUER_ID)
            assertTrue(result.isErr)
        }
    }

    @Test
    fun missingCapturedIssuerRefusesBeforeTheBoundSourceRuns() = runTest {
        val source = object : IssuerPublicJwkSource {
            override suspend fun resolvePublicJwk(keyName: String): JsonObject? = error("metadata fallback is forbidden")
            override suspend fun resolveCredentialPublicJwk(keyName: String, credentialConfigurationId: String, issuerInstanceId: String?): JsonObject? =
                error("partial tuple must not reach the source")
        }
        assertTrue(resolver(source).resolveCredentialPublicJwk("selected-key", "credential-a").isErr)
    }

    @Test
    fun workloadCancellationPropagatesInsteadOfBecomingMissingMaterial() = runTest {
        val source = object : IssuerPublicJwkSource {
            override suspend fun resolvePublicJwk(keyName: String): JsonObject? = null
            override suspend fun resolveCredentialPublicJwk(keyName: String, credentialConfigurationId: String, issuerInstanceId: String?): JsonObject? =
                throw kotlinx.coroutines.CancellationException("cancelled")
        }
        assertFailsWith<kotlinx.coroutines.CancellationException> {
            resolver(source).resolveCredentialPublicJwk("selected-key", "credential-a", ISSUER_ID)
        }
    }

    private val kms: KeyManagerService = unused()
    private val ISSUER_ID = "11111111-1111-4111-8111-111111111111"
    private fun resolver(source: IssuerPublicJwkSource) = DefaultIssuerKeyIdResolver(kms, unused(), unused(), unused(), { source })

    private fun publicKey() = buildJsonObject {
        put("kty", "EC"); put("crv", "P-256")
        put("x", "WbbEfK3hWXcRbFJLuVf1JOXU3VqlJvq7xQ_KMiLfdHQ")
        put("y", "ZC1XxhNDxR4lFMJqHQON3QmJXCHbERnp-S4y2pLxT-4")
    }

    @Suppress("UNCHECKED_CAST")
    private inline fun <reified T : Any> unused(): T = Proxy.newProxyInstance(T::class.java.classLoader,
        arrayOf(T::class.java)) { _, method, _ -> error("Unexpected caller-side operation: ${method.name}") } as T
}
