package com.sphereon.openid.oid4vp.verifier.impl.http

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.StringResult
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.resolution.managed.ManagedIdentifierService
import com.sphereon.did.manager.DidProviderRegistry
import com.sphereon.oauth2.client.command.CreateSignedJarArgs
import com.sphereon.oauth2.client.command.CreateSignedJarCommand
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.verifier.config.Oid4vpVerifierInstanceIdProvider
import com.sphereon.openid.oid4vp.verifier.federation.VerifierFederationMetadata
import com.sphereon.openid.oid4vp.verifier.impl.RequestUriHandlerImpl
import com.sphereon.openid.oid4vp.verifier.impl.config.RegistryBackedOid4vpVerifierConfigProvider
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import com.sphereon.openid.oid4vp.verifier.spi.VerifierRequestObjectCrypto
import com.sphereon.openid.oid4vp.verifier.spi.VerifierRequestObjectKeyMaterial
import com.sphereon.openid.oid4vp.verifier.spi.VerifierSigningKeyNameResolver
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import java.lang.reflect.Proxy
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlin.test.*
import kotlin.time.Clock

/** The concrete REST wrapper must preserve the deployment signer, including a refusal. */
class DefaultRequestObjectSigningConfigBindingTest {
    @Test
    fun realRestBindingForwardsSuccessfulRequestUriSigning() = runTest { exercise(refuse = false) }

    @Test
    fun realRestBindingCannotFallBackAfterDeploymentSignerRefuses() = runTest { exercise(refuse = true) }

    private suspend fun exercise(refuse: Boolean) {
        val namespace = "oid4vp.verifiers.$INSTANCE"
        val principal: PrincipalConfigService = proxy { method, args ->
            val key = args.firstOrNull() as? String
            when (method) {
                "getProperty" -> when (key) {
                    "$namespace.request-object.signing.enabled" -> true
                    "$namespace.request-object.signing.include-iss" -> false
                    "$namespace.request-object.signing.expiration.seconds" -> 300L
                    else -> null
                }
                "getPropertyAsString" -> when (key) {
                    "$namespace.request-object.signing.mode" -> "openid_federation"
                    "$namespace.${VerifierFederationMetadata.ENTITY_IDENTIFIER_CONFIG_KEY}" -> ENTITY
                    else -> null
                }
                else -> error("Unexpected config operation: $method")
            }
        }
        val config: ContextConfig = proxy { method, _ -> if (method == "conf") principal else error(method) }
        val execution: SessionExecution = proxy { method, _ -> when (method) {
            "getTenantId" -> TENANT
            "getConf" -> config
            else -> error("Unexpected execution operation: $method")
        } }
        var signed = 0
        var materialReads = 0
        val failure = IdkError.FORBIDDEN_ERROR(message = "bound-signing-refused")
        val crypto = object : VerifierRequestObjectCrypto {
            override suspend fun material(tenantId: String, verifierInstanceId: String, expectedKeyAlias: String): IdkResult<VerifierRequestObjectKeyMaterial, IdkError> {
                assertEquals(TENANT, tenantId); assertEquals(INSTANCE, verifierInstanceId); assertEquals(ALIAS, expectedKeyAlias)
                materialReads++
                return Ok(VerifierRequestObjectKeyMaterial(Json.decodeFromString(Jwk.serializer(), PUBLIC_JWK),
                    KeyInfo<Nothing>(alias = ALIAS, providerId = "canonical-provider")))
            }
            override suspend fun sign(tenantId: String, verifierInstanceId: String, expectedKeyAlias: String, args: CreateSignedJarArgs): IdkResult<StringResult, IdkError> {
                assertEquals(TENANT, tenantId); assertEquals(INSTANCE, verifierInstanceId); assertEquals(ALIAS, expectedKeyAlias)
                assertEquals("openid_federation:$ENTITY", args.authorizationRequest.clientId)
                assertEquals("session-nonce", args.authorizationRequest.nonce)
                assertEquals(ALIAS, args.signingKey.alias)
                assertEquals("canonical-provider", args.signingKey.providerId)
                assertNotNull(args.kid)
                signed++
                return if (refuse) Err(failure) else Ok(StringResult("native.signed.jar"))
            }
        }
        val instances: Oid4vpVerifierInstanceIdProvider = proxy { method, _ ->
            assertEquals("currentInstanceId", method); INSTANCE
        }
        val names = object : VerifierSigningKeyNameResolver {
            override suspend fun resolveRequestObjectSigningKeyName(tenantId: String, verifierInstanceId: String): String {
                assertEquals(TENANT, tenantId); assertEquals(INSTANCE, verifierInstanceId); return ALIAS
            }
        }
        val delegate = RegistryBackedOid4vpVerifierConfigProvider(execution,
            proxy<ManagedIdentifierService> { _, _ -> error("ambient managed-key resolution forbidden") },
            proxy<KeyManagerService> { _, _ -> error("ambient KMS forbidden") },
            proxy<DidProviderRegistry> { _, _ -> error("federation binding does not use DID provider") },
            instances, { names }, { crypto })
        val binding = DefaultRequestObjectSigningConfigBinding(delegate)
        val now = Clock.System.now().toEpochMilliseconds()
        val session = AuthorizationSession(instanceId = INSTANCE, sessionId = "session", correlationId = "session",
            dcqlQuery = DcqlQuery(listOf(DcqlCredentialQuery("pid", "dc+sd-jwt", meta = sdJwtVcMeta("urn:pid")))),
            authorizationRequest = AuthorizationRequest(clientId = "openid_federation:$ENTITY", nonce = "session-nonce",
                state = "session", responseMode = "direct_post"), status = AuthorizationSessionStatus.AUTHORIZATION_REQUEST_CREATED,
            createdAt = now, updatedAt = now, expiresAt = now + 60000)
        val store: AuthorizationSessionStore = proxy { method, _ ->
            assertEquals("getForRequestUri", method); Ok(session)
        }
        val legacy: CreateSignedJarCommand = proxy { _, _ -> error("ambient JAR signing must never be reached") }
        val result = RequestUriHandlerImpl(store, legacy, binding, Clock.System).handleGet("/request-uri/session")
        assertEquals(1, signed)
        assertTrue(materialReads >= 2)
        if (refuse) assertTrue(result.isErr) else assertEquals("native.signed.jar", result.getOrThrow().signedJar)
    }

    companion object {
        private const val TENANT = "tenant-a"
        private const val INSTANCE = "verifier-a"
        private const val ALIAS = "verifier-request-key"
        private const val ENTITY = "https://verifier.example/oid4vp/verifier-a"
        private const val PUBLIC_JWK = """{"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}"""
        @Suppress("UNCHECKED_CAST")
        private inline fun <reified T : Any> proxy(crossinline handler: (String, Array<out Any?>) -> Any?): T =
            Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { _, method, args -> handler(method.name, args ?: emptyArray()) } as T
    }
}