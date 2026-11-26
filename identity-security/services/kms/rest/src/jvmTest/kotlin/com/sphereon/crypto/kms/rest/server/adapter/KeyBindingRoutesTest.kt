/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterDispatcher
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterRouteSelector
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalog
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalogDiagnostics
import com.sphereon.core.api.http.dispatch.HttpAdapterRouteSelection
import com.sphereon.core.api.model.Origin
import com.sphereon.core.api.session.CommandInvocationContext
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyBinding
import com.sphereon.crypto.core.KeyBindingErrorCodes
import com.sphereon.crypto.core.KeyBindingScope
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.ManagedKeyInfo
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.ManagedKeyReference
import com.sphereon.crypto.core.ManagedKeyReferenceFilter
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.ResourceControlMode
import com.sphereon.crypto.core.generic.CoseKeyPair
import com.sphereon.crypto.core.generic.JoseKeyPair
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.ManagedKeyPair
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.derPublicKeyToJwk
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.ManagedKeyStoreService
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.impl.ManagedKeyReferenceRegistrar
import com.sphereon.crypto.key.persistence.sqlite.SqliteKeyReferenceStoreImpl
import com.sphereon.crypto.key.persistence.toKeyReference
import com.sphereon.crypto.kms.rest.api.command.BindKeyInput
import com.sphereon.crypto.kms.rest.api.command.ListKeysInput
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceInput
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceServiceCommand
import com.sphereon.crypto.kms.rest.api.command.UnbindKeyInput
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyGlobal
import com.sphereon.crypto.kms.rest.api.generated.models.KeyBindingsResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ListKeysResponse
import com.sphereon.crypto.kms.rest.api.mapper.toRest
import com.sphereon.crypto.kms.rest.server.TEST_TENANT
import com.sphereon.crypto.kms.rest.server.command.BindKeyServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.GenerateKeyServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.ListKeysServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.RegisterKeyReferenceServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.UnbindKeyServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.keyBindingHttpStatus
import com.sphereon.crypto.kms.rest.server.service.KmsRestService
import com.sphereon.crypto.kms.rest.server.service.KmsRestServiceImpl
import com.sphereon.crypto.kms.rest.server.service.ProviderKeyReferenceInspector
import com.sphereon.crypto.kms.rest.server.sqliteKeyReferenceStore
import com.sphereon.crypto.kms.rest.server.testSessionExecution
import com.sphereon.crypto.kms.rest.server.unusedInstance
import com.sphereon.crypto.kms.rest.server.unusedLazy
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Test
import java.lang.reflect.Proxy
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.uuid.Uuid
import com.sphereon.crypto.kms.rest.api.generated.models.KeyBinding as KeyBindingRest

/**
 * Key bindings through the KMS REST layer, on a real SQLite key reference store: listing by
 * binding, binding and unbinding, and generating or registering a key with a binding.
 */
class KeyBindingRoutesTest {
    private val execution = testSessionExecution()
    private val store: SqliteKeyReferenceStoreImpl = sqliteKeyReferenceStore()
    private val registrar = ManagedKeyReferenceRegistrar(store, execution)
    private val kms = StoreBackedKmsRestService(store)
    private val routes = Routes(adapter())

    private val issuer = KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "issuer-main", "metadata-signing")
    private val otherIssuer = KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "issuer-other")
    private val verifier = KeyBinding(KeyBindingScope.VERIFIER, "verifier-main", "request-object-signing")
    private val federation = KeyBinding(KeyBindingScope.OPENID_FEDERATION, "https://entity.example")

    // -- listing --

    @Test
    fun listRouteAppliesBindingCriteria() =
        runTest {
            seedListing()

            assertEquals(setOf("general", "issuer", "other-issuer", "verifier"), listAliases())
            assertEquals(setOf("issuer", "other-issuer"), listAliases("bindingScope" to "credential_issuer"))
            assertEquals(setOf("issuer"), listAliases("bindingScope" to "credential_issuer", "bindingResourceId" to "issuer-main"))
            assertEquals(setOf("general"), listAliases("bound" to "false"))
            assertEquals(setOf("issuer", "other-issuer", "verifier"), listAliases("bound" to "true"))
            assertEquals(emptySet(), listAliases("bindingScope" to "wallet"))

            val issuerKey = listKeys("bindingScope" to "credential_issuer", "bindingResourceId" to "issuer-main").keyInfos.single()
            assertEquals(listOf(issuer.toRest()), issuerKey.bindings?.toList())
        }

    @Test
    fun listRouteRejectsInvalidBindingCriteria() =
        runTest {
            assertEquals(400, routes.send("GET", "/keys", query = mapOf("bindingResourceId" to "issuer-main")).statusCode)
            assertEquals(400, routes.send("GET", "/keys", query = mapOf("bindingScope" to "issuer")).statusCode)
            assertEquals(400, routes.send("GET", "/keys", query = mapOf("bound" to "yes")).statusCode)
        }

    @Test
    fun listCommandAppliesAndValidatesBindingCriteria() =
        runTest {
            seedListing()
            val command = ListKeysServiceCommandImpl(execution, kms)

            val scoped = command.execute(ListKeysInput(bindingScope = "verifier"))
            assertEquals(listOf("verifier"), scoped.value.keyInfos.map { it.alias })

            val withoutScope = command.execute(ListKeysInput(bindingResourceId = "issuer-main"))
            assertEquals("ILLEGAL_ARGUMENT_ERROR", withoutScope.error.code)
            val unknownScope = command.execute(ListKeysInput(bindingScope = "issuer"))
            assertEquals("ILLEGAL_ARGUMENT_ERROR", unknownScope.error.code)
        }

    @Test
    fun restServicePushesBindingCriteriaToTheStore() =
        runTest {
            seedListing()
            val service = KmsRestServiceImpl(persistentKms(), unusedInstance<ManagedKeyStoreService>())

            val issuers = service.listKeysByBinding(null, KeyBindingScope.CREDENTIAL_ISSUER, "issuer-main", null)

            assertEquals(listOf("issuer"), issuers.map { it.alias })
            assertEquals(listOf(issuer), issuers.single().bindings)
            assertFailsWith<IllegalArgumentException> { service.listKeysByBinding(null, null, "issuer-main", null) }
        }

    @Test
    fun providerIterationWithoutBindingsFailsClosedForScopeFilters() =
        runTest {
            val service = KmsRestServiceImpl(iteratingKms(), unusedInstance<ManagedKeyStoreService>())

            assertTrue(service.listKeysByBinding(null, KeyBindingScope.VERIFIER, null, null).isEmpty())
            assertTrue(service.listKeysByBinding(null, null, null, true).isEmpty())
            assertEquals(listOf("provider-key"), service.listKeysByBinding(null, null, null, false).map { it.alias })
            assertEquals(listOf("provider-key"), service.listKeysByBinding(null, null, null, null).map { it.alias })
        }

    // -- bind and unbind --

    @Test
    fun bindAndUnbindCommandsChangeOnlyTheBindings() =
        runTest {
            val key = savedKey("bind-command", "bind-command-kid")
            val bind = BindKeyServiceCommandImpl(execution, registrar)
            val unbind = UnbindKeyServiceCommandImpl(execution, registrar)

            val bound = bind.execute(BindKeyInput("bind-command", null, verifier.scope, verifier.resourceId, verifier.purpose))
            assertEquals(listOf(verifier.toRest()), bound.value.bindings.toList())
            assertEquals("bind-command", bound.value.alias)

            val again = bind.execute(BindKeyInput("bind-command-kid", null, verifier.scope, verifier.resourceId, verifier.purpose))
            assertEquals(1, again.value.bindings.size)

            val unbound = unbind.execute(UnbindKeyInput("bind-command", null, verifier.scope, verifier.resourceId, verifier.purpose))
            assertTrue(unbound.value.bindings.isEmpty())
            assertNotNull(store.findById(TEST_TENANT, key.id).value)

            val blank = bind.execute(BindKeyInput("bind-command", null, KeyBindingScope.VERIFIER, resourceId = " "))
            assertEquals("ILLEGAL_ARGUMENT_ERROR", blank.error.code)
            val missing = bind.execute(BindKeyInput("missing", null, KeyBindingScope.VERIFIER))
            assertEquals(KeyBindingErrorCodes.KEY_NOT_FOUND, missing.error.code)
        }

    @Test
    fun bindRouteMapsEveryOutcomeToItsStatus() =
        runTest {
            savedKey("route-key", "route-kid", bindings = listOf(verifier))
            savedKey("federation-key", "federation-kid", bindings = listOf(federation))

            val ok = routes.send("POST", "/keys/route-key/bindings", body = """{"scope":"credential_issuer","resourceId":"issuer-main"}""")
            assertEquals(200, ok.statusCode)
            val response = Json.decodeFromString<KeyBindingsResponse>(ok.body!!)
            assertEquals(2, response.bindings.size)

            assertEquals(400, routes.send("POST", "/keys/route-key/bindings", body = """{"scope":"verifier","resourceId":""}""").statusCode)
            assertEquals(400, routes.send("POST", "/keys/route-key/bindings", body = """{"scope":"issuer"}""").statusCode)
            assertEquals(400, routes.send("POST", "/keys/route-key/bindings", body = null).statusCode)
            assertEquals(404, routes.send("POST", "/keys/missing/bindings", body = """{"scope":"verifier"}""").statusCode)
            assertEquals(409, routes.send("POST", "/keys/federation-key/bindings", body = """{"scope":"verifier"}""").statusCode)
            assertEquals(409, routes.send("POST", "/keys/route-key/bindings", body = """{"scope":"openid_federation"}""").statusCode)
        }

    @Test
    fun unbindRouteMapsEveryOutcomeToItsStatus() =
        runTest {
            savedKey("unbind-key", "unbind-kid", bindings = listOf(verifier, issuer))

            val ok =
                routes.send(
                    "DELETE",
                    "/keys/unbind-key/bindings",
                    query = mapOf("scope" to "verifier", "resourceId" to "verifier-main", "purpose" to "request-object-signing"),
                )
            assertEquals(200, ok.statusCode)
            assertEquals(listOf(issuer.toRest()), Json.decodeFromString<KeyBindingsResponse>(ok.body!!).bindings.toList())

            assertEquals(400, routes.send("DELETE", "/keys/unbind-key/bindings").statusCode)
            assertEquals(400, routes.send("DELETE", "/keys/unbind-key/bindings", query = mapOf("scope" to "issuer")).statusCode)
            assertEquals(404, routes.send("DELETE", "/keys/missing/bindings", query = mapOf("scope" to "verifier")).statusCode)
            assertEquals(1, store.findAll(TEST_TENANT).value.single().bindings.size)
        }

    @Test
    fun bindingErrorsMapToTheirHttpStatuses() {
        assertEquals(400, keyBindingHttpStatus(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "blank")))
        assertEquals(404, keyBindingHttpStatus(IdkError.fromString(code = KeyBindingErrorCodes.KEY_NOT_FOUND, message = "missing")))
        assertEquals(409, keyBindingHttpStatus(IdkError.fromString(code = KeyBindingErrorCodes.CONFLICT, message = "conflict")))
        assertEquals(501, keyBindingHttpStatus(IdkError.fromString(code = KeyBindingErrorCodes.UNSUPPORTED, message = "unsupported")))
        assertEquals(500, keyBindingHttpStatus(IdkError.UNKNOWN_ERROR(message = "database")))
        assertEquals(409, registrationHttpStatus(IdkError.fromString(code = KeyBindingErrorCodes.CONFLICT, message = "conflict")))
    }

    // -- generate and register --

    @Test
    fun generateCommandBindsTheNewKey() =
        runTest {
            val command = GenerateKeyServiceCommandImpl(execution, kms, registrar)

            val result = command.execute(GenerateKeyGlobal(alias = "generated-1", binding = verifier.toRest()))

            assertEquals("generated-1", result.value.keyPair.alias)
            assertEquals(listOf(verifier), store.findByAlias(TEST_TENANT, "generated-1", null).value!!.bindings)
        }

    @Test
    fun generateWithAnInvalidBindingGeneratesNothing() =
        runTest {
            val command = GenerateKeyServiceCommandImpl(execution, kms, registrar)

            val result =
                command.execute(
                    GenerateKeyGlobal(
                        alias = "generated-invalid",
                        binding = KeyBindingRest(scope = KeyBindingScope.VERIFIER.toRest(), purpose = " "),
                    ),
                )

            assertEquals("ILLEGAL_ARGUMENT_ERROR", result.error.code)
            assertEquals(0, kms.generated)
        }

    @Test
    fun generateRouteBindsTheNewKeyAndRejectsAnInvalidBinding() =
        runTest {
            val created = routes.send("POST", "/keys", body = """{"alias":"generated-2","binding":{"scope":"credential_issuer","resourceId":"issuer-main"}}""")
            assertEquals(201, created.statusCode)
            assertEquals(
                listOf(KeyBinding(KeyBindingScope.CREDENTIAL_ISSUER, "issuer-main")),
                store.findByAlias(TEST_TENANT, "generated-2", null).value!!.bindings,
            )

            val unbound = routes.send("POST", "/keys", body = """{"alias":"generated-3"}""")
            assertEquals(201, unbound.statusCode)
            assertTrue(store.findByAlias(TEST_TENANT, "generated-3", null).value!!.bindings.isEmpty())

            val invalid = routes.send("POST", "/keys", body = """{"alias":"generated-4","binding":{"scope":"verifier","purpose":""}}""")
            assertEquals(400, invalid.statusCode)
            assertEquals(null, store.findByAlias(TEST_TENANT, "generated-4", null).value)
        }

    @Test
    fun registerCommandPersistsTheRequestedBinding() =
        runTest {
            val providerKey = providerKey("registered-1")
            val command =
                RegisterKeyReferenceServiceCommandImpl(
                    execution = execution,
                    registrar = registrar,
                    inspector =
                        object : ProviderKeyReferenceInspector {
                            override suspend fun inspect(
                                providerId: String,
                                alias: String,
                                kid: String?,
                            ): IdkResult<ManagedKeyInfoType<*>, IdkError> = Ok(providerKey)
                        },
                )

            val result = command.execute(RegisterKeyReferenceInput(providerId = "provider-1", alias = "registered-1", binding = issuer))

            assertTrue(result.isOk)
            val record = store.findByAlias(TEST_TENANT, "registered-1", "provider-1").value!!
            assertEquals(listOf(issuer), record.bindings)
            assertEquals(ResourceControlMode.EXTERNALLY_MANAGED, record.controlMode)
        }

    @Test
    fun registerRequestBodyCarriesTheBindingInTheWireShape() {
        val decoded =
            Json.decodeFromString<RegisterKeyReferenceInput>(
                """{"providerId":"p","alias":"a","binding":{"scope":"wallet","resourceId":"unit-1","purpose":"holder-proof"}}""",
            )
        assertEquals(KeyBinding(KeyBindingScope.WALLET, "unit-1", "holder-proof"), decoded.binding)
        assertEquals(null, Json.decodeFromString<RegisterKeyReferenceInput>("""{"providerId":"p","alias":"a"}""").binding)
    }

    // -- fixtures --

    private suspend fun seedListing() {
        savedKey("general", "general-kid")
        savedKey("issuer", "issuer-kid", bindings = listOf(issuer))
        savedKey("other-issuer", "other-issuer-kid", bindings = listOf(otherIssuer))
        savedKey("verifier", "verifier-kid", bindings = listOf(verifier))
    }

    private suspend fun listKeys(vararg query: Pair<String, String>): ListKeysResponse {
        val response = routes.send("GET", "/keys", query = query.toMap())
        assertEquals(200, response.statusCode, response.body)
        return Json.decodeFromString(response.body!!)
    }

    private suspend fun listAliases(vararg query: Pair<String, String>): Set<String?> = listKeys(*query).keyInfos.map { it.alias }.toSet()

    private suspend fun savedKey(
        alias: String,
        kid: String,
        bindings: List<KeyBinding> = emptyList(),
    ): KeyReferenceRecord {
        val now = Clock.System.now()
        return store
            .save(
                KeyReferenceRecord(
                    id = Uuid.random().toString(),
                    tenantId = TEST_TENANT,
                    alias = alias,
                    kid = kid,
                    providerId = "provider-1",
                    origin = Origin.MANAGED,
                    createdAt = now,
                    updatedAt = now,
                    bindings = bindings,
                ),
            ).value
    }

    private fun adapter() =
        KeysHttpAdapter(
            kmsService = kms,
            registerCommand = unusedInstance<RegisterKeyReferenceServiceCommand>(),
            registrar = registrar,
            bindCommand = BindKeyServiceCommandImpl(execution, registrar),
            unbindCommand = UnbindKeyServiceCommandImpl(execution, registrar),
            importKeyCommand = unusedLazy(),
            deleteKeyCommand = unusedLazy(),
        )

    /** A key manager in persistent mode: listing is served by the key reference store. */
    private fun persistentKms(): KeyManagerService =
        keyManager { filter ->
            runBlocking { store.findAll(TEST_TENANT, filter).value }.map { it.toKeyReference() }.toTypedArray()
        }

    /** A key manager iterating providers: its references never carry bindings. */
    private fun iteratingKms(): KeyManagerService =
        keyManager { _ ->
            arrayOf(ManagedKeyReference(alias = "provider-key", kid = "provider-kid", providerId = "provider-1"))
        }

    private fun keyManager(list: (ManagedKeyReferenceFilter?) -> Array<ManagedKeyReference>): KeyManagerService =
        Proxy.newProxyInstance(KeyManagerService::class.java.classLoader, arrayOf(KeyManagerService::class.java)) { _, method, args ->
            when {
                method.name == "listKeys" -> list(args?.firstOrNull() as? ManagedKeyReferenceFilter)
                else -> error("KeyManagerService.${method.name} must not be called")
            }
        } as KeyManagerService

    private inner class Routes(
        private val adapter: KeysHttpAdapter,
    ) {
        private val selector = DefaultHttpAdapterRouteSelector(catalog())
        private val dispatcher = DefaultHttpAdapterDispatcher(mapOf(adapter.id to lazyOf(adapter)), execution)

        suspend fun send(
            method: String,
            path: String,
            body: String? = null,
            query: Map<String, String?> = emptyMap(),
        ): GenericHttpResponse {
            val match = assertIs<HttpAdapterRouteSelection.Selected>(selector.select(method, path, setOf(KeysHttpAdapter.ID))).match
            val request = GenericHttpRequest.withTextBody(method = method, path = path, body = body, queryParameters = query)
            return withContext(CommandInvocationContext.externalBoundary()) { dispatcher.dispatch(request, match) }
        }

        private fun catalog() =
            object : HttpAdapterCatalog {
                override val descriptions = listOf(adapter.describe())
                override val diagnostics = HttpAdapterCatalogDiagnostics(emptyList())

                override fun describeAll() = descriptions

                override fun descriptionById(id: String) = descriptions.singleOrNull { it.id == id }

                override fun requireNoCollisions() = Unit
            }
    }

    /**
     * The REST key service over the real key reference store, with key generation that writes the
     * index row the way the key manager does. Listing uses the interface's own binding filter.
     */
    private class StoreBackedKmsRestService(
        private val store: SqliteKeyReferenceStoreImpl,
    ) : KmsRestService {
        var generated = 0

        override suspend fun getKey(aliasOrKid: String, providerId: String?): ManagedKeyInfoType<*> = error("unused")

        override suspend fun listKeys(providerId: String?): Array<ManagedKeyReference> =
            store
                .findAll(TEST_TENANT, providerId?.let { ManagedKeyReferenceFilter(providerId = it) })
                .value
                .map { it.toKeyReference() }
                .toTypedArray()

        override suspend fun storeKey(keyInfo: ResolvedKeyInfoType<*>, certChain: Array<String>?): ManagedKeyInfoType<*> = error("unused")

        override suspend fun generateKey(
            alias: String?,
            use: JwkUse?,
            keyOperations: Array<KeyOperations>?,
            alg: SignatureAlgorithm?,
            providerId: String?,
        ): ManagedKeyPair {
            generated++
            val keyAlias = alias ?: Uuid.random().toString()
            val publicJwk = derPublicKeyToJwk(ecPublicKey()).copy(kid = keyAlias)
            val keyPair =
                ManagedKeyPair(
                    kid = keyAlias,
                    providerId = providerId ?: "provider-1",
                    alias = keyAlias,
                    cose = CoseKeyPair(null, CoseJoseKeyMappingService.toCoseKey(publicJwk)),
                    jose = JoseKeyPair(null, publicJwk),
                )
            val now = Clock.System.now()
            store.upsert(
                KeyReferenceRecord(
                    id = Uuid.random().toString(),
                    tenantId = TEST_TENANT,
                    alias = keyAlias,
                    kid = keyAlias,
                    providerId = keyPair.providerId,
                    origin = Origin.MANAGED,
                    createdAt = now,
                    updatedAt = now,
                ),
            )
            return keyPair
        }

        override suspend fun deleteKey(aliasOrKid: String, providerId: String?): Boolean = error("unused")

        private fun ecPublicKey(): ByteArray =
            KeyPairGenerator
                .getInstance("EC")
                .apply { initialize(ECGenParameterSpec("secp256r1")) }
                .generateKeyPair()
                .public.encoded
    }

    private fun providerKey(alias: String): ManagedKeyInfoType<*> {
        val publicJwk: Jwk =
            derPublicKeyToJwk(
                KeyPairGenerator
                    .getInstance("EC")
                    .apply { initialize(ECGenParameterSpec("secp256r1")) }
                    .generateKeyPair()
                    .public.encoded,
            ).copy(kid = "$alias-kid")
        return ManagedKeyInfo.fromKeyInfo(KeyInfo(key = publicJwk, alias = alias, providerId = "provider-1", kid = "$alias-kid"))
    }
}
