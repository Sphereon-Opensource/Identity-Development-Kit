/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorException
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.dispatch.HttpAdapterRouteMatch
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.ManagedKeyReference
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.generic.ManagedKeyPair
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.kms.ManagedKeyStoreService
import com.sphereon.crypto.core.kms.command.DeleteKeyArgs
import com.sphereon.crypto.core.kms.command.StoreKeyArgs
import com.sphereon.crypto.core.kms.model.KeyProviderSettings
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.key.persistence.KeyReferenceResolutionException
import com.sphereon.crypto.kms.command.DeleteKeyCommandImpl
import com.sphereon.crypto.kms.command.StoreKeyCommandImpl
import com.sphereon.crypto.kms.rest.server.service.KeyProviderPresentationSource
import com.sphereon.crypto.kms.rest.server.service.KmsRestService
import com.sphereon.crypto.kms.rest.server.service.ProvidersRestService
import com.sphereon.crypto.kms.rest.server.testSessionExecution
import com.sphereon.crypto.kms.rest.server.unusedInstance
import com.sphereon.crypto.kms.rest.server.unusedRegistrar
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test
import java.lang.reflect.Proxy
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A key store that refuses deleting or replacing a key classifies the refusal: CONFLICT when the key
 * is still in use, UNAVAILABLE when what decides it cannot be read. Both key delete routes and both
 * key import routes answer that refusal by its category, with the refusal's code and message, instead
 * of as an internal failure.
 */
class KeyRefusalCategoryRouteTest {
    @Test
    fun aliasDeleteAnswersAClassifiedRefusalByItsCategory() =
        runTest {
            for ((category, status) in REFUSALS) {
                val refusal = KeyReferenceResolutionException(code(category), MESSAGE, category)
                val adapter =
                    KeysHttpAdapter(
                        keyService(delete = { throw refusal }),
                        unusedInstance(),
                        unusedRegistrar(),
                        unusedInstance(),
                        unusedInstance(),
                    )

                val response = adapter.handleResolvedRequest(deleteKeyRequest(), deleteKeyRoute())

                assertRefusal(response, status, code(category), MESSAGE)
            }
        }

    @Test
    fun providerDeleteAnswersAClassifiedRefusalByItsCategory() =
        runTest {
            for ((category, status) in REFUSALS) {
                val refusal = KeyReferenceResolutionException(code(category), MESSAGE, category)
                val deletion = DeleteKeyCommandImpl(testSessionExecution(), refusingStore(delete = refusal))
                    .execute(DeleteKeyArgs(keyInfo = KeyInfo<Jwk>(alias = "key-1", providerId = "resource-1")))
                assertTrue(deletion.isErr)
                assertEquals(category, deletion.error.category)
                val adapter =
                    ProvidersHttpAdapter(
                        providersService(delete = { throw IdkErrorException(deletion.error) }),
                        unusedPresentation(),
                        unusedRegistrar(),
                    )

                val response = adapter.handleResolvedRequest(providerDeleteRequest(), providerDeleteRoute())

                assertRefusal(response, status, code(category), "Key deletion rejected: $MESSAGE")
            }
        }

    @Test
    fun anUnclassifiedKeyReferenceFailureStaysInternalOnBothDeleteRoutes() =
        runTest {
            val unclassified = KeyReferenceResolutionException("KMS_KEY_REFERENCE_TEST_FAILURE", MESSAGE)
            assertEquals(500, keyDeleteErrorResponse(unclassified).statusCode)

            val deletion = DeleteKeyCommandImpl(testSessionExecution(), refusingStore(delete = unclassified))
                .execute(DeleteKeyArgs(keyInfo = KeyInfo<Jwk>(alias = "key-1", providerId = "resource-1")))
            assertEquals(ErrorCategory.INTERNAL, deletion.error.category)
        }

    @Test
    fun aliasImportAnswersAClassifiedRefusalByItsCategory() =
        runTest {
            for ((category, status) in REFUSALS) {
                val thrown = refusedStore(category)
                val adapter =
                    KeysHttpAdapter(
                        keyService(store = { throw thrown }),
                        unusedInstance(),
                        unusedRegistrar(),
                        unusedInstance(),
                        unusedInstance(),
                    )

                val response = adapter.handleResolvedRequest(importRequest("/keys/import"), importRoute())

                assertRefusal(response, status, code(category), MESSAGE)
            }
        }

    @Test
    fun providerImportAnswersAClassifiedRefusalByItsCategory() =
        runTest {
            for ((category, status) in REFUSALS) {
                val thrown = refusedStore(category)
                val adapter =
                    ProvidersHttpAdapter(
                        providersService(import = { throw thrown }),
                        unusedPresentation(),
                        unusedRegistrar(),
                    )

                val response = adapter.handleResolvedRequest(importRequest("/providers/resource-1/keys/import"), providerImportRoute())

                assertRefusal(response, status, code(category), MESSAGE)
            }
        }

    /**
     * Runs the store command over a store that refuses with [category] and returns what the key manager
     * rethrows for the failed result: the classified exception the store raised.
     */
    private suspend fun refusedStore(category: ErrorCategory): IdkErrorException {
        val refusal = IdkError.fromString(message = MESSAGE, code = code(category), category = category)
        val stored =
            StoreKeyCommandImpl(testSessionExecution(), refusingStore(store = IdkErrorException(refusal)))
                .execute(StoreKeyArgs(keyInfo = importedKey(), providerId = "resource-1", alias = "key-1"))
        assertTrue(stored.isErr)
        assertEquals(code(category), stored.error.code)
        assertEquals(category, stored.error.category)
        assertEquals(MESSAGE, stored.error.message.defaultMessage)
        return stored.error.exception as? IdkErrorException ?: error("the classified exception was discarded")
    }

    private fun assertRefusal(
        response: GenericHttpResponse,
        status: Int,
        code: String,
        message: String,
    ) {
        assertEquals(status, response.statusCode)
        val body = response.body ?: error("refusal response body is missing")
        assertTrue(body.contains("\"code\":\"$code\""), body)
        assertTrue(body.contains(message), body)
    }

    private fun deleteKeyRequest() = GenericHttpRequest(method = "DELETE", path = "/keys/key-1", queryParameters = mapOf("providerId" to "resource-1"))

    private fun deleteKeyRoute() = route(KeysHttpAdapter.ID, "DELETE", "/keys/key-1", "/keys/{aliasOrKid}", "kms.keys.delete")

    private fun providerDeleteRequest() = GenericHttpRequest(method = "DELETE", path = "/providers/resource-1/keys/key-1")

    private fun providerDeleteRoute() =
        route(ProvidersHttpAdapter.ID, "DELETE", "/providers/resource-1/keys/key-1", "/providers/{providerId}/keys/{aliasOrKid}", "kms.providers.delete-key")

    private fun importRequest(path: String) = GenericHttpRequest.withTextBody(method = "POST", path = path, body = IMPORT_BODY)

    private fun importRoute() = route(KeysHttpAdapter.ID, "POST", "/keys/import", "/keys/import", "kms.keys.import")

    private fun providerImportRoute() =
        route(
            ProvidersHttpAdapter.ID,
            "POST",
            "/providers/resource-1/keys/import",
            "/providers/{providerId}/keys/import",
            "kms.providers.import-key",
        )

    private fun route(
        adapterId: String,
        method: String,
        path: String,
        pattern: String,
        commandId: String,
    ) = HttpAdapterRouteMatch(
        adapterId = adapterId,
        method = method,
        originalPath = path,
        normalizedPath = path,
        matchedPathPattern = pattern,
        handlerCommandId = commandId,
        tenantIdFromPath = null,
    )

    private fun importedKey(): ResolvedKeyInfo<Jwk> =
        ResolvedKeyInfo(
            key = Jwk(kty = JwaKeyType.oct, k = "c2VjcmV0LWtleS1tYXRlcmlhbC1mb3ItdGVzdHM", kid = "key-1"),
            keyVisibility = KeyVisibility.PRIVATE,
            keyType = KeyTypeMapping.Symmetric,
            alias = "key-1",
            providerId = "resource-1",
            kid = "key-1",
        )

    /** A store whose delete or store throws the given failure; nothing else is reachable. */
    private fun refusingStore(
        delete: Exception? = null,
        store: Exception? = null,
    ): ManagedKeyStoreService =
        object : ManagedKeyStoreService {
            override val settings: KeyProviderSettings? = null

            override suspend fun listKeys(): Array<ManagedKeyReference> = unexpected("listKeys")

            override suspend fun getKey(keyInfo: KeyInfoType<*>): ManagedKeyInfoType<*> = unexpected("getKey")

            override suspend fun storeKey(
                keyInfo: ResolvedKeyInfoType<*>,
                providerId: String,
                alias: String,
                certChain: Array<Certificate>?,
            ): ManagedKeyInfoType<*> = throw store ?: unexpected("storeKey")

            override suspend fun deleteKey(keyInfo: KeyInfoType<*>): Boolean = throw delete ?: unexpected("deleteKey")

            override fun keyVisibility(): KeyVisibility = KeyVisibility.PRIVATE
        }

    private fun keyService(
        delete: suspend () -> Boolean = { unexpected("deleteKey") },
        store: suspend () -> ManagedKeyInfoType<*> = { unexpected("storeKey") },
    ): KmsRestService =
        object : KmsRestService {
            override suspend fun deleteKey(aliasOrKid: String, providerId: String?): Boolean = delete()

            override suspend fun storeKey(
                keyInfo: ResolvedKeyInfoType<*>,
                certChain: Array<String>?,
            ): ManagedKeyInfoType<*> = store()

            override suspend fun getKey(aliasOrKid: String, providerId: String?): ManagedKeyInfoType<*> = unexpected("getKey")

            override suspend fun listKeys(providerId: String?): Array<ManagedKeyReference> = unexpected("listKeys")

            override suspend fun generateKey(
                alias: String?,
                use: JwkUse?,
                keyOperations: Array<KeyOperations>?,
                alg: SignatureAlgorithm?,
                providerId: String?,
            ): ManagedKeyPair = unexpected("generateKey")
        }

    /** Only the delete and import members are reachable from these routes; every other member fails the test. */
    private fun providersService(
        delete: () -> Boolean = { unexpected("providerDeleteKey") },
        import: () -> Any = { unexpected("providerImportKey") },
    ): ProvidersRestService =
        Proxy.newProxyInstance(
            ProvidersRestService::class.java.classLoader,
            arrayOf(ProvidersRestService::class.java),
        ) { _, method, args ->
            when (method.name) {
                "providerDeleteKey" -> {
                    assertEquals("resource-1", args[0])
                    assertEquals("key-1", args[1])
                    delete()
                }
                "providerImportKey" -> {
                    assertEquals("resource-1", args[0])
                    import()
                }
                else -> error("ProvidersRestService.${method.name} must not be called")
            }
        } as ProvidersRestService

    private fun unusedPresentation(): KeyProviderPresentationSource =
        Proxy.newProxyInstance(
            KeyProviderPresentationSource::class.java.classLoader,
            arrayOf(KeyProviderPresentationSource::class.java),
        ) { _, method, _ -> error("KeyProviderPresentationSource.${method.name} must not be called") }
            as KeyProviderPresentationSource

    private fun unexpected(method: String): Nothing = error("$method must not be called")

    private fun code(category: ErrorCategory): String = "KMS_KEY_REFUSED_${category.name}"

    private companion object {
        const val MESSAGE = "This key is still in use and cannot be removed."

        val REFUSALS = listOf(ErrorCategory.CONFLICT to 409, ErrorCategory.UNAVAILABLE to 503)

        const val IMPORT_BODY =
            """{"keyInfo":{"key":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"},"alias":"key-1","providerId":"resource-1"}}"""
    }
}
