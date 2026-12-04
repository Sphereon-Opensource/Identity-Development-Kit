/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.log.SessionLogManager
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.HttpAdapter
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterDispatcher
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterRouteSelector
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalog
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalogDiagnostics
import com.sphereon.core.api.http.dispatch.HttpAdapterRouteSelection
import com.sphereon.core.api.session.CommandInvocationContext
import com.sphereon.crypto.core.agility.PermissiveAlgorithmPolicyService
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.KeyStore
import com.sphereon.crypto.core.kms.KeyStoreConfig
import com.sphereon.crypto.core.kms.KmsProvider
import com.sphereon.crypto.core.kms.KmsProviderRegistry
import com.sphereon.crypto.core.kms.model.PredefinedKeyStoreTypes
import com.sphereon.crypto.kms.command.CreateCompositeSignatureCommandImpl
import com.sphereon.crypto.kms.command.GenerateCompositeKeyCommandImpl
import com.sphereon.crypto.kms.command.GenerateKemKeyCommandImpl
import com.sphereon.crypto.kms.command.HpkeOpenCommandImpl
import com.sphereon.crypto.kms.command.HpkeSealCommandImpl
import com.sphereon.crypto.kms.command.KemDecapsulateCommandImpl
import com.sphereon.crypto.kms.command.KemEncapsulateCommandImpl
import com.sphereon.crypto.kms.command.VerifyCompositeSignatureCommandImpl
import com.sphereon.crypto.kms.keystore.memory.MemoryKeyStoreBackingStorage
import com.sphereon.crypto.kms.keystore.memory.MemoryKeyStoreBackingStorageImpl
import com.sphereon.crypto.kms.keystore.memory.MemoryKeyStoreFactoryImpl
import com.sphereon.crypto.kms.keystore.memory.MemoryKeyStoreService
import com.sphereon.crypto.kms.keystore.memory.MemoryKeyStoreServiceFactory
import com.sphereon.crypto.kms.keystore.memory.StoragePartitionKey
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderImpl
import com.sphereon.crypto.kms.rest.server.testSessionExecution
import com.sphereon.crypto.kms.rest.server.unusedInstance
import com.sphereon.crypto.kms.rest.server.service.EncryptionRestServiceImpl
import com.sphereon.crypto.kms.rest.server.service.SignatureRestServiceImpl
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import java.lang.reflect.Proxy
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PqcKmsRestAdaptersTest {
    private val json = JsonConfig.instance

    private fun singleProviderRegistry(provider: KmsProvider): KmsProviderRegistry =
        Proxy.newProxyInstance(
            KmsProviderRegistry::class.java.classLoader,
            arrayOf(KmsProviderRegistry::class.java),
        ) { _, method, args ->
            when (method.name) {
                "getProvider", "getProviderOrNull", "getDefaultProvider" -> provider
                "listProviders", "getProviders" -> arrayOf(provider)
                else -> error("Unexpected KmsProviderRegistry.${method.name}")
            }
        } as KmsProviderRegistry

    private suspend fun dispatchPost(
        adapter: HttpAdapter,
        path: String,
        body: String,
    ): GenericHttpResponse {
        val execution = testSessionExecution(tenantId = "t-pqc")
        val catalog =
            object : HttpAdapterCatalog {
                override val descriptions = listOf(adapter.describe())
                override val diagnostics = HttpAdapterCatalogDiagnostics(emptyList())

                override fun describeAll() = descriptions

                override fun descriptionById(id: String) = descriptions.singleOrNull { it.id == id }

                override fun requireNoCollisions() = Unit
            }
        val selector = DefaultHttpAdapterRouteSelector(catalog)
        val dispatcher = DefaultHttpAdapterDispatcher(mapOf(adapter.id to lazyOf(adapter)), execution)
        val match = assertIs<HttpAdapterRouteSelection.Selected>(selector.select("POST", path, setOf(adapter.id))).match
        val request = GenericHttpRequest.withTextBody(method = "POST", path = path, body = body)
        return withContext(CommandInvocationContext.externalBoundary()) { dispatcher.dispatch(request, match) }
    }

    @Test
    fun `EncryptionHttpAdapter exposes KEM generate, encapsulate, decapsulate, and HPKE seal-open end to end`() =
        runTest {
            val baseExecution = testSessionExecution(tenantId = "t-pqc")
            val noopLogManager =
                Proxy.newProxyInstance(
                    SessionLogManager::class.java.classLoader,
                    arrayOf(SessionLogManager::class.java),
                ) { _, method, _ ->
                    when (method.name) {
                        "withTag" -> baseExecution.log
                        else -> Unit
                    }
                } as SessionLogManager
            val execution =
                object : SessionExecution by baseExecution {
                    override val log: SessionLogService =
                        object : SessionLogService by baseExecution.log {
                            override val logManager: SessionLogManager = noopLogManager
                        }
                }
            val memFactory =
                MemoryKeyStoreFactoryImpl(
                    backingStorage = MemoryKeyStoreBackingStorageImpl(),
                    realFactory =
                        object : MemoryKeyStoreServiceFactory {
                            override fun create(
                                config: KeyStoreConfig,
                                backingStorage: MemoryKeyStoreBackingStorage?,
                                partitionKey: StoragePartitionKey?,
                            ): MemoryKeyStoreService = MemoryKeyStoreService(config, backingStorage, partitionKey)
                        },
                )
            val provider =
                SoftwareKmsProviderImpl(
                    providerConfig =
                        SoftwareKmsProviderConfig(
                            id = "sw-pqc",
                            cryptographyProvider = CryptographyProvider.Default.name,
                            persistKeysDuringGeneration = true,
                            exposePrivateKeysDuringGeneration = true,
                            autoCreateCertificate = false,
                        ),
                    execution = execution,
                    keyStoreManager = null,
                    memoryKeyStoreFactory = memFactory,
                )
            val providerRegistry = singleProviderRegistry(provider)
            val kms = unusedInstance<KeyManagerService>()
            val policy = PermissiveAlgorithmPolicyService()
            val restService =
                EncryptionRestServiceImpl(
                    kms = kms,
                    generateKemKeyCommand = GenerateKemKeyCommandImpl(execution, providerRegistry, policy),
                    kemEncapsulateCommand = KemEncapsulateCommandImpl(execution, providerRegistry, policy),
                    kemDecapsulateCommand = KemDecapsulateCommandImpl(execution, providerRegistry, policy),
                    hpkeSealCommand = HpkeSealCommandImpl(execution, providerRegistry, policy),
                    hpkeOpenCommand = HpkeOpenCommandImpl(execution, providerRegistry),
                )
            val adapter = EncryptionHttpAdapter(restService)

            // 1. Generate MLKEM768-P256 hybrid KEM key
            val genResp =
                dispatchPost(
                    adapter,
                    "/encryption/kem/generate",
                    """{"algorithm":"MLKEM768-P256","providerId":"sw-pqc","alias":"hybrid-kem-1"}""",
                )
            assertEquals(201, genResp.statusCode, "Generate KEM failed: ${genResp.body}")
            val generated = json.decodeFromString<GenerateKemKeyRestResponse>(genResp.body!!)
            assertEquals("hybrid-kem-1", generated.alias)
            assertEquals("MLKEM768-P256", generated.algorithm)
            assertNotNull(generated.publicKeyBase64)

            // 2. KEM Encapsulate + Decapsulate
            val encapResp =
                dispatchPost(
                    adapter,
                    "/encryption/kem/encapsulate",
                    """{"publicKeyInfo":{"alias":"hybrid-kem-1","providerId":"sw-pqc"},"algorithm":"MLKEM768-P256","providerId":"sw-pqc"}""",
                )
            assertEquals(200, encapResp.statusCode, "KEM encapsulate failed: ${encapResp.body}")
            val encap = json.decodeFromString<KemEncapsulateRestResponse>(encapResp.body!!)

            val decapResp =
                dispatchPost(
                    adapter,
                    "/encryption/kem/decapsulate",
                    """{"privateKeyInfo":{"alias":"hybrid-kem-1","providerId":"sw-pqc"},"ciphertext":"${encap.ciphertext.value.encodeToBase64()}","algorithm":"MLKEM768-P256","providerId":"sw-pqc"}""",
                )
            assertEquals(200, decapResp.statusCode, "KEM decapsulate failed: ${decapResp.body}")
            val decap = json.decodeFromString<KemDecapsulateRestResponse>(decapResp.body!!)
            assertContentEquals(encap.sharedSecret.value, decap.sharedSecret.value)

            // 3. HPKE Seal + Open
            val pt = "RFC 9180 REST HPKE payload".encodeToByteArray()
            val sealResp =
                dispatchPost(
                    adapter,
                    "/encryption/hpke/seal",
                    """{"recipientKeyInfo":{"alias":"hybrid-kem-1","providerId":"sw-pqc"},"kem":"MLKEM768-P256","kdf":"HKDF-SHA256","aead":"AES-256-GCM","plaintext":"${pt.encodeToBase64()}","info":"${"rest-info".encodeToByteArray().encodeToBase64()}","aad":"${"rest-aad".encodeToByteArray().encodeToBase64()}","providerId":"sw-pqc"}""",
                )
            assertEquals(200, sealResp.statusCode, "HPKE seal failed: ${sealResp.body}")
            val sealed = json.decodeFromString<HpkeSealRestResponse>(sealResp.body!!)

            val openResp =
                dispatchPost(
                    adapter,
                    "/encryption/hpke/open",
                    """{"recipientKeyInfo":{"alias":"hybrid-kem-1","providerId":"sw-pqc"},"kem":"MLKEM768-P256","kdf":"HKDF-SHA256","aead":"AES-256-GCM","encapsulatedKey":"${sealed.encapsulatedKey.value.encodeToBase64()}","ciphertext":"${sealed.ciphertext.value.encodeToBase64()}","info":"${"rest-info".encodeToByteArray().encodeToBase64()}","aad":"${"rest-aad".encodeToByteArray().encodeToBase64()}","providerId":"sw-pqc"}""",
                )
            assertEquals(200, openResp.statusCode, "HPKE open failed: ${openResp.body}")
            val opened = json.decodeFromString<HpkeOpenRestResponse>(openResp.body!!)
            assertContentEquals(pt, opened.plaintext.value)
        }

    @Test
    fun `SignaturesHttpAdapter exposes managed-key composite keygen, sign, and verify end to end without exposing raw privateKey`() =
        runTest {
            val baseExecution = testSessionExecution(tenantId = "t-pqc")
            val noopLogManager =
                Proxy.newProxyInstance(
                    SessionLogManager::class.java.classLoader,
                    arrayOf(SessionLogManager::class.java),
                ) { _, method, _ ->
                    when (method.name) {
                        "withTag" -> baseExecution.log
                        else -> Unit
                    }
                } as SessionLogManager
            val execution =
                object : SessionExecution by baseExecution {
                    override val log: SessionLogService =
                        object : SessionLogService by baseExecution.log {
                            override val logManager: SessionLogManager = noopLogManager
                        }
                }
            val memFactory =
                MemoryKeyStoreFactoryImpl(
                    backingStorage = MemoryKeyStoreBackingStorageImpl(),
                    realFactory =
                        object : MemoryKeyStoreServiceFactory {
                            override fun create(
                                config: KeyStoreConfig,
                                backingStorage: MemoryKeyStoreBackingStorage?,
                                partitionKey: StoragePartitionKey?,
                            ): MemoryKeyStoreService = MemoryKeyStoreService(config, backingStorage, partitionKey)
                        },
                )
            val provider =
                SoftwareKmsProviderImpl(
                    providerConfig =
                        SoftwareKmsProviderConfig(
                            id = "sw-pqc-comp",
                            cryptographyProvider = CryptographyProvider.Default.name,
                            persistKeysDuringGeneration = true,
                            exposePrivateKeysDuringGeneration = false,
                            autoCreateCertificate = false,
                        ),
                    execution = execution,
                    keyStoreManager = null,
                    memoryKeyStoreFactory = memFactory,
                )
            val providerRegistry = singleProviderRegistry(provider)
            val policy = PermissiveAlgorithmPolicyService()
            val adapter =
                SignaturesHttpAdapter(
                    SignatureRestServiceImpl(
                        kms = unusedInstance(),
                        generateCompositeKeyCommand = GenerateCompositeKeyCommandImpl(execution, providerRegistry, policy),
                        createCompositeSignatureCommand = CreateCompositeSignatureCommandImpl(execution, providerRegistry, policy),
                        verifyCompositeSignatureCommand = VerifyCompositeSignatureCommandImpl(execution, providerRegistry, policy),
                    ),
                )

            val genResp =
                dispatchPost(
                    adapter,
                    "/signatures/composite/generate",
                    """{"algorithm":"ML-DSA-44-ES256","alias":"comp-key-1","providerId":"sw-pqc-comp"}""",
                )
            assertEquals(201, genResp.statusCode, "Composite keygen failed: ${genResp.body}")
            assertFalse(genResp.body!!.contains("privateKey"), "Composite keygen response must NEVER expose raw privateKey")
            val kp = json.decodeFromString<CompositeGenerateKeyPairRestResponse>(genResp.body!!)
            assertEquals("ML-DSA-44-ES256", kp.algorithm)
            assertEquals("comp-key-1", kp.alias)

            val msgB64 = "Composite REST payload".encodeToByteArray().encodeToBase64()
            val signResp =
                dispatchPost(
                    adapter,
                    "/signatures/composite/sign",
                    """{"keyInfo":{"alias":"comp-key-1","providerId":"sw-pqc-comp"},"algorithm":"ML-DSA-44-ES256","input":"$msgB64","providerId":"sw-pqc-comp"}""",
                )
            assertEquals(201, signResp.statusCode, "Composite sign failed: ${signResp.body}")
            val sig = json.decodeFromString<CompositeSignRestResponse>(signResp.body!!)

            // Verify by raw publicKey
            val verifyResp =
                dispatchPost(
                    adapter,
                    "/signatures/composite/verify",
                    """{"algorithm":"ML-DSA-44-ES256","publicKey":"${kp.publicKey.value.encodeToBase64()}","input":"$msgB64","signature":"${sig.signature.value.encodeToBase64()}"}""",
                )
            assertEquals(200, verifyResp.statusCode, "Composite verify failed: ${verifyResp.body}")
            assertTrue(json.decodeFromString<CompositeVerifyRestResponse>(verifyResp.body!!).isValid)

            // Verify by managed keyInfo
            val managedVerifyResp =
                dispatchPost(
                    adapter,
                    "/signatures/composite/verify",
                    """{"algorithm":"ML-DSA-44-ES256","keyInfo":{"alias":"comp-key-1","providerId":"sw-pqc-comp"},"input":"$msgB64","signature":"${sig.signature.value.encodeToBase64()}","providerId":"sw-pqc-comp"}""",
                )
            assertEquals(200, managedVerifyResp.statusCode, "Composite managed verify failed: ${managedVerifyResp.body}")
            assertTrue(json.decodeFromString<CompositeVerifyRestResponse>(managedVerifyResp.body!!).isValid)

            val badVerifyResp =
                dispatchPost(
                    adapter,
                    "/signatures/composite/verify",
                    """{"algorithm":"ML-DSA-44-ES256","publicKey":"${kp.publicKey.value.encodeToBase64()}","input":"${"tampered".encodeToByteArray().encodeToBase64()}","signature":"${sig.signature.value.encodeToBase64()}"}""",
                )
            assertEquals(200, badVerifyResp.statusCode)
            assertFalse(json.decodeFromString<CompositeVerifyRestResponse>(badVerifyResp.body!!).isValid)
        }
}
