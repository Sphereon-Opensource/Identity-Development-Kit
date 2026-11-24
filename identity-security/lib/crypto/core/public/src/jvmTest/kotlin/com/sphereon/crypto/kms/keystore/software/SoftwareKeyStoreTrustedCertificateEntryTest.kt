/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.keystore.software

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.NotFoundException
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.derPrivateKeyToJwk
import com.sphereon.crypto.core.interop.derPublicKeyToJwk
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.core.x509.certificateFromDer
import kotlinx.coroutines.test.runTest
import java.io.FileInputStream
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Keys and trusted certificates share one alias space in a software keystore. A trusted-certificate
 * store or delete must never remove a private or secret key that happens to sit under the alias, also
 * when overwriting aliases is enabled; replacing or deleting a trusted certificate keeps working.
 */
class SoftwareKeyStoreTrustedCertificateEntryTest {
    private val providerId = "trusted-certificate-entry-test"
    private val password = "store-password"

    @Test
    fun storingATrustedCertificateOverASecretKeyIsRefusedAndTheKeyStays() =
        runTest {
            withService { service, path ->
                val secret = hmacKey("content-mac")
                service.storeKey(secret, providerId, "content-mac")
                val certificate = certificate(service, path, "certificate-source-a")

                assertFailsWith<IllegalStateException> {
                    service.storeTrustedCertificate("content-mac", certificate)
                }

                val resolved = service.getKey(KeyInfo<Jwk>(alias = "content-mac"))
                assertEquals(secret.key.k, (resolved.key as? JwkType)?.k)
                assertTrue(service.listCertificateAliases().none { it == "content-mac" })
            }
        }

    @Test
    fun storingATrustedCertificateOverAPrivateKeyIsRefusedAndTheKeyStays() =
        runTest {
            withService { service, path ->
                service.storeKey(ecKey("signing-key"), providerId, "signing-key")
                val before = privateKeyBytes(service, path, "signing-key")
                val certificate = certificate(service, path, "certificate-source-a")

                assertFailsWith<IllegalStateException> {
                    service.storeTrustedCertificate("signing-key", certificate)
                }

                assertContentEquals(before, privateKeyBytes(service, path, "signing-key"))
                assertEquals("signing-key", service.getKey(KeyInfo<Jwk>(alias = "signing-key")).alias)
            }
        }

    @Test
    fun overwritingAnExistingTrustedCertificateStillWorks() =
        runTest {
            withService { service, path ->
                val first = certificate(service, path, "certificate-source-a")
                val second = certificate(service, path, "certificate-source-b")
                service.storeTrustedCertificate("trusted-root", first)

                service.storeTrustedCertificate("trusted-root", second)

                assertContentEquals(second.der, service.getCertificate("trusted-root").der)
            }
        }

    @Test
    fun deletingACertificateUnderAKeyAliasDeletesNothing() =
        runTest {
            withService { service, path ->
                val secret = hmacKey("content-mac")
                service.storeKey(secret, providerId, "content-mac")
                service.storeKey(ecKey("signing-key"), providerId, "signing-key")
                val before = privateKeyBytes(service, path, "signing-key")

                assertFalse(service.deleteCertificate("content-mac"))
                assertFalse(service.deleteCertificate("signing-key"))

                assertEquals(secret.key.k, (service.getKey(KeyInfo<Jwk>(alias = "content-mac")).key as? JwkType)?.k)
                assertContentEquals(before, privateKeyBytes(service, path, "signing-key"))
            }
        }

    @Test
    fun deletingATrustedCertificateWorks() =
        runTest {
            withService { service, path ->
                service.storeTrustedCertificate("trusted-root", certificate(service, path, "certificate-source-a"))

                assertTrue(service.deleteCertificate("trusted-root"))

                assertFailsWith<NotFoundException> { service.getCertificate("trusted-root") }
            }
        }

    private suspend fun withService(block: suspend (SoftwareKeyStoreService, String) -> Unit) {
        val directory = Files.createTempDirectory("sks-trusted-entry").toFile().also { it.deleteOnExit() }
        val path = directory.resolve("software.p12").absolutePath
        val config =
            Pkcs12KeyStoreConfig(
                id = providerId,
                password = password,
                path = path,
                persist = true,
                overwriteAlias = true,
                keyVisibility = KeyVisibility.PRIVATE.keyVisibility,
            )
        KeyStoreLoaderFactory.clearCache()
        SoftwareKeyStoreStateCache.clear()
        try {
            block(SoftwareKeyStoreService(config), path)
        } finally {
            KeyStoreLoaderFactory.clearCache()
            SoftwareKeyStoreStateCache.clear()
        }
    }

    /**
     * A distinct certificate: the one the keystore wraps a freshly generated key in under [sourceAlias].
     * Generated here so the test carries no certificate data of its own.
     */
    private suspend fun certificate(service: SoftwareKeyStoreService, path: String, sourceAlias: String): Certificate {
        service.storeKey(ecKey(sourceAlias), providerId, sourceAlias)
        return certificateFromDer(persisted(service, path).getCertificate(sourceAlias).encoded)
    }

    private suspend fun privateKeyBytes(service: SoftwareKeyStoreService, path: String, alias: String): ByteArray {
        val entry = persisted(service, path).getEntry(alias, KeyStore.PasswordProtection(password.toCharArray())) as KeyStore.PrivateKeyEntry
        return entry.privateKey.encoded
    }

    private suspend fun persisted(service: SoftwareKeyStoreService, path: String): KeyStore {
        service.awaitPendingPersistenceCompletion()
        return KeyStore.getInstance("PKCS12").apply { FileInputStream(path).use { load(it, password.toCharArray()) } }
    }

    private fun hmacKey(alias: String): ResolvedKeyInfo<Jwk> =
        ResolvedKeyInfo(
            key = Jwk(kty = JwaKeyType.oct, k = Random.nextBytes(32).encodeToBase64Url(), alg = JwaAlgorithm.HS256, kid = alias),
            keyVisibility = KeyVisibility.PRIVATE,
            keyType = KeyTypeMapping.Symmetric,
            alias = alias,
            providerId = providerId,
            kid = alias,
            signatureAlgorithm = SignatureAlgorithm.HMAC_SHA256,
        )

    private fun ecKey(alias: String): ResolvedKeyInfo<Jwk> {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val privateJwk = derPrivateKeyToJwk(pair.private.encoded)
        val publicJwk = derPublicKeyToJwk(pair.public.encoded)
        return ResolvedKeyInfo(
            key = privateJwk.copy(x = publicJwk.x, y = publicJwk.y, crv = privateJwk.crv ?: publicJwk.crv, kid = alias),
            keyVisibility = KeyVisibility.PRIVATE,
            keyType = KeyTypeMapping.EC,
            alias = alias,
            providerId = providerId,
            kid = alias,
            signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
        )
    }
}
