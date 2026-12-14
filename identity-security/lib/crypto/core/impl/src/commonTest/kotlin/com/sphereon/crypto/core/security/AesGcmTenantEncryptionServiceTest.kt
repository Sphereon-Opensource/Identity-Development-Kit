/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.core.security

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Pins the named-key path of [AesGcmTenantEncryptionService]: [TenantEncryptionService.encryptWithKey]
 * encrypts under the requested key id even when another key is active, never falls back to
 * the active key, and leaves [TenantEncryptionService.encrypt] on the active key.
 */
class AesGcmTenantEncryptionServiceTest {
    private val activeKey =
        EncryptionKeyMaterial(keyId = "federation.session.v1", keyBytes = ByteArray(32) { it.toByte() })
    private val namedKey =
        EncryptionKeyMaterial(keyId = "scim.quarantine.v1", keyBytes = ByteArray(32) { (it + 7).toByte() })

    private fun provider(vararg keys: EncryptionKeyMaterial): TenantEncryptionKeyProvider =
        object : TenantEncryptionKeyProvider {
            override suspend fun activeKey(tenantId: String): EncryptionKeyMaterial = activeKey

            override suspend fun findKey(
                tenantId: String,
                keyId: String,
            ): EncryptionKeyMaterial? = keys.firstOrNull { it.keyId == keyId }
        }

    @Test
    fun encryptWithKeyUsesTheNamedKeyNotTheActiveKey() =
        runTest {
            val svc = AesGcmTenantEncryptionService(provider(activeKey, namedKey))
            val plaintext = "payload".encodeToByteArray()

            val blob = svc.encryptWithKey("t1", "scim.quarantine.v1", plaintext, "aad".encodeToByteArray())
            assertTrue(blob.isOk, "encryptWithKey must succeed")
            assertEquals("scim.quarantine.v1", blob.value.keyId)

            val recovered = svc.decrypt("t1", blob.value, "aad".encodeToByteArray())
            assertTrue(recovered.isOk, "decrypt must succeed")
            assertContentEquals(plaintext, recovered.value)
        }

    @Test
    fun encryptWithKeyFailsClosedWhenTheNamedKeyIsMissing() =
        runTest {
            val svc = AesGcmTenantEncryptionService(provider(activeKey))
            val blob = svc.encryptWithKey("t1", "scim.quarantine.v1", "payload".encodeToByteArray())
            assertTrue(blob.isErr, "a missing named key must not fall back to the active key")
            assertTrue(blob.error.message.defaultMessage.contains("scim.quarantine.v1"))
        }

    @Test
    fun encryptStillUsesTheActiveKey() =
        runTest {
            val svc = AesGcmTenantEncryptionService(provider(activeKey, namedKey))
            val blob = svc.encrypt("t1", "payload".encodeToByteArray())
            assertTrue(blob.isOk)
            assertEquals("federation.session.v1", blob.value.keyId)
        }
}
