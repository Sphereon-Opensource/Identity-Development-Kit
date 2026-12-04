/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.core.generic

import kotlinx.serialization.builtins.SetSerializer
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * Every signature algorithm the serializer writes must read back. A KMS provider reports raw RSA
 * (`RSA_RAW`) among its signing capabilities, and a receiver that cannot decode it rejects the whole
 * capability set.
 */
class SignatureAlgorithmSerializationTest {
    private val serializer = SetSerializer(SignatureAlgorithm.serializer())

    @Test
    fun storedKeyTypeNamesRemainCompatible() {
        val names = listOf("OKP", "EC", "RSA", "Symmetric", "AKP")
        assertEquals(names, KeyTypeMapping.asList.map { it.serialName })
        for ((keyType, name) in KeyTypeMapping.asList.zip(names)) {
            assertEquals(keyType, KeyTypeMapping.fromValue(name.lowercase()))
            assertEquals("\"$name\"", Json.encodeToString(KeyTypeMapping.serializer(), keyType))
            assertEquals(keyType, Json.decodeFromString(KeyTypeMapping.serializer(), "\"$name\""))
        }
        assertEquals(null, KeyTypeMapping.fromValue(null))
        assertEquals(null, KeyTypeMapping.fromValue("oct"))
    }

    @Test
    fun everyDefinedAlgorithmRoundTrips() {
        assertEquals(
            listOf(
                "ED25519", "ED448", "ES256K", "ECDSA_SHA256", "ECDSA_SHA384", "ECDSA_SHA512",
                "HMAC_SHA256", "HMAC_SHA384", "HMAC_SHA512", "RSA_SHA256", "RSA_SHA384", "RSA_SHA512",
                "RSA_SSA_PSS_SHA256_MGF1", "RSA_SSA_PSS_SHA384_MGF1", "RSA_SSA_PSS_SHA512_MGF1",
                "ML_DSA_44", "ML_DSA_65", "ML_DSA_87",
                "RSA_RAW", "RSA_SSA_PSS_RAW_MGF1", "ECKA_DH_SHA256",
                "SLH_DSA_SHA2_128S", "SLH_DSA_SHA2_128F", "SLH_DSA_SHA2_192S",
                "SLH_DSA_SHA2_192F", "SLH_DSA_SHA2_256S", "SLH_DSA_SHA2_256F",
                "SLH_DSA_SHAKE_128S", "SLH_DSA_SHAKE_128F", "SLH_DSA_SHAKE_192S",
                "SLH_DSA_SHAKE_192F", "SLH_DSA_SHAKE_256S", "SLH_DSA_SHAKE_256F",
            ),
            SignatureAlgorithm.serialized.map { it.serialName },
        )
        for (algorithm in SignatureAlgorithm.serialized) {
            val encoded = Json.encodeToString(SignatureAlgorithm.serializer(), algorithm)
            assertEquals("\"${algorithm.serialName}\"", encoded)
            assertEquals(algorithm, Json.decodeFromString(SignatureAlgorithm.serializer(), encoded), encoded)
        }
    }

    @Test
    fun providerCapabilitySetWithRawRsaReadsBack() {
        val capabilities = setOf(SignatureAlgorithm.RSA_SHA256, SignatureAlgorithm.RSA_RAW, SignatureAlgorithm.RSA_SSA_PSS_RAW_MGF1)
        val encoded = Json.encodeToString(serializer, capabilities)

        assertEquals("""["RSA_SHA256","RSA_RAW","RSA_SSA_PSS_RAW_MGF1"]""", encoded)
        assertEquals(capabilities, Json.decodeFromString(serializer, encoded))
    }

    @Test
    fun jwaLookupKeepsItsMappedAlgorithmsOnly() {
        assertEquals(null, SignatureAlgorithm.fromValue("RSA_RAW"))
        assertEquals(SignatureAlgorithm.ECDSA_SHA256, SignatureAlgorithm.fromValue("ECDSA_SHA256"))
    }
}
