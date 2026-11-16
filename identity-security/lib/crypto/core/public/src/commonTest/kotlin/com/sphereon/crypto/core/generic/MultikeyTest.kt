/*
 * Copyright (c) 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */

package com.sphereon.crypto.core.generic

import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MultikeyTest {
    @Test
    fun decodesPublishedEd25519P256AndP384PublicMultikeys() {
        val ed25519 = Multikey.toPublicKey(ED25519).value
        assertEquals(JwaKeyType.OKP, ed25519.kty)
        assertEquals(JwaCurve.Ed25519, ed25519.crv)
        assertEquals("sA2Nk45_dz1RVlqtNqYj9TRPf10ZYPnPPo4SYg6igQ8", ed25519.x)

        val p256 = Multikey.toPublicKey(P256).value
        assertEquals(JwaCurve.P_256, p256.crv)
        // W3C ECDSA Cryptosuites 1.0, §5.1, Example 5. Independently decoded
        // from the published compressed SEC1 point with OpenSSL/Python cryptography.
        assertEquals("YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y", p256.x)
        assertEquals("eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk", p256.y)

        val p384 = Multikey.toPublicKey(P384).value
        assertEquals(JwaCurve.P_384, p384.crv)
        // W3C ECDSA Cryptosuites 1.0, §5.1, Example 31. Independently decoded
        // from the published compressed SEC1 point with OpenSSL/Python cryptography.
        assertEquals("7DpOQVtOGaRWhhgCn0J_pdqai8SukuAuBqrlKGswDGTe-PDqkFWGYGSiVFFUgLwT", p384.x)
        assertEquals("gBXZty19VyROqO-awMYhiWcIpZNn-d-59UyoSz8cnbEoiyMcOuDU_nNE_SUzJkcg", p384.y)
    }

    @Test
    fun publicJwkMultikeyEncodingRoundTripsForSupportedSigningCurves() {
        listOf(
            Multikey.toPublicKey(ED25519).value,
            Multikey.toPublicKey(P256).value,
            Multikey.toPublicKey(P384).value,
        ).forEach { publicKey ->
            val encoded = Multikey.fromPublicKey(publicKey)
            assertTrue(encoded.isOk)
            assertEquals(publicKey, Multikey.toPublicKey(encoded.value).value)
        }
    }

    @Test
    fun refusesWrongCodecPrefixAndTruncatedEncoding() {
        val edBytes = Multibase.decode(ED25519)
        assertTrue(Multikey.toPublicKey(Multibase.encode(byteArrayOf(0x01, 0x02) + edBytes.copyOfRange(2, edBytes.size))).isErr)
        assertTrue(Multikey.toPublicKey(Multibase.encode(edBytes.copyOf(edBytes.size - 1))).isErr)
        assertTrue(Multikey.toPublicKey("z1${ED25519.drop(1)}").isErr)
    }

    @Test
    fun refusesNonCanonicalEd25519YCoordinate() {
        val edBytes = Multibase.decode(ED25519)
        val edCodec = edBytes.copyOfRange(0, 2)
        val nonCanonicalY = edCodec + byteArrayOf(0xed.toByte()) + ByteArray(30) { 0xff.toByte() } + byteArrayOf(0x7f)
        assertTrue(Multikey.toPublicKey(Multibase.encode(nonCanonicalY)).isErr)
    }

    @Test
    fun refusesEd25519NegativeZeroEncoding() {
        // RFC 8032 §5.1.3 rejects the x=0 encoding when its sign bit is set.
        val edBytes = Multibase.decode(ED25519)
        val edCodec = edBytes.copyOfRange(0, 2)
        val negativeZero = edCodec + byteArrayOf(0x01) + ByteArray(30) + byteArrayOf(0x80.toByte())
        assertTrue(Multikey.toPublicKey(Multibase.encode(negativeZero)).isErr)
    }

    @Test
    fun refusesEd25519EncodingWithNoRecoverablePoint() {
        // RFC 8032 point recovery for y=2 has no square root for x².
        val edBytes = Multibase.decode(ED25519)
        val edCodec = edBytes.copyOfRange(0, 2)
        val noPoint = edCodec + byteArrayOf(0x02) + ByteArray(30) + byteArrayOf(0x00)
        assertTrue(Multikey.toPublicKey(Multibase.encode(noPoint)).isErr)
    }

    @Test
    fun refusesP256XCoordinateOutsideField() {
        val p256Bytes = Multibase.decode(P256)
        // Codec is the two-byte canonical varint; retain a valid SEC1 02 prefix
        // while testing x == p (outside the field), not a malformed prefix.
        val xEqualsPrime = p256Bytes.copyOf()
        val prime = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
        prime.chunked(2).forEachIndexed { index, byte -> xEqualsPrime[index + 3] = byte.toInt(16).toByte() }
        assertTrue(Multikey.toPublicKey(Multibase.encode(xEqualsPrime)).isErr)
    }

    @Test
    fun refusesP256CompressedPointWithNoCurveY() {
        val p256Bytes = Multibase.decode(P256)
        // For both named curves x=1 makes x^3 - 3x + b a quadratic
        // non-residue. The compressed prefix remains valid, but no curve y exists.
        val p256OffCurve = p256Bytes.copyOf()
        p256OffCurve.fill(0, fromIndex = 3)
        p256OffCurve[p256OffCurve.lastIndex] = 1
        assertTrue(Multikey.toPublicKey(Multibase.encode(p256OffCurve)).isErr)
    }

    @Test
    fun refusesP384CompressedPointWithNoCurveY() {
        val p384Bytes = Multibase.decode(P384)
        val p384OffCurve = p384Bytes.copyOf()
        p384OffCurve.fill(0, fromIndex = 3)
        p384OffCurve[p384OffCurve.lastIndex] = 1
        assertTrue(Multikey.toPublicKey(Multibase.encode(p384OffCurve)).isErr)
    }

    @Test
    fun refusesP384XCoordinateOutsideField() {
        val p384Bytes = Multibase.decode(P384)
        val xEqualsPrime = p384Bytes.copyOf()
        val prime = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
        prime.chunked(2).forEachIndexed { index, byte -> xEqualsPrime[index + 3] = byte.toInt(16).toByte() }
        assertTrue(Multikey.toPublicKey(Multibase.encode(xEqualsPrime)).isErr)
    }

    private companion object {
        const val ED25519 = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
        const val P256 = "zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP"
        const val P384 = "z82LkuBieyGShVBhvtE2zoiD6Kma4tJGFtkAhxR5pfkp5QPw4LutoYWhvQCnGjdVn14kujQ"
    }
}
