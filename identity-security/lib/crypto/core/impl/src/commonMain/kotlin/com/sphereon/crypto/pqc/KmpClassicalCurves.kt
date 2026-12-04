/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.pqc

import dev.whyoleg.cryptography.random.CryptographyRandom

/**
 * Pure Kotlin Multiplatform classical elliptic curve and Montgomery curve primitives used by:
 * - RFC 9180 DHKEM (`P-256`, `P-384`, `P-521`, `X25519`, `X448`)
 * - PQ/T Hybrid KEMs (`MLKEM768-P256`, `MLKEM1024-P384`, `MLKEM768-X25519`)
 * - PQ/T Composite Signatures (`ECDSA P-256`, `ECDSA P-384`, `Ed25519`)
 */
internal object KmpClassicalCurves {
    // =========================== RFC 7748: X25519 & X448 ===========================

    private val P25519 = KmpBigInt.ONE.shiftLeft(255) - KmpBigInt.fromInt(19)
    private val X25519_A24 = KmpBigInt.fromInt(121665)
    private val X25519_BASEPOINT = ByteArray(32).apply { this[0] = 9 }

    private val P448 = KmpBigInt.ONE.shiftLeft(448) - KmpBigInt.ONE.shiftLeft(224) - KmpBigInt.ONE
    private val X448_A24 = KmpBigInt.fromInt(39081)
    private val X448_BASEPOINT = ByteArray(56).apply { this[0] = 5 }

    private fun montgomeryLadder(
        k: KmpBigInt,
        u: KmpBigInt,
        bits: Int,
        p: KmpBigInt,
        a24: KmpBigInt,
    ): KmpBigInt {
        val x1 = u.mod(p)
        var x2 = KmpBigInt.ONE
        var z2 = KmpBigInt.ZERO
        var x3 = x1
        var z3 = KmpBigInt.ONE
        var swap = false

        for (t in bits - 1 downTo 0) {
            val kt = k.testBit(t)
            if (swap != kt) {
                val tx = x2
                x2 = x3
                x3 = tx
                val tz = z2
                z2 = z3
                z3 = tz
            }
            swap = kt

            val a = x2.modAdd(z2, p)
            val aa = a.modMul(a, p)
            val b = x2.modSub(z2, p)
            val bb = b.modMul(b, p)
            val e = aa.modSub(bb, p)
            val c = x3.modAdd(z3, p)
            val d = x3.modSub(z3, p)
            val da = d.modMul(a, p)
            val cb = c.modMul(b, p)
            val sumDaCb = da.modAdd(cb, p)
            val diffDaCb = da.modSub(cb, p)
            x3 = sumDaCb.modMul(sumDaCb, p)
            z3 = x1.modMul(diffDaCb.modMul(diffDaCb, p), p)
            x2 = aa.modMul(bb, p)
            z2 = e.modMul(aa.modAdd(a24.modMul(e, p), p), p)
        }
        if (swap) {
            val tx = x2
            x2 = x3
            x3 = tx
            val tz = z2
            z2 = z3
            z3 = tz
        }
        return x2.modMul(z2.modPow(p - KmpBigInt.TWO, p), p)
    }

    fun x25519ScalarMult(
        scalarBytes: ByteArray,
        uBytes: ByteArray,
    ): ByteArray {
        require(scalarBytes.size == 32) { "Expected 32-byte X25519 scalar" }
        require(uBytes.size == 32) { "Expected 32-byte X25519 u-coordinate" }
        val kBytes = scalarBytes.copyOf()
        kBytes[0] = (kBytes[0].toInt() and 248).toByte()
        kBytes[31] = (kBytes[31].toInt() and 127).toByte()
        kBytes[31] = (kBytes[31].toInt() or 64).toByte()
        val uCopy = uBytes.copyOf()
        uCopy[31] = (uCopy[31].toInt() and 127).toByte()
        val k = KmpBigInt.fromBytesLittleEndian(kBytes)
        val u = KmpBigInt.fromBytesLittleEndian(uCopy)
        return montgomeryLadder(k, u, 255, P25519, X25519_A24).toFixedBytesLittleEndian(32)
    }

    fun x25519PublicFromPrivate(privateKeyBytes: ByteArray): ByteArray =
        x25519ScalarMult(privateKeyBytes, X25519_BASEPOINT)

    fun x25519Agreement(
        privateKeyBytes: ByteArray,
        peerPublicBytes: ByteArray,
    ): ByteArray {
        val secret = x25519ScalarMult(privateKeyBytes, peerPublicBytes)
        requireNonZeroConstantTime(secret, "X25519")
        return secret
    }

    fun x448ScalarMult(
        scalarBytes: ByteArray,
        uBytes: ByteArray,
    ): ByteArray {
        require(scalarBytes.size == 56) { "Expected 56-byte X448 scalar" }
        require(uBytes.size == 56) { "Expected 56-byte X448 u-coordinate" }
        val kBytes = scalarBytes.copyOf()
        kBytes[0] = (kBytes[0].toInt() and 252).toByte()
        kBytes[55] = (kBytes[55].toInt() or 128).toByte()
        val k = KmpBigInt.fromBytesLittleEndian(kBytes)
        val u = KmpBigInt.fromBytesLittleEndian(uBytes)
        return montgomeryLadder(k, u, 448, P448, X448_A24).toFixedBytesLittleEndian(56)
    }

    fun x448PublicFromPrivate(privateKeyBytes: ByteArray): ByteArray =
        x448ScalarMult(privateKeyBytes, X448_BASEPOINT)

    fun x448Agreement(
        privateKeyBytes: ByteArray,
        peerPublicBytes: ByteArray,
    ): ByteArray {
        val secret = x448ScalarMult(privateKeyBytes, peerPublicBytes)
        requireNonZeroConstantTime(secret, "X448")
        return secret
    }

    private fun requireNonZeroConstantTime(
        secret: ByteArray,
        name: String,
    ) {
        var acc = 0
        for (b in secret) acc = acc or (b.toInt() and 0xFF)
        require(acc != 0) { "Non-contributory $name shared secret (all-zero output)" }
    }

    // =========================== RFC 8032: Ed25519 ===========================

    private val ED25519_L =
        KmpBigInt.ONE.shiftLeft(252) + KmpBigInt.fromHex("14def9dea2f79cd65812631a5cf5d3ed")
    private val ED25519_D =
        KmpBigInt.fromHex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3")
    private val ED25519_SQRT_M1 =
        KmpBigInt.fromHex("2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0")
    private val ED25519_BY =
        KmpBigInt.fromInt(4).modMul(KmpBigInt.fromInt(5).modInversePrime(P25519), P25519)
    private val ED25519_BX =
        KmpBigInt.fromHex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")

    private data class ExtPoint(
        val x: KmpBigInt,
        val y: KmpBigInt,
        val z: KmpBigInt,
        val t: KmpBigInt,
    )

    private val ED_NEUTRAL = ExtPoint(KmpBigInt.ZERO, KmpBigInt.ONE, KmpBigInt.ONE, KmpBigInt.ZERO)
    private val ED_BASE = ExtPoint(ED25519_BX, ED25519_BY, KmpBigInt.ONE, ED25519_BX.modMul(ED25519_BY, P25519))

    private fun edAdd(
        p1: ExtPoint,
        p2: ExtPoint,
    ): ExtPoint {
        val p = P25519
        val a = p1.y.modSub(p1.x, p).modMul(p2.y.modSub(p2.x, p), p)
        val b = p1.y.modAdd(p1.x, p).modMul(p2.y.modAdd(p2.x, p), p)
        val c = KmpBigInt.TWO.modMul(p1.t, p).modMul(p2.t, p).modMul(ED25519_D, p)
        val d = KmpBigInt.TWO.modMul(p1.z, p).modMul(p2.z, p)
        val e = b.modSub(a, p)
        val f = d.modSub(c, p)
        val g = d.modAdd(c, p)
        val h = b.modAdd(a, p)
        return ExtPoint(
            x = e.modMul(f, p),
            y = g.modMul(h, p),
            z = f.modMul(g, p),
            t = e.modMul(h, p),
        )
    }

    private fun edScalarMul(
        point: ExtPoint,
        scalar: KmpBigInt,
    ): ExtPoint {
        var result = ED_NEUTRAL
        var addend = point
        val bits = scalar.bitLength
        for (i in 0 until bits) {
            if (scalar.testBit(i)) {
                result = edAdd(result, addend)
            }
            addend = edAdd(addend, addend)
        }
        return result
    }

    private fun edEncode(point: ExtPoint): ByteArray {
        val p = P25519
        val zInv = point.z.modInversePrime(p)
        val x = point.x.modMul(zInv, p)
        val y = point.y.modMul(zInv, p)
        val bytes = y.toFixedBytesLittleEndian(32)
        if (x.testBit(0)) {
            bytes[31] = (bytes[31].toInt() or 0x80).toByte()
        }
        return bytes
    }

    private fun edDecode(bytes: ByteArray): ExtPoint? {
        if (bytes.size != 32) return null
        val p = P25519
        val xSign = (bytes[31].toInt() ushr 7) and 1
        val yBytes = bytes.copyOf()
        yBytes[31] = (yBytes[31].toInt() and 0x7F).toByte()
        val y = KmpBigInt.fromBytesLittleEndian(yBytes)
        if (y >= p) return null
        val y2 = y.modMul(y, p)
        val u = y2.modSub(KmpBigInt.ONE, p)
        val v = ED25519_D.modMul(y2, p).modAdd(KmpBigInt.ONE, p)
        val v3 = v.modMul(v, p).modMul(v, p)
        val v7 = v3.modMul(v3, p).modMul(v, p)
        val exp = (p - KmpBigInt.fromInt(5)).shiftRight(3)
        var x = u.modMul(v3, p).modMul(u.modMul(v7, p).modPow(exp, p), p)
        val vx2 = v.modMul(x.modMul(x, p), p)
        if (vx2 != u) {
            if (vx2 == p.modSub(u, p)) {
                x = x.modMul(ED25519_SQRT_M1, p)
            } else {
                return null
            }
        }
        if (x.isZero && xSign == 1) return null
        if ((if (x.testBit(0)) 1 else 0) != xSign) {
            x = p.modSub(x, p)
        }
        return ExtPoint(x, y, KmpBigInt.ONE, x.modMul(y, p))
    }

    private fun edExpandSeed(seed: ByteArray): Pair<KmpBigInt, ByteArray> {
        require(seed.size == 32) { "Expected 32-byte Ed25519 seed" }
        val h = KmpHashesAndAeads.sha512(seed)
        val aBytes = h.copyOfRange(0, 32)
        aBytes[0] = (aBytes[0].toInt() and 248).toByte()
        aBytes[31] = (aBytes[31].toInt() and 127).toByte()
        aBytes[31] = (aBytes[31].toInt() or 64).toByte()
        val a = KmpBigInt.fromBytesLittleEndian(aBytes)
        val prefix = h.copyOfRange(32, 64)
        return a to prefix
    }

    fun ed25519PublicFromPrivate(seed: ByteArray): ByteArray {
        val (a, _) = edExpandSeed(seed)
        return edEncode(edScalarMul(ED_BASE, a))
    }

    fun ed25519Sign(
        seed: ByteArray,
        message: ByteArray,
    ): ByteArray {
        val (a, prefix) = edExpandSeed(seed)
        val pubBytes = edEncode(edScalarMul(ED_BASE, a))
        val r = KmpBigInt.fromBytesLittleEndian(KmpHashesAndAeads.sha512(prefix, message)).mod(ED25519_L)
        val rBytes = edEncode(edScalarMul(ED_BASE, r))
        val k = KmpBigInt.fromBytesLittleEndian(KmpHashesAndAeads.sha512(rBytes, pubBytes, message)).mod(ED25519_L)
        val s = r.modAdd(k.modMul(a, ED25519_L), ED25519_L)
        return rBytes + s.toFixedBytesLittleEndian(32)
    }

    private val ED25519_IDENTITY_BYTES =
        ByteArray(32).apply { this[0] = 0x01 }

    private fun edDouble3(pt: ExtPoint): ExtPoint {
        val p2 = edAdd(pt, pt)
        val p4 = edAdd(p2, p2)
        return edAdd(p4, p4)
    }

    fun ed25519Verify(
        publicKeyBytes: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKeyBytes.size != 32 || signature.size != 64) return false
        val aPoint = edDecode(publicKeyBytes) ?: return false
        // Reject all 8 small-order torsion public keys (e.g. identity (0, 1) which allows universal forgery)
        if (edEncode(edDouble3(aPoint)).contentEquals(ED25519_IDENTITY_BYTES)) return false
        val rBytes = signature.copyOfRange(0, 32)
        val rPoint = edDecode(rBytes) ?: return false
        val s = KmpBigInt.fromBytesLittleEndian(signature.copyOfRange(32, 64))
        if (s >= ED25519_L) return false
        val k = KmpBigInt.fromBytesLittleEndian(KmpHashesAndAeads.sha512(rBytes, publicKeyBytes, message)).mod(ED25519_L)
        // RFC 8032 §5.1.7 / FIPS 186-5 cofactored verification: [8][S]B == [8](R + [k]A) (matches BouncyCastle JVM)
        val lhs = edDouble3(edScalarMul(ED_BASE, s))
        val rhs = edDouble3(edAdd(rPoint, edScalarMul(aPoint, k)))
        return edEncode(lhs).contentEquals(edEncode(rhs))
    }

    // =========================== NIST Short Weierstrass Curves (P-256 / P-384 / P-521) ===========================

    data class WeierstrassCurve(
        val name: String,
        val coordSize: Int,
        val p: KmpBigInt,
        val b: KmpBigInt,
        val n: KmpBigInt,
        val gx: KmpBigInt,
        val gy: KmpBigInt,
    ) {
        val a: KmpBigInt = p - KmpBigInt.THREE
        val generator: AffinePoint = AffinePoint(gx, gy)
    }

    data class AffinePoint(
        val x: KmpBigInt,
        val y: KmpBigInt,
    )

    private data class JacobianPoint(
        val x: KmpBigInt,
        val y: KmpBigInt,
        val z: KmpBigInt,
    ) {
        val isInfinity: Boolean get() = z.isZero
    }

    private val JACOBIAN_INF = JacobianPoint(KmpBigInt.ZERO, KmpBigInt.ONE, KmpBigInt.ZERO)

    val P256: WeierstrassCurve =
        WeierstrassCurve(
            name = "P-256",
            coordSize = 32,
            p = KmpBigInt.fromHex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
            b = KmpBigInt.fromHex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
            n = KmpBigInt.fromHex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
            gx = KmpBigInt.fromHex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            gy = KmpBigInt.fromHex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        )

    val P384: WeierstrassCurve =
        WeierstrassCurve(
            name = "P-384",
            coordSize = 48,
            p = KmpBigInt.fromHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"),
            b = KmpBigInt.fromHex("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
            n = KmpBigInt.fromHex("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
            gx = KmpBigInt.fromHex("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
            gy = KmpBigInt.fromHex("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
        )

    val P521: WeierstrassCurve =
        WeierstrassCurve(
            name = "P-521",
            coordSize = 66,
            p = KmpBigInt.fromHex("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            b = KmpBigInt.fromHex("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00"),
            n = KmpBigInt.fromHex("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"),
            gx = KmpBigInt.fromHex("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"),
            gy = KmpBigInt.fromHex("011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"),
        )

    private fun jacobianDouble(
        curve: WeierstrassCurve,
        pt: JacobianPoint,
    ): JacobianPoint {
        if (pt.isInfinity || pt.y.isZero) return JACOBIAN_INF
        val p = curve.p
        // a = -3 optimization
        val z2 = pt.z.modMul(pt.z, p)
        val m = KmpBigInt.THREE.modMul(pt.x.modSub(z2, p).modMul(pt.x.modAdd(z2, p), p), p)
        val y2 = pt.y.modMul(pt.y, p)
        val four = KmpBigInt.fromInt(4)
        val eight = KmpBigInt.fromInt(8)
        val s = four.modMul(pt.x, p).modMul(y2, p)
        val x3 = m.modMul(m, p).modSub(KmpBigInt.TWO.modMul(s, p), p)
        val y3 = m.modMul(s.modSub(x3, p), p).modSub(eight.modMul(y2.modMul(y2, p), p), p)
        val z3 = KmpBigInt.TWO.modMul(pt.y, p).modMul(pt.z, p)
        return JacobianPoint(x3, y3, z3)
    }

    private fun jacobianAdd(
        curve: WeierstrassCurve,
        p1: JacobianPoint,
        p2: JacobianPoint,
    ): JacobianPoint {
        if (p1.isInfinity) return p2
        if (p2.isInfinity) return p1
        val p = curve.p
        val z1z1 = p1.z.modMul(p1.z, p)
        val z2z2 = p2.z.modMul(p2.z, p)
        val u1 = p1.x.modMul(z2z2, p)
        val u2 = p2.x.modMul(z1z1, p)
        val s1 = p1.y.modMul(p2.z, p).modMul(z2z2, p)
        val s2 = p2.y.modMul(p1.z, p).modMul(z1z1, p)
        if (u1 == u2) {
            return if (s1 == s2) jacobianDouble(curve, p1) else JACOBIAN_INF
        }
        val h = u2.modSub(u1, p)
        val h2 = h.modMul(h, p)
        val h3 = h.modMul(h2, p)
        val r = s2.modSub(s1, p)
        val v = u1.modMul(h2, p)
        val x3 = r.modMul(r, p).modSub(h3, p).modSub(KmpBigInt.TWO.modMul(v, p), p)
        val y3 = r.modMul(v.modSub(x3, p), p).modSub(s1.modMul(h3, p), p)
        val z3 = p1.z.modMul(p2.z, p).modMul(h, p)
        return JacobianPoint(x3, y3, z3)
    }

    private fun jacobianToAffine(
        curve: WeierstrassCurve,
        pt: JacobianPoint,
    ): AffinePoint? {
        if (pt.isInfinity) return null
        val p = curve.p
        val zInv = pt.z.modInversePrime(p)
        val zInv2 = zInv.modMul(zInv, p)
        val zInv3 = zInv2.modMul(zInv, p)
        return AffinePoint(pt.x.modMul(zInv2, p), pt.y.modMul(zInv3, p))
    }

    fun ecScalarMul(
        curve: WeierstrassCurve,
        point: AffinePoint,
        scalar: KmpBigInt,
    ): AffinePoint? {
        val k = scalar.mod(curve.n)
        if (k.isZero) return null
        var acc = JACOBIAN_INF
        var addend = JacobianPoint(point.x, point.y, KmpBigInt.ONE)
        val bits = k.bitLength
        for (i in 0 until bits) {
            if (k.testBit(i)) {
                acc = jacobianAdd(curve, acc, addend)
            }
            addend = jacobianDouble(curve, addend)
        }
        return jacobianToAffine(curve, acc)
    }

    fun encodeUncompressedPoint(
        curve: WeierstrassCurve,
        point: AffinePoint,
    ): ByteArray {
        val out = ByteArray(1 + 2 * curve.coordSize)
        out[0] = 0x04
        point.x.toFixedBytesBigEndian(curve.coordSize).copyInto(out, 1)
        point.y.toFixedBytesBigEndian(curve.coordSize).copyInto(out, 1 + curve.coordSize)
        return out
    }

    fun decodeAndValidatePoint(
        curve: WeierstrassCurve,
        encoded: ByteArray,
    ): AffinePoint {
        val expectedLen = 1 + 2 * curve.coordSize
        require(encoded.size == expectedLen && encoded[0] == 0x04.toByte()) {
            "Expected $expectedLen-byte uncompressed X9.62 point for ${curve.name}, got ${encoded.size}"
        }
        val x = KmpBigInt.fromBytesBigEndian(encoded.copyOfRange(1, 1 + curve.coordSize))
        val y = KmpBigInt.fromBytesBigEndian(encoded.copyOfRange(1 + curve.coordSize, expectedLen))
        val p = curve.p
        require(x < p && y < p) { "EC point coordinates out of field range for ${curve.name}" }
        val lhs = y.modMul(y, p)
        val x3 = x.modMul(x, p).modMul(x, p)
        val rhs = x3.modAdd(curve.a.modMul(x, p), p).modAdd(curve.b, p)
        require(lhs == rhs) { "EC point is not on curve ${curve.name}" }
        return AffinePoint(x, y)
    }

    fun ecPublicFromPrivate(
        curve: WeierstrassCurve,
        privateScalarBytes: ByteArray,
    ): ByteArray {
        val d = KmpBigInt.fromBytesBigEndian(privateScalarBytes)
        require(!d.isZero && d < curve.n) { "EC private scalar out of range for ${curve.name}" }
        val pt = requireNotNull(ecScalarMul(curve, curve.generator, d)) { "EC point at infinity" }
        return encodeUncompressedPoint(curve, pt)
    }

    fun ecdhAgreement(
        curve: WeierstrassCurve,
        privateScalarBytes: ByteArray,
        peerPublicBytes: ByteArray,
    ): ByteArray {
        val d = KmpBigInt.fromBytesBigEndian(privateScalarBytes)
        require(!d.isZero && d < curve.n) { "EC private scalar out of range for ${curve.name}" }
        val peer = decodeAndValidatePoint(curve, peerPublicBytes)
        val shared = requireNotNull(ecScalarMul(curve, peer, d)) { "ECDH shared point at infinity" }
        return shared.x.toFixedBytesBigEndian(curve.coordSize)
    }

    fun generateRandomEcScalar(curve: WeierstrassCurve): ByteArray {
        val mask = if (curve === P521) 0x01 else 0xFF
        while (true) {
            val candidate = CryptographyRandom.nextBytes(curve.coordSize)
            candidate[0] = (candidate[0].toInt() and mask).toByte()
            val d = KmpBigInt.fromBytesBigEndian(candidate)
            if (!d.isZero && d < curve.n) {
                return candidate
            }
        }
    }

    /**
     * Deterministic RFC 6979 ECDSA signing over a pre-hashed digest [hash], returning `(rBytes, sBytes)`
     * each fixed-width `curve.coordSize` big-endian.
     */
    // RFC 6979 §2.3.2 / FIPS 186-5 bits2int: take leftmost qlen bits when blen > qlen
    private fun bits2int(
        curve: WeierstrassCurve,
        bytes: ByteArray,
    ): KmpBigInt {
        val qlen = curve.n.bitLength
        val blen = bytes.size * 8
        val v = KmpBigInt.fromBytesBigEndian(bytes)
        return if (blen > qlen) v.shiftRight(blen - qlen) else v
    }

    fun ecdsaSignHashDeterministic(
        curve: WeierstrassCurve,
        privateScalarBytes: ByteArray,
        hash: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val d = KmpBigInt.fromBytesBigEndian(privateScalarBytes)
        require(!d.isZero && d < curve.n) { "EC private scalar out of range for ${curve.name}" }
        val z = bits2int(curve, hash).mod(curve.n)
        val hmacFn: (ByteArray, ByteArray) -> ByteArray =
            when {
                curve === P256 -> KmpHashesAndAeads::hmacSha256
                curve === P384 -> KmpHashesAndAeads::hmacSha384
                else -> KmpHashesAndAeads::hmacSha512
            }
        val hLen =
            when {
                curve === P256 -> 32
                curve === P384 -> 48
                else -> 64
            }
        val xOctets = d.toFixedBytesBigEndian(curve.coordSize)
        val h1Octets = z.toFixedBytesBigEndian(curve.coordSize)

        var v = ByteArray(hLen) { 0x01 }
        var kMac = ByteArray(hLen) { 0x00 }
        kMac = hmacFn(kMac, KmpHashesAndAeads.concat(v, byteArrayOf(0x00), xOctets, h1Octets))
        v = hmacFn(kMac, v)
        kMac = hmacFn(kMac, KmpHashesAndAeads.concat(v, byteArrayOf(0x01), xOctets, h1Octets))
        v = hmacFn(kMac, v)

        while (true) {
            val tBuf = ByteArray(curve.coordSize)
            var filled = 0
            while (filled < curve.coordSize) {
                v = hmacFn(kMac, v)
                val take = minOf(hLen, curve.coordSize - filled)
                v.copyInto(tBuf, filled, 0, take)
                filled += take
            }
            val k = bits2int(curve, tBuf)
            if (!k.isZero && k < curve.n) {
                val rPoint = ecScalarMul(curve, curve.generator, k)
                if (rPoint != null) {
                    val r = rPoint.x.mod(curve.n)
                    if (!r.isZero) {
                        val kInv = k.modInversePrime(curve.n)
                        val s = kInv.modMul(z.modAdd(r.modMul(d, curve.n), curve.n), curve.n)
                        if (!s.isZero) {
                            return r.toFixedBytesBigEndian(curve.coordSize) to s.toFixedBytesBigEndian(curve.coordSize)
                        }
                    }
                }
            }
            kMac = hmacFn(kMac, KmpHashesAndAeads.concat(v, byteArrayOf(0x00)))
            v = hmacFn(kMac, v)
        }
    }

    fun ecdsaVerifyHash(
        curve: WeierstrassCurve,
        publicKeyBytes: ByteArray,
        hash: ByteArray,
        rBytes: ByteArray,
        sBytes: ByteArray,
    ): Boolean {
        val pub = runCatching { decodeAndValidatePoint(curve, publicKeyBytes) }.getOrNull() ?: return false
        val r = KmpBigInt.fromBytesBigEndian(rBytes)
        val s = KmpBigInt.fromBytesBigEndian(sBytes)
        if (r.isZero || r >= curve.n || s.isZero || s >= curve.n) return false
        val z = bits2int(curve, hash).mod(curve.n)
        val w = s.modInversePrime(curve.n)
        val u1 = z.modMul(w, curve.n)
        val u2 = r.modMul(w, curve.n)
        val p1 = ecScalarMul(curve, curve.generator, u1)
        val p2 = ecScalarMul(curve, pub, u2)
        val sum =
            when {
                p1 == null && p2 == null -> return false
                p1 == null -> p2!!
                p2 == null -> p1
                else ->
                    jacobianToAffine(
                        curve,
                        jacobianAdd(
                            curve,
                            JacobianPoint(p1.x, p1.y, KmpBigInt.ONE),
                            JacobianPoint(p2.x, p2.y, KmpBigInt.ONE),
                        ),
                    ) ?: return false
            }
        return sum.x.mod(curve.n) == r
    }
}
