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

import com.sphereon.crypto.core.generic.SignatureAlgorithm
import dev.whyoleg.cryptography.random.CryptographyRandom

/**
 * Pure Kotlin Multiplatform FIPS 204 ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) implementation.
 *
 * Supports:
 * - FIPS 204 `ML-DSA.KeyGen`, `ML-DSA.Sign` (pure mode with arbitrary `ctx` 0..255 bytes, deterministic or hedged),
 *   and `ML-DSA.Verify`
 * - Compact 32-byte seed, expanded FIPS 204 `sk`, and RFC 9881 PKCS#8 DER private keys
 * - Zero JVM/BouncyCastle dependencies (runs identically on JS, WasmJs, iOS, LinuxX64, and JVM)
 */
object PureKotlinMlDsa {
    private const val Q = 8380417
    private const val N = 256
    private const val D = 13
    private const val INV_N = 8347681 // 256^-1 mod 8380417
    private const val SEED_BYTES = 32

    data class MlDsaParams(
        val algorithm: SignatureAlgorithm,
        val k: Int,
        val l: Int,
        val eta: Int,
        val tau: Int,
        val beta: Int,
        val gamma1: Int,
        val gamma1Bits: Int,
        val gamma2: Int,
        val omega: Int,
        val cTildeBytes: Int,
        val oidBytes: ByteArray,
    ) {
        val pkSize: Int get() = 32 + 320 * k
        val skSize: Int
            get() {
                val etaBits = if (eta == 2) 3 else 4
                return 32 + 32 + 64 + (l + k) * 32 * etaBits + k * 416
            }
        val sigSize: Int get() = cTildeBytes + l * 32 * gamma1Bits + omega + k
    }

    internal val ML_DSA_44 =
        MlDsaParams(
            algorithm = SignatureAlgorithm.ML_DSA_44,
            k = 4,
            l = 4,
            eta = 2,
            tau = 39,
            beta = 78,
            gamma1 = 1 shl 17,
            gamma1Bits = 18,
            gamma2 = (Q - 1) / 88,
            omega = 80,
            cTildeBytes = 32,
            oidBytes = byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11),
        )

    internal val ML_DSA_65 =
        MlDsaParams(
            algorithm = SignatureAlgorithm.ML_DSA_65,
            k = 6,
            l = 5,
            eta = 4,
            tau = 49,
            beta = 196,
            gamma1 = 1 shl 19,
            gamma1Bits = 20,
            gamma2 = (Q - 1) / 32,
            omega = 55,
            cTildeBytes = 48,
            oidBytes = byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12),
        )

    internal val ML_DSA_87 =
        MlDsaParams(
            algorithm = SignatureAlgorithm.ML_DSA_87,
            k = 8,
            l = 7,
            eta = 2,
            tau = 60,
            beta = 120,
            gamma1 = 1 shl 19,
            gamma1Bits = 20,
            gamma2 = (Q - 1) / 32,
            omega = 75,
            cTildeBytes = 64,
            oidBytes = byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13),
        )

    fun paramsOrNull(algorithm: SignatureAlgorithm): MlDsaParams? =
        when (algorithm) {
            SignatureAlgorithm.ML_DSA_44 -> ML_DSA_44
            SignatureAlgorithm.ML_DSA_65 -> ML_DSA_65
            SignatureAlgorithm.ML_DSA_87 -> ML_DSA_87
            else -> null
        }

    // FIPS 204 Appendix B: zetas[m] = 1753^(BitRev8(m)) mod q
    private val ZETAS: IntArray =
        IntArray(256) { m -> modPowLong(1753L, bitRev8(m), Q.toLong()).toInt() }

    private fun bitRev8(x: Int): Int {
        var v = x
        var r = 0
        for (i in 0 until 8) {
            r = (r shl 1) or (v and 1)
            v = v ushr 1
        }
        return r
    }

    private fun modPowLong(
        base: Long,
        exp: Int,
        mod: Long,
    ): Long {
        var res = 1L
        var b = base % mod
        var e = exp
        while (e > 0) {
            if ((e and 1) != 0) res = (res * b) % mod
            b = (b * b) % mod
            e = e ushr 1
        }
        return res
    }

    private fun modQ(x: Long): Int {
        val r = (x % Q).toInt()
        return if (r < 0) r + Q else r
    }

    private fun modQ(x: Int): Int {
        val r = x % Q
        return if (r < 0) r + Q else r
    }

    private fun centeredModQ(x: Int): Int {
        val r = modQ(x)
        return if (r > Q / 2) r - Q else r
    }

    // FIPS 204 Algorithm 41: NTT
    private fun ntt(input: IntArray): IntArray {
        val w = IntArray(N) { modQ(input[it]) }
        var m = 0
        var len = 128
        while (len >= 1) {
            var start = 0
            while (start < N) {
                m++
                val z = ZETAS[m].toLong()
                for (j in start until start + len) {
                    val t = ((z * w[j + len]) % Q).toInt()
                    w[j + len] = modQ(w[j] - t)
                    w[j] = modQ(w[j] + t)
                }
                start += 2 * len
            }
            len = len ushr 1
        }
        return w
    }

    // FIPS 204 Algorithm 42: NTT^-1
    private fun invNtt(input: IntArray): IntArray {
        val w = IntArray(N) { modQ(input[it]) }
        var m = 256
        var len = 1
        while (len < N) {
            var start = 0
            while (start < N) {
                m--
                val z = modQ(-ZETAS[m]).toLong()
                for (j in start until start + len) {
                    val t = w[j]
                    w[j] = modQ(t + w[j + len])
                    w[j + len] = ((z * modQ(t - w[j + len])) % Q).toInt()
                }
                start += 2 * len
            }
            len = len shl 1
        }
        for (j in 0 until N) {
            w[j] = ((w[j].toLong() * INV_N) % Q).toInt()
        }
        return w
    }

    private fun polyPointwiseMul(
        a: IntArray,
        b: IntArray,
    ): IntArray = IntArray(N) { ((a[it].toLong() * b[it].toLong()) % Q).toInt() }

    private fun polyAdd(
        a: IntArray,
        b: IntArray,
    ): IntArray = IntArray(N) { modQ(a[it] + b[it]) }

    private fun polySub(
        a: IntArray,
        b: IntArray,
    ): IntArray = IntArray(N) { modQ(a[it] - b[it]) }

    // FIPS 204 Algorithm 35: Power2Round
    private fun power2Round(r: Int): Pair<Int, Int> {
        val rPlus = modQ(r)
        var r0 = rPlus and ((1 shl D) - 1)
        if (r0 > (1 shl (D - 1))) {
            r0 -= (1 shl D)
        }
        val r1 = (rPlus - r0) ushr D
        return r1 to r0
    }

    // FIPS 204 Algorithm 36: Decompose
    private fun decompose(
        r: Int,
        gamma2: Int,
    ): Pair<Int, Int> {
        val rPlus = modQ(r)
        val twoG2 = 2 * gamma2
        var r0 = rPlus % twoG2
        if (r0 > gamma2) {
            r0 -= twoG2
        }
        return if (rPlus - r0 == Q - 1) {
            0 to (r0 - 1)
        } else {
            ((rPlus - r0) / twoG2) to r0
        }
    }

    private fun highBits(
        r: Int,
        gamma2: Int,
    ): Int = decompose(r, gamma2).first

    private fun lowBits(
        r: Int,
        gamma2: Int,
    ): Int = decompose(r, gamma2).second

    // FIPS 204 Algorithm 39: MakeHint
    private fun makeHint(
        z: Int,
        r: Int,
        gamma2: Int,
    ): Int {
        val r1 = highBits(r, gamma2)
        val v1 = highBits(modQ(r + z), gamma2)
        return if (r1 != v1) 1 else 0
    }

    // FIPS 204 Algorithm 40: UseHint
    private fun useHint(
        h: Int,
        r: Int,
        gamma2: Int,
    ): Int {
        val m = (Q - 1) / (2 * gamma2)
        val (r1, r0) = decompose(r, gamma2)
        if (h == 1) {
            return if (r0 > 0) (r1 + 1) % m else (r1 - 1 + m) % m
        }
        return r1
    }

    // Bit packing helpers (FIPS 204 Algorithms 16–19)
    private fun simpleBitPack(
        w: IntArray,
        bitsPerCoeff: Int,
    ): ByteArray {
        val out = ByteArray(32 * bitsPerCoeff)
        var bitPos = 0
        for (i in 0 until N) {
            var v = w[i]
            for (b in 0 until bitsPerCoeff) {
                if ((v and 1) != 0) {
                    out[bitPos ushr 3] = (out[bitPos ushr 3].toInt() or (1 shl (bitPos and 7))).toByte()
                }
                v = v ushr 1
                bitPos++
            }
        }
        return out
    }

    private fun simpleBitUnpack(
        bytes: ByteArray,
        offset: Int,
        bitsPerCoeff: Int,
    ): IntArray {
        val w = IntArray(N)
        var bitPos = 0
        for (i in 0 until N) {
            var v = 0
            for (b in 0 until bitsPerCoeff) {
                val byteVal = bytes[offset + (bitPos ushr 3)].toInt() and 0xFF
                v = v or (((byteVal ushr (bitPos and 7)) and 1) shl b)
                bitPos++
            }
            w[i] = v
        }
        return w
    }

    private fun bitPack(
        w: IntArray,
        bBound: Int,
        bitsPerCoeff: Int,
    ): ByteArray {
        val shifted = IntArray(N) { bBound - w[it] }
        return simpleBitPack(shifted, bitsPerCoeff)
    }

    private fun bitUnpack(
        bytes: ByteArray,
        offset: Int,
        bBound: Int,
        bitsPerCoeff: Int,
    ): IntArray {
        val raw = simpleBitUnpack(bytes, offset, bitsPerCoeff)
        return IntArray(N) { bBound - raw[it] }
    }

    // FIPS 204 Algorithm 20 & 21: HintBitPack / HintBitUnpack
    private fun hintBitPack(
        h: Array<IntArray>,
        omega: Int,
        k: Int,
    ): ByteArray {
        val y = ByteArray(omega + k)
        var index = 0
        for (i in 0 until k) {
            for (j in 0 until N) {
                if (h[i][j] != 0) {
                    y[index++] = j.toByte()
                }
            }
            y[omega + i] = index.toByte()
        }
        return y
    }

    private fun hintBitUnpack(
        y: ByteArray,
        offset: Int,
        omega: Int,
        k: Int,
    ): Array<IntArray>? {
        val h = Array(k) { IntArray(N) }
        var index = 0
        for (i in 0 until k) {
            val end = y[offset + omega + i].toInt() and 0xFF
            if (end < index || end > omega) return null
            val first = index
            while (index < end) {
                val pos = y[offset + index].toInt() and 0xFF
                if (index > first) {
                    val prev = y[offset + index - 1].toInt() and 0xFF
                    if (pos <= prev) return null
                }
                h[i][pos] = 1
                index++
            }
        }
        for (i in index until omega) {
            if (y[offset + i] != 0.toByte()) return null
        }
        return h
    }

    // FIPS 204 Algorithm 32: ExpandA
    private fun expandA(
        params: MlDsaParams,
        rho: ByteArray,
    ): Array<Array<IntArray>> =
        Array(params.k) { r ->
            Array(params.l) { s ->
                val xof = KmpHashesAndAeads.shake128Xof()
                xof.update(rho)
                xof.updateByte(s.toByte())
                xof.updateByte(r.toByte())
                val aHat = IntArray(N)
                val buf = ByteArray(3)
                var j = 0
                while (j < N) {
                    xof.squeeze(buf, 0, 3)
                    val z =
                        (buf[0].toInt() and 0xFF) or
                            ((buf[1].toInt() and 0xFF) shl 8) or
                            (((buf[2].toInt() and 0x7F) shl 16))
                    if (z < Q) {
                        aHat[j++] = z
                    }
                }
                aHat
            }
        }

    // FIPS 204 Algorithm 33: ExpandS
    private fun expandS(
        params: MlDsaParams,
        rhoPrime: ByteArray,
    ): Pair<Array<IntArray>, Array<IntArray>> {
        fun sampleEta(nonce: Int): IntArray {
            val xof = KmpHashesAndAeads.shake256Xof()
            xof.update(rhoPrime)
            xof.updateByte((nonce and 0xFF).toByte())
            xof.updateByte(((nonce ushr 8) and 0xFF).toByte())
            val out = IntArray(N)
            val b = ByteArray(1)
            var j = 0
            while (j < N) {
                xof.squeeze(b, 0, 1)
                val v = b[0].toInt() and 0xFF
                val z0 = v and 0x0F
                val z1 = v ushr 4
                if (params.eta == 2) {
                    if (z0 < 15) out[j++] = 2 - (z0 % 5)
                    if (z1 < 15 && j < N) out[j++] = 2 - (z1 % 5)
                } else {
                    if (z0 < 9) out[j++] = 4 - z0
                    if (z1 < 9 && j < N) out[j++] = 4 - z1
                }
            }
            return out
        }
        val s1 = Array(params.l) { r -> sampleEta(r) }
        val s2 = Array(params.k) { r -> sampleEta(r + params.l) }
        return s1 to s2
    }

    // FIPS 204 Algorithm 34: ExpandMask
    private fun expandMask(
        params: MlDsaParams,
        rhoPrimePrime: ByteArray,
        mu: Int,
    ): Array<IntArray> {
        val cBytes = 32 * params.gamma1Bits
        return Array(params.l) { r ->
            val idx = mu + r
            val buf =
                KmpHashesAndAeads.shake256(
                    cBytes,
                    rhoPrimePrime,
                    byteArrayOf((idx and 0xFF).toByte(), ((idx ushr 8) and 0xFF).toByte()),
                )
            bitUnpack(buf, 0, params.gamma1, params.gamma1Bits)
        }
    }

    // FIPS 204 Algorithm 29: SampleInBall
    private fun sampleInBall(
        cTilde: ByteArray,
        tau: Int,
    ): IntArray {
        val xof = KmpHashesAndAeads.shake256Xof()
        xof.update(cTilde)
        val signBytes = xof.squeeze(8)
        var signs = 0L
        for (i in 0 until 8) {
            signs = signs or ((signBytes[i].toLong() and 0xFFL) shl (8 * i))
        }
        val c = IntArray(N)
        val b = ByteArray(1)
        for (i in (N - tau) until N) {
            var j: Int
            while (true) {
                xof.squeeze(b, 0, 1)
                j = b[0].toInt() and 0xFF
                if (j <= i) break
            }
            c[i] = c[j]
            c[j] = if ((signs and 1L) != 0L) -1 else 1
            signs = signs ushr 1
        }
        return c
    }

    private fun w1Encode(
        params: MlDsaParams,
        w1: Array<IntArray>,
    ): ByteArray {
        val bits = if (params.gamma2 == (Q - 1) / 88) 6 else 4
        val perPoly = 32 * bits
        val out = ByteArray(params.k * perPoly)
        for (i in 0 until params.k) {
            simpleBitPack(w1[i], bits).copyInto(out, i * perPoly)
        }
        return out
    }

    private fun infNorm(vec: Array<IntArray>): Int {
        var max = 0
        for (poly in vec) {
            for (coeff in poly) {
                val c = centeredModQ(coeff)
                val abs = if (c < 0) -c else c
                if (abs > max) max = abs
            }
        }
        return max
    }

    private data class DecodedSk(
        val rho: ByteArray,
        val kKey: ByteArray,
        val tr: ByteArray,
        val s1: Array<IntArray>,
        val s2: Array<IntArray>,
        val t0: Array<IntArray>,
    )

    private fun encodePk(
        params: MlDsaParams,
        rho: ByteArray,
        t1: Array<IntArray>,
    ): ByteArray {
        val out = ByteArray(params.pkSize)
        rho.copyInto(out, 0)
        for (i in 0 until params.k) {
            simpleBitPack(t1[i], 10).copyInto(out, 32 + i * 320)
        }
        return out
    }

    private fun decodePk(
        params: MlDsaParams,
        pk: ByteArray,
    ): Pair<ByteArray, Array<IntArray>> {
        val rho = pk.copyOfRange(0, 32)
        val t1 = Array(params.k) { i -> simpleBitUnpack(pk, 32 + i * 320, 10) }
        return rho to t1
    }

    private fun encodeSk(
        params: MlDsaParams,
        rho: ByteArray,
        kKey: ByteArray,
        tr: ByteArray,
        s1: Array<IntArray>,
        s2: Array<IntArray>,
        t0: Array<IntArray>,
    ): ByteArray {
        val etaBits = if (params.eta == 2) 3 else 4
        val etaBytes = 32 * etaBits
        val out = ByteArray(params.skSize)
        var offset = 0
        rho.copyInto(out, offset)
        offset += 32
        kKey.copyInto(out, offset)
        offset += 32
        tr.copyInto(out, offset)
        offset += 64
        for (i in 0 until params.l) {
            bitPack(s1[i], params.eta, etaBits).copyInto(out, offset)
            offset += etaBytes
        }
        for (i in 0 until params.k) {
            bitPack(s2[i], params.eta, etaBits).copyInto(out, offset)
            offset += etaBytes
        }
        for (i in 0 until params.k) {
            bitPack(t0[i], 1 shl (D - 1), D).copyInto(out, offset)
            offset += 416
        }
        return out
    }

    private fun decodeSk(
        params: MlDsaParams,
        sk: ByteArray,
    ): DecodedSk {
        val etaBits = if (params.eta == 2) 3 else 4
        val etaBytes = 32 * etaBits
        var offset = 0
        val rho = sk.copyOfRange(offset, offset + 32)
        offset += 32
        val kKey = sk.copyOfRange(offset, offset + 32)
        offset += 32
        val tr = sk.copyOfRange(offset, offset + 64)
        offset += 64
        val s1 =
            Array(params.l) {
                val p = bitUnpack(sk, offset, params.eta, etaBits)
                offset += etaBytes
                p
            }
        val s2 =
            Array(params.k) {
                val p = bitUnpack(sk, offset, params.eta, etaBits)
                offset += etaBytes
                p
            }
        val t0 =
            Array(params.k) {
                val p = bitUnpack(sk, offset, 1 shl (D - 1), D)
                offset += 416
                p
            }
        return DecodedSk(rho, kKey, tr, s1, s2, t0)
    }

    // =========================== FIPS 204 Public Operations ===========================

    /** FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)`, returning `(pk, skExpanded)`. */
    fun keyGenInternal(
        algorithm: SignatureAlgorithm,
        xi: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val params = requireNotNull(paramsOrNull(algorithm)) { "Not an ML-DSA algorithm: $algorithm" }
        require(xi.size == SEED_BYTES) { "ML-DSA seed must be 32 bytes" }
        val expanded = KmpHashesAndAeads.shake256(128, xi, byteArrayOf(params.k.toByte(), params.l.toByte()))
        val rho = expanded.copyOfRange(0, 32)
        val rhoPrime = expanded.copyOfRange(32, 96)
        val kKey = expanded.copyOfRange(96, 128)

        val aHat = expandA(params, rho)
        val (s1, s2) = expandS(params, rhoPrime)
        val s1Hat = Array(params.l) { ntt(s1[it]) }
        val t =
            Array(params.k) { i ->
                var acc = IntArray(N)
                for (j in 0 until params.l) {
                    acc = polyAdd(acc, polyPointwiseMul(aHat[i][j], s1Hat[j]))
                }
                polyAdd(invNtt(acc), s2[i])
            }
        val t1 = Array(params.k) { IntArray(N) }
        val t0 = Array(params.k) { IntArray(N) }
        for (i in 0 until params.k) {
            for (j in 0 until N) {
                val (r1, r0) = power2Round(t[i][j])
                t1[i][j] = r1
                t0[i][j] = r0
            }
        }
        val pk = encodePk(params, rho, t1)
        val tr = KmpHashesAndAeads.shake256(64, pk)
        val sk = encodeSk(params, rho, kKey, tr, s1, s2, t0)
        return pk to sk
    }

    /** Generates a fresh ML-DSA key pair returning `(pk, seed32)`. */
    fun generateKeyPair(algorithm: SignatureAlgorithm): Pair<ByteArray, ByteArray> {
        val seed = CryptographyRandom.nextBytes(SEED_BYTES)
        val (pk, _) = keyGenInternal(algorithm, seed)
        return pk to seed
    }

    /**
     * FIPS 204 Algorithm 7: `ML-DSA.Sign_internal(sk, M', rnd)` where `M' = 0x00 || len(ctx) || ctx || M`.
     */
    fun signInternal(
        algorithm: SignatureAlgorithm,
        skExpanded: ByteArray,
        mPrime: ByteArray,
        rnd: ByteArray,
    ): ByteArray {
        val params = requireNotNull(paramsOrNull(algorithm)) { "Not an ML-DSA algorithm: $algorithm" }
        require(skExpanded.size == params.skSize) {
            "Expected ${params.skSize}-byte expanded $algorithm secret key, got ${skExpanded.size}"
        }
        require(rnd.size == 32) { "ML-DSA signing randomness must be 32 bytes" }
        val sk = decodeSk(params, skExpanded)
        val s1Hat = Array(params.l) { ntt(sk.s1[it]) }
        val s2Hat = Array(params.k) { ntt(sk.s2[it]) }
        val t0Hat = Array(params.k) { ntt(sk.t0[it]) }
        val aHat = expandA(params, sk.rho)
        val mu = KmpHashesAndAeads.shake256(64, sk.tr, mPrime)
        val rhoPrimePrime = KmpHashesAndAeads.shake256(64, sk.kKey, rnd, mu)

        var kappa = 0
        while (true) {
            require(kappa <= 0xFFFF - params.l) { "ML-DSA rejection sampling counter exhausted" }
            val y = expandMask(params, rhoPrimePrime, kappa)
            kappa += params.l
            val yHat = Array(params.l) { ntt(y[it]) }
            val w =
                Array(params.k) { i ->
                    var acc = IntArray(N)
                    for (j in 0 until params.l) {
                        acc = polyAdd(acc, polyPointwiseMul(aHat[i][j], yHat[j]))
                    }
                    invNtt(acc)
                }
            val w1 = Array(params.k) { i -> IntArray(N) { j -> highBits(w[i][j], params.gamma2) } }
            val cTilde = KmpHashesAndAeads.shake256(params.cTildeBytes, mu, w1Encode(params, w1))
            val c = sampleInBall(cTilde, params.tau)
            val cHat = ntt(c)

            val cs1 = Array(params.l) { i -> invNtt(polyPointwiseMul(cHat, s1Hat[i])) }
            val cs2 = Array(params.k) { i -> invNtt(polyPointwiseMul(cHat, s2Hat[i])) }
            val z = Array(params.l) { i -> IntArray(N) { j -> centeredModQ(y[i][j] + cs1[i][j]) } }
            val wMinusCs2 = Array(params.k) { i -> polySub(w[i], cs2[i]) }
            val r0 = Array(params.k) { i -> IntArray(N) { j -> lowBits(wMinusCs2[i][j], params.gamma2) } }

            if (infNorm(z) >= params.gamma1 - params.beta || infNorm(r0) >= params.gamma2 - params.beta) {
                continue
            }

            val ct0 = Array(params.k) { i -> invNtt(polyPointwiseMul(cHat, t0Hat[i])) }
            if (infNorm(ct0) >= params.gamma2) {
                continue
            }

            val h = Array(params.k) { IntArray(N) }
            var hintCount = 0
            for (i in 0 until params.k) {
                for (j in 0 until N) {
                    val negCt0 = modQ(-ct0[i][j])
                    val wMinusCs2PlusCt0 = modQ(wMinusCs2[i][j] + ct0[i][j])
                    val bit = makeHint(negCt0, wMinusCs2PlusCt0, params.gamma2)
                    h[i][j] = bit
                    hintCount += bit
                }
            }
            if (hintCount > params.omega) {
                continue
            }

            val out = ByteArray(params.sigSize)
            var offset = 0
            cTilde.copyInto(out, offset)
            offset += params.cTildeBytes
            val zBytesPerPoly = 32 * params.gamma1Bits
            for (i in 0 until params.l) {
                bitPack(z[i], params.gamma1, params.gamma1Bits).copyInto(out, offset)
                offset += zBytesPerPoly
            }
            hintBitPack(h, params.omega, params.k).copyInto(out, offset)
            return out
        }
    }

    /**
     * FIPS 204 Algorithm 2: `ML-DSA.Sign(sk, M, ctx)` accepting 32-byte seed, expanded `sk`, or RFC 9881 PKCS#8 DER.
     */
    fun sign(
        algorithm: SignatureAlgorithm,
        privateKeyBytes: ByteArray,
        message: ByteArray,
        context: ByteArray = ByteArray(0),
        deterministic: Boolean = false,
    ): ByteArray {
        require(context.size <= 255) { "ML-DSA context length must be <= 255 bytes" }
        val (_, skExpanded) = decodePrivateKeyToExpanded(algorithm, privateKeyBytes)
        val mPrime = buildPureMessagePrime(message, context)
        val rnd = if (deterministic) ByteArray(32) else CryptographyRandom.nextBytes(32)
        return signInternal(algorithm, skExpanded, mPrime, rnd)
    }

    /** FIPS 204 Algorithm 8: `ML-DSA.Verify_internal(pk, M', sig)`. */
    fun verifyInternal(
        algorithm: SignatureAlgorithm,
        pk: ByteArray,
        mPrime: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val params = paramsOrNull(algorithm) ?: return false
        if (pk.size != params.pkSize || signature.size != params.sigSize) return false
        val (rho, t1) = decodePk(params, pk)

        var offset = 0
        val cTilde = signature.copyOfRange(offset, offset + params.cTildeBytes)
        offset += params.cTildeBytes
        val zBytesPerPoly = 32 * params.gamma1Bits
        val z =
            Array(params.l) {
                val p = bitUnpack(signature, offset, params.gamma1, params.gamma1Bits)
                offset += zBytesPerPoly
                p
            }
        val h = hintBitUnpack(signature, offset, params.omega, params.k) ?: return false
        if (infNorm(z) >= params.gamma1 - params.beta) return false

        val aHat = expandA(params, rho)
        val tr = KmpHashesAndAeads.shake256(64, pk)
        val mu = KmpHashesAndAeads.shake256(64, tr, mPrime)
        val c = sampleInBall(cTilde, params.tau)
        val cHat = ntt(c)
        val zHat = Array(params.l) { ntt(z[it]) }

        val wApprox =
            Array(params.k) { i ->
                var acc = IntArray(N)
                for (j in 0 until params.l) {
                    acc = polyAdd(acc, polyPointwiseMul(aHat[i][j], zHat[j]))
                }
                val t1Scaled = IntArray(N) { j -> (t1[i][j] shl D) % Q }
                val cT1 = polyPointwiseMul(cHat, ntt(t1Scaled))
                invNtt(polySub(acc, cT1))
            }
        val w1Prime =
            Array(params.k) { i ->
                IntArray(N) { j -> useHint(h[i][j], wApprox[i][j], params.gamma2) }
            }
        val cTildePrime = KmpHashesAndAeads.shake256(params.cTildeBytes, mu, w1Encode(params, w1Prime))
        return KmpHashesAndAeads.constantTimeEquals(cTilde, cTildePrime)
    }

    /** FIPS 204 Algorithm 3: `ML-DSA.Verify(pk, M, sig, ctx)`. */
    fun verify(
        algorithm: SignatureAlgorithm,
        publicKeyBytes: ByteArray,
        message: ByteArray,
        signature: ByteArray,
        context: ByteArray = ByteArray(0),
    ): Boolean {
        if (context.size > 255) return false
        return runCatching {
            val mPrime = buildPureMessagePrime(message, context)
            verifyInternal(algorithm, publicKeyBytes, mPrime, signature)
        }.getOrDefault(false)
    }

    /** Derives the public key from a 32-byte seed, expanded `sk`, or RFC 9881 PKCS#8 DER private key. */
    fun derivePublicKey(
        algorithm: SignatureAlgorithm,
        privateKeyBytes: ByteArray,
    ): ByteArray {
        val params = requireNotNull(paramsOrNull(algorithm)) { "Not an ML-DSA algorithm: $algorithm" }
        val (_, skExpanded) = decodePrivateKeyToExpanded(algorithm, privateKeyBytes)
        val sk = decodeSk(params, skExpanded)
        val aHat = expandA(params, sk.rho)
        val s1Hat = Array(params.l) { ntt(sk.s1[it]) }
        val t1 =
            Array(params.k) { i ->
                var acc = IntArray(N)
                for (j in 0 until params.l) {
                    acc = polyAdd(acc, polyPointwiseMul(aHat[i][j], s1Hat[j]))
                }
                val tPoly = polyAdd(invNtt(acc), sk.s2[i])
                IntArray(N) { j -> power2Round(tPoly[j]).first }
            }
        return encodePk(params, sk.rho, t1)
    }

    /** Normalizes an imported ML-DSA private key into `(publicKeyBytes, canonicalPrivateKeyBytes)`. */
    fun normalizeImportedPrivateKey(
        algorithm: SignatureAlgorithm,
        privateKeyBytes: ByteArray,
        publicKeyBytes: ByteArray? = null,
    ): Pair<ByteArray, ByteArray> {
        val (canonicalPriv, _) = decodePrivateKeyToExpanded(algorithm, privateKeyBytes)
        val derivedPk = derivePublicKey(algorithm, canonicalPriv)
        if (publicKeyBytes != null) {
            require(derivedPk.contentEquals(publicKeyBytes)) {
                "Imported ML-DSA public key bytes do not match private key material"
            }
        }
        return derivedPk to canonicalPriv
    }

    private fun buildPureMessagePrime(
        message: ByteArray,
        context: ByteArray,
    ): ByteArray {
        val out = ByteArray(2 + context.size + message.size)
        out[0] = 0x00
        out[1] = context.size.toByte()
        context.copyInto(out, 2)
        message.copyInto(out, 2 + context.size)
        return out
    }

    private fun decodePrivateKeyToExpanded(
        algorithm: SignatureAlgorithm,
        privateKeyBytes: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val params = requireNotNull(paramsOrNull(algorithm)) { "Not an ML-DSA algorithm: $algorithm" }
        if (privateKeyBytes.size == SEED_BYTES) {
            val (_, sk) = keyGenInternal(algorithm, privateKeyBytes)
            return privateKeyBytes.copyOf() to sk
        }
        if (privateKeyBytes.size == params.skSize) {
            validateExpandedSk(params, privateKeyBytes)
            return privateKeyBytes.copyOf() to privateKeyBytes
        }
        val extracted = extractRfc9881PrivateKey(params, privateKeyBytes)
        if (extracted != null) {
            return decodePrivateKeyToExpanded(algorithm, extracted)
        }
        throw IllegalArgumentException(
            "Unsupported $algorithm private key encoding (${privateKeyBytes.size} bytes); " +
                "expected 32-byte seed, ${params.skSize}-byte expanded sk, or RFC 9881 PKCS#8 DER",
        )
    }

    private fun validateExpandedSk(
        params: MlDsaParams,
        skBytes: ByteArray,
    ) {
        val sk = decodeSk(params, skBytes)
        for (poly in sk.s1) {
            for (c in poly) {
                require(c in -params.eta..params.eta) {
                    "Expanded ${params.algorithm} sk s1 coefficient out of [-${params.eta}, ${params.eta}]"
                }
            }
        }
        for (poly in sk.s2) {
            for (c in poly) {
                require(c in -params.eta..params.eta) {
                    "Expanded ${params.algorithm} sk s2 coefficient out of [-${params.eta}, ${params.eta}]"
                }
            }
        }
        val aHat = expandA(params, sk.rho)
        val s1Hat = Array(params.l) { ntt(sk.s1[it]) }
        val t1 = Array(params.k) { IntArray(N) }
        for (i in 0 until params.k) {
            var acc = IntArray(N)
            for (j in 0 until params.l) {
                acc = polyAdd(acc, polyPointwiseMul(aHat[i][j], s1Hat[j]))
            }
            val tPoly = polyAdd(invNtt(acc), sk.s2[i])
            for (c in 0 until N) {
                val (hi, lo) = power2Round(tPoly[c])
                t1[i][c] = hi
                require(sk.t0[i][c] == lo) {
                    "Expanded ${params.algorithm} sk t0 mismatch against A*s1+s2"
                }
            }
        }
        val expectedTr = KmpHashesAndAeads.shake256(64, encodePk(params, sk.rho, t1))
        require(KmpHashesAndAeads.constantTimeEquals(sk.tr, expectedTr)) {
            "Expanded ${params.algorithm} sk tr hash mismatch"
        }
    }

    private fun extractRfc9881PrivateKey(
        params: MlDsaParams,
        bytes: ByteArray,
    ): ByteArray? {
        if (bytes.size < 4) return null
        fun parseChoice(inner: ByteArray): ByteArray? {
            if (inner.size == SEED_BYTES || inner.size == params.skSize) return inner
            val tlv = DerReader.readTlv(inner, 0) ?: return null
            if (tlv.end != inner.size) return null
            return when (tlv.tag) {
                0x80 -> tlv.value.takeIf { it.size == SEED_BYTES }
                0x04 -> tlv.value.takeIf { it.size == params.skSize || it.size == SEED_BYTES }
                0x30 -> {
                    val first = DerReader.readTlv(tlv.value, 0) ?: return null
                    if (first.tag != 0x04 || first.value.size != SEED_BYTES) return null
                    val second = DerReader.readTlv(tlv.value, first.end) ?: return null
                    if (second.tag != 0x04 || second.value.size != params.skSize || second.end != tlv.value.size) return null
                    val (_, derivedSk) = keyGenInternal(params.algorithm, first.value)
                    require(KmpHashesAndAeads.constantTimeEquals(derivedSk, second.value)) {
                        "RFC 9881 'both' ML-DSA expanded key does not match seed"
                    }
                    first.value
                }
                else -> null
            }
        }
        val outer = DerReader.readTlv(bytes, 0) ?: return null
        if (outer.end != bytes.size) return null
        if (outer.tag == 0x30) {
            val ver = DerReader.readTlv(outer.value, 0)
            if (ver != null && ver.tag == 0x02 && ver.value.size == 1 && ver.value[0] == 0.toByte()) {
                val algId = DerReader.readTlv(outer.value, ver.end)
                if (algId != null && algId.tag == 0x30) {
                    val oid = DerReader.readTlv(algId.value, 0)
                    if (oid != null && oid.tag == 0x06) {
                        require(oid.end == algId.value.size) {
                            "RFC 9881 ML-DSA AlgorithmIdentifier parameters must be absent"
                        }
                        require(oid.value.contentEquals(params.oidBytes)) {
                            "Imported PKCS#8 ML-DSA OID does not match requested ${params.algorithm}"
                        }
                        val privOctet = DerReader.readTlv(outer.value, algId.end)
                        if (privOctet != null && privOctet.tag == 0x04) {
                            return parseChoice(privOctet.value)
                        }
                    }
                }
            }
        }
        return parseChoice(bytes)
    }
}
