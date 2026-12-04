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

import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.KemEncapsulationResult
import dev.whyoleg.cryptography.random.CryptographyRandom

/**
 * Pure Kotlin Multiplatform FIPS 203 ML-KEM (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) and
 * `draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05` PQ/T Hybrid KEMs
 * (`MLKEM768-P256`, `MLKEM1024-P384`, `MLKEM768-X25519`).
 *
 * Bit-for-bit compliant with NIST FIPS 203 (August 2024) and RFC 9935 private-key encodings.
 */
object PureKotlinMlKem {
    private const val Q = 3329
    private const val N = 256
    private const val INV_N = 3303 // 128^-1 mod 3329

    internal data class MlKemParams(
        val algorithm: KemAlgorithm,
        val k: Int,
        val eta1: Int,
        val eta2: Int,
        val du: Int,
        val dv: Int,
    ) {
        val ekSize: Int get() = 384 * k + 32
        val dkPkeSize: Int get() = 384 * k
        val dkSize: Int get() = 768 * k + 96
        val ctSize: Int get() = 32 * (du * k + dv)
    }

    internal val ML_KEM_512 = MlKemParams(KemAlgorithm.ML_KEM_512, k = 2, eta1 = 3, eta2 = 2, du = 10, dv = 4)
    internal val ML_KEM_768 = MlKemParams(KemAlgorithm.ML_KEM_768, k = 3, eta1 = 2, eta2 = 2, du = 10, dv = 4)
    internal val ML_KEM_1024 = MlKemParams(KemAlgorithm.ML_KEM_1024, k = 4, eta1 = 2, eta2 = 2, du = 11, dv = 5)

    internal fun paramsFor(algorithm: KemAlgorithm): MlKemParams =
        when (algorithm) {
            KemAlgorithm.ML_KEM_512 -> ML_KEM_512
            KemAlgorithm.ML_KEM_768 -> ML_KEM_768
            KemAlgorithm.ML_KEM_1024 -> ML_KEM_1024
            else -> throw IllegalArgumentException("${algorithm.identifier} is not a pure ML-KEM algorithm")
        }

    // Precomputed zetas[i] = 17^(BitRev7(i)) mod 3329 and gammas[i] = 17^(2*BitRev7(i) + 1) mod 3329
    private val ZETAS: IntArray =
        IntArray(128) { i -> modPowInt(17, bitRev7(i), Q) }
    private val GAMMAS: IntArray =
        IntArray(128) { i -> modPowInt(17, 2 * bitRev7(i) + 1, Q) }

    private fun bitRev7(x: Int): Int {
        var v = x
        var r = 0
        for (i in 0 until 7) {
            r = (r shl 1) or (v and 1)
            v = v ushr 1
        }
        return r
    }

    private fun modPowInt(
        base: Int,
        exp: Int,
        mod: Int,
    ): Int {
        var res = 1L
        var b = base.toLong() % mod
        var e = exp
        while (e > 0) {
            if ((e and 1) != 0) res = (res * b) % mod
            b = (b * b) % mod
            e = e ushr 1
        }
        return res.toInt()
    }

    private fun modQ(x: Int): Int {
        val r = x % Q
        return if (r < 0) r + Q else r
    }

    // FIPS 203 Algorithm 9: NTT
    private fun ntt(input: IntArray): IntArray {
        val f = input.copyOf()
        var i = 1
        var len = 128
        while (len >= 2) {
            var start = 0
            while (start < N) {
                val zeta = ZETAS[i++]
                for (j in start until start + len) {
                    val t = (zeta * f[j + len]) % Q
                    f[j + len] = modQ(f[j] - t)
                    f[j] = modQ(f[j] + t)
                }
                start += 2 * len
            }
            len = len ushr 1
        }
        return f
    }

    // FIPS 203 Algorithm 10: NTT^-1
    private fun invNtt(input: IntArray): IntArray {
        val f = input.copyOf()
        var i = 127
        var len = 2
        while (len <= 128) {
            var start = 0
            while (start < N) {
                val zeta = ZETAS[i--]
                for (j in start until start + len) {
                    val t = f[j]
                    f[j] = modQ(t + f[j + len])
                    f[j + len] = (zeta * modQ(f[j + len] - t)) % Q
                }
                start += 2 * len
            }
            len = len shl 1
        }
        for (j in 0 until N) {
            f[j] = (f[j] * INV_N) % Q
        }
        return f
    }

    // FIPS 203 Algorithm 11 & 12: MultiplyNTTs / BaseCaseMultiply
    private fun multiplyNtts(
        f: IntArray,
        g: IntArray,
    ): IntArray {
        val h = IntArray(N)
        for (i in 0 until 128) {
            val a0 = f[2 * i]
            val a1 = f[2 * i + 1]
            val b0 = g[2 * i]
            val b1 = g[2 * i + 1]
            val gamma = GAMMAS[i]
            h[2 * i] = modQ((a0 * b0 + ((a1 * b1) % Q) * gamma) % Q)
            h[2 * i + 1] = modQ((a0 * b1 + a1 * b0) % Q)
        }
        return h
    }

    private fun polyAdd(
        a: IntArray,
        b: IntArray,
    ): IntArray = IntArray(N) { modQ(a[it] + b[it]) }

    private fun polySub(
        a: IntArray,
        b: IntArray,
    ): IntArray = IntArray(N) { modQ(a[it] - b[it]) }

    // FIPS 203 §4.2.1 Compress_d and Decompress_d (Barrett constant-time division: avoids KyberSlash)
    private const val COMPRESS_BARRETT_SHIFT = 35
    private const val COMPRESS_BARRETT_MUL = 5160670L // ceil(2^35 / (2 * 3329)); exact for all x in 0..3328, d in {1,4,5,10,11}

    private fun compress(
        x: Int,
        d: Int,
    ): Int {
        val num = (x.toLong() shl (d + 1)) + Q.toLong()
        return (((num * COMPRESS_BARRETT_MUL) ushr COMPRESS_BARRETT_SHIFT).toInt()) and ((1 shl d) - 1)
    }

    private fun decompress(
        y: Int,
        d: Int,
    ): Int = ((y * Q) + (1 shl (d - 1))) ushr d

    // FIPS 203 Algorithm 5: ByteEncode_d
    private fun byteEncode(
        f: IntArray,
        d: Int,
    ): ByteArray {
        val out = ByteArray(32 * d)
        var bitPos = 0
        for (i in 0 until N) {
            var a = f[i]
            for (j in 0 until d) {
                if ((a and 1) != 0) {
                    out[bitPos ushr 3] = (out[bitPos ushr 3].toInt() or (1 shl (bitPos and 7))).toByte()
                }
                a = a ushr 1
                bitPos++
            }
        }
        return out
    }

    // FIPS 203 Algorithm 6: ByteDecode_d
    private fun byteDecode(
        bytes: ByteArray,
        offset: Int,
        d: Int,
        strictModQ: Boolean = false,
    ): IntArray {
        val f = IntArray(N)
        var bitPos = 0
        for (i in 0 until N) {
            var v = 0
            for (j in 0 until d) {
                val b = bytes[offset + (bitPos ushr 3)].toInt() and 0xFF
                v = v or (((b ushr (bitPos and 7)) and 1) shl j)
                bitPos++
            }
            if (d == 12) {
                if (strictModQ) {
                    require(v < Q) { "ML-KEM encapsulation key coefficient $v >= $Q (FIPS 203 §7.2 modulus check failed)" }
                }
                f[i] = v % Q
            } else {
                f[i] = v
            }
        }
        return f
    }

    // FIPS 203 Algorithm 7: SampleNTT
    private fun sampleNtt(
        rho: ByteArray,
        j: Int,
        i: Int,
    ): IntArray {
        val xof = KmpHashesAndAeads.shake128Xof()
        xof.update(rho)
        xof.updateByte(j.toByte())
        xof.updateByte(i.toByte())
        val aHat = IntArray(N)
        val buf = ByteArray(3)
        var count = 0
        while (count < N) {
            xof.squeeze(buf, 0, 3)
            val b0 = buf[0].toInt() and 0xFF
            val b1 = buf[1].toInt() and 0xFF
            val b2 = buf[2].toInt() and 0xFF
            val d1 = b0 or ((b1 and 0x0F) shl 8)
            val d2 = (b1 ushr 4) or (b2 shl 4)
            if (d1 < Q) aHat[count++] = d1
            if (d2 < Q && count < N) aHat[count++] = d2
        }
        return aHat
    }

    // FIPS 203 Algorithm 8: SamplePolyCBD_eta
    private fun samplePolyCbd(
        bytes: ByteArray,
        eta: Int,
    ): IntArray {
        val f = IntArray(N)
        var bitPos = 0
        fun nextBit(): Int {
            val b = bytes[bitPos ushr 3].toInt() and 0xFF
            val bit = (b ushr (bitPos and 7)) and 1
            bitPos++
            return bit
        }
        for (i in 0 until N) {
            var x = 0
            var y = 0
            for (j in 0 until eta) x += nextBit()
            for (j in 0 until eta) y += nextBit()
            f[i] = modQ(x - y)
        }
        return f
    }

    private fun prf(
        eta: Int,
        sigma: ByteArray,
        nonce: Int,
    ): ByteArray = KmpHashesAndAeads.shake256(64 * eta, sigma, byteArrayOf(nonce.toByte()))

    // FIPS 203 Algorithm 13: K-PKE.KeyGen
    private fun kpkeKeyGen(
        params: MlKemParams,
        d: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val gOut = KmpHashesAndAeads.sha3_512(d, byteArrayOf(params.k.toByte()))
        val rho = gOut.copyOfRange(0, 32)
        val sigma = gOut.copyOfRange(32, 64)
        var nCtr = 0

        val aHat = Array(params.k) { i -> Array(params.k) { j -> sampleNtt(rho, j, i) } }
        val s = Array(params.k) { samplePolyCbd(prf(params.eta1, sigma, nCtr++), params.eta1) }
        val e = Array(params.k) { samplePolyCbd(prf(params.eta1, sigma, nCtr++), params.eta1) }
        val sHat = Array(params.k) { ntt(s[it]) }
        val eHat = Array(params.k) { ntt(e[it]) }

        val tHat =
            Array(params.k) { i ->
                var acc = eHat[i]
                for (j in 0 until params.k) {
                    acc = polyAdd(acc, multiplyNtts(aHat[i][j], sHat[j]))
                }
                acc
            }

        val ekPke = ByteArray(params.ekSize)
        val dkPke = ByteArray(params.dkPkeSize)
        for (i in 0 until params.k) {
            byteEncode(tHat[i], 12).copyInto(ekPke, i * 384)
            byteEncode(sHat[i], 12).copyInto(dkPke, i * 384)
        }
        rho.copyInto(ekPke, params.k * 384)
        return ekPke to dkPke
    }

    // FIPS 203 Algorithm 14: K-PKE.Encrypt
    private fun kpkeEncrypt(
        params: MlKemParams,
        ekPke: ByteArray,
        m: ByteArray,
        r: ByteArray,
    ): ByteArray {
        val tHat = Array(params.k) { i -> byteDecode(ekPke, i * 384, 12, strictModQ = true) }
        val rho = ekPke.copyOfRange(params.k * 384, params.ekSize)
        var nCtr = 0

        val aHat = Array(params.k) { i -> Array(params.k) { j -> sampleNtt(rho, j, i) } }
        val y = Array(params.k) { samplePolyCbd(prf(params.eta1, r, nCtr++), params.eta1) }
        val e1 = Array(params.k) { samplePolyCbd(prf(params.eta2, r, nCtr++), params.eta2) }
        val e2 = samplePolyCbd(prf(params.eta2, r, nCtr++), params.eta2)
        val yHat = Array(params.k) { ntt(y[it]) }

        // u = NTT^-1(A^T o yHat) + e1
        val u =
            Array(params.k) { i ->
                var acc = IntArray(N)
                for (j in 0 until params.k) {
                    acc = polyAdd(acc, multiplyNtts(aHat[j][i], yHat[j]))
                }
                polyAdd(invNtt(acc), e1[i])
            }

        val mu =
            byteDecode(m, 0, 1).let { bits ->
                IntArray(N) { decompress(bits[it], 1) }
            }
        var tDotY = IntArray(N)
        for (i in 0 until params.k) {
            tDotY = polyAdd(tDotY, multiplyNtts(tHat[i], yHat[i]))
        }
        val v = polyAdd(polyAdd(invNtt(tDotY), e2), mu)

        val c = ByteArray(params.ctSize)
        val uBlock = 32 * params.du
        for (i in 0 until params.k) {
            val compU = IntArray(N) { compress(u[i][it], params.du) }
            byteEncode(compU, params.du).copyInto(c, i * uBlock)
        }
        val compV = IntArray(N) { compress(v[it], params.dv) }
        byteEncode(compV, params.dv).copyInto(c, params.k * uBlock)
        return c
    }

    // FIPS 203 Algorithm 15: K-PKE.Decrypt
    private fun kpkeDecrypt(
        params: MlKemParams,
        dkPke: ByteArray,
        c: ByteArray,
    ): ByteArray {
        val uBlock = 32 * params.du
        val u =
            Array(params.k) { i ->
                val dec = byteDecode(c, i * uBlock, params.du)
                IntArray(N) { decompress(dec[it], params.du) }
            }
        val vDec = byteDecode(c, params.k * uBlock, params.dv)
        val v = IntArray(N) { decompress(vDec[it], params.dv) }
        val sHat = Array(params.k) { i -> byteDecode(dkPke, i * 384, 12) }

        var sDotU = IntArray(N)
        for (i in 0 until params.k) {
            sDotU = polyAdd(sDotU, multiplyNtts(sHat[i], ntt(u[i])))
        }
        val w = polySub(v, invNtt(sDotU))
        val mBits = IntArray(N) { compress(w[it], 1) }
        return byteEncode(mBits, 1)
    }

    // =========================== FIPS 203 ML-KEM Public Operations ===========================

    /** FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z)`, returning `(ek, dkExpanded)`. */
    fun keyGenInternal(
        algorithm: KemAlgorithm,
        seed64: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val params = paramsFor(algorithm)
        require(seed64.size == 64) { "ML-KEM seed must be 64 bytes (d || z)" }
        val d = seed64.copyOfRange(0, 32)
        val z = seed64.copyOfRange(32, 64)
        val (ek, dkPke) = kpkeKeyGen(params, d)
        val hEk = KmpHashesAndAeads.sha3_256(ek)
        val dk = KmpHashesAndAeads.concat(dkPke, ek, hEk, z)
        return ek to dk
    }

    /** Generates a fresh ML-KEM key pair returning `(ek, seed64)`. */
    fun generateKeyPair(algorithm: KemAlgorithm): Pair<ByteArray, ByteArray> {
        val seed = CryptographyRandom.nextBytes(64)
        val (ek, _) = keyGenInternal(algorithm, seed)
        return ek to seed
    }

    /** FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)`. */
    fun encapsulateInternal(
        algorithm: KemAlgorithm,
        ek: ByteArray,
        m: ByteArray,
    ): KemEncapsulationResult {
        val params = paramsFor(algorithm)
        require(ek.size == params.ekSize) {
            "${algorithm.identifier} encapsulation key must be ${params.ekSize} bytes, got ${ek.size}"
        }
        require(m.size == 32) { "ML-KEM randomness m must be 32 bytes" }
        // Modulus check is enforced inside kpkeEncrypt via strictModQ = true
        val hEk = KmpHashesAndAeads.sha3_256(ek)
        val kr = KmpHashesAndAeads.sha3_512(m, hEk)
        val kShared = kr.copyOfRange(0, 32)
        val r = kr.copyOfRange(32, 64)
        val c = kpkeEncrypt(params, ek, m, r)
        return KemEncapsulationResult(ciphertext = c, sharedSecret = kShared)
    }

    /** FIPS 203 Algorithm 20: `ML-KEM.Encaps(ek)`. */
    fun encapsulate(
        algorithm: KemAlgorithm,
        ek: ByteArray,
    ): KemEncapsulationResult = encapsulateInternal(algorithm, ek, CryptographyRandom.nextBytes(32))

    /** FIPS 203 Algorithm 18 / 21: `ML-KEM.Decaps(dk, c)` accepting 64-byte seed, expanded dk, or RFC 9935 PKCS#8. */
    fun decapsulate(
        algorithm: KemAlgorithm,
        privateKeyBytes: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        val params = paramsFor(algorithm)
        require(ciphertext.size == params.ctSize) {
            "${algorithm.identifier} ciphertext must be ${params.ctSize} bytes, got ${ciphertext.size}"
        }
        val (_, dk) = decodePrivateKeyToExpanded(algorithm, privateKeyBytes)
        val dkPke = dk.copyOfRange(0, params.dkPkeSize)
        val ekPke = dk.copyOfRange(params.dkPkeSize, params.dkPkeSize + params.ekSize)
        val h = dk.copyOfRange(params.dkPkeSize + params.ekSize, params.dkPkeSize + params.ekSize + 32)
        val z = dk.copyOfRange(params.dkPkeSize + params.ekSize + 32, params.dkSize)

        val mPrime = kpkeDecrypt(params, dkPke, ciphertext)
        val krPrime = KmpHashesAndAeads.sha3_512(mPrime, h)
        val kPrime = krPrime.copyOfRange(0, 32)
        val rPrime = krPrime.copyOfRange(32, 64)
        val kBar = KmpHashesAndAeads.shake256(32, z, ciphertext)
        val cPrime = kpkeEncrypt(params, ekPke, mPrime, rPrime)
        // Branchless constant-time implicit rejection (FIPS 203 §7.3): mask = 0xFF iff ciphertext == cPrime, else 0x00
        var diff = ciphertext.size xor cPrime.size
        for (i in ciphertext.indices) {
            diff = diff or ((ciphertext[i].toInt() and 0xFF) xor (cPrime[i].toInt() and 0xFF))
        }
        val isZero = ((diff or -diff) ushr 31) xor 1
        val mask = -isZero and 0xFF
        val invMask = mask.inv() and 0xFF
        val out = ByteArray(32)
        for (i in 0 until 32) {
            out[i] = (((kPrime[i].toInt() and 0xFF) and mask) or ((kBar[i].toInt() and 0xFF) and invMask)).toByte()
        }
        mPrime.fill(0)
        krPrime.fill(0)
        kPrime.fill(0)
        rPrime.fill(0)
        kBar.fill(0)
        dkPke.fill(0)
        z.fill(0)
        return out
    }

    /**
     * Normalizes an imported ML-KEM private key (64-byte seed, expanded `dk`, or RFC 9935 PKCS#8 DER)
     * into `(publicKeyBytes, canonicalPrivateKeyBytes)`.
     */
    fun normalizeImportedPrivateKey(
        algorithm: KemAlgorithm,
        privateKeyBytes: ByteArray,
        publicKeyBytes: ByteArray? = null,
    ): Pair<ByteArray, ByteArray> {
        val params = paramsFor(algorithm)
        val (canonicalPriv, dkExpanded) = decodePrivateKeyToExpanded(algorithm, privateKeyBytes)
        val derivedEk = dkExpanded.copyOfRange(params.dkPkeSize, params.dkPkeSize + params.ekSize)
        if (publicKeyBytes != null) {
            require(derivedEk.contentEquals(publicKeyBytes)) {
                "Imported ${algorithm.identifier} public key bytes do not match private key"
            }
        }
        return derivedEk to canonicalPriv
    }

    /** Returns `(canonicalStorageBytes, expandedDkBytes)`. */
    private fun decodePrivateKeyToExpanded(
        algorithm: KemAlgorithm,
        privateKeyBytes: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val params = paramsFor(algorithm)
        if (privateKeyBytes.size == 64) {
            val (_, dk) = keyGenInternal(algorithm, privateKeyBytes)
            return privateKeyBytes.copyOf() to dk
        }
        if (privateKeyBytes.size == params.dkSize) {
            validateExpandedDk(params, privateKeyBytes)
            return privateKeyBytes.copyOf() to privateKeyBytes
        }
        // RFC 9935 PKCS#8 DER or bare ML-KEM-PrivateKey CHOICE ([0] seed / OCTET STRING expanded / SEQUENCE { seed, expanded })
        val extracted = extractRfc9935PrivateKey(algorithm, privateKeyBytes)
        if (extracted != null) {
            return decodePrivateKeyToExpanded(algorithm, extracted)
        }
        throw IllegalArgumentException(
            "Unsupported ${algorithm.identifier} private key encoding (${privateKeyBytes.size} bytes); " +
                "expected 64-byte seed, ${params.dkSize}-byte expanded dk, or RFC 9935 PKCS#8 DER",
        )
    }

    private fun validateExpandedDk(
        params: MlKemParams,
        dk: ByteArray,
    ) {
        // FIPS 203 §7.2/§7.3 modulus check (< Q = 3329) on both dkPke and embedded ekPke
        val dkPke = dk.copyOfRange(0, params.dkPkeSize)
        for (i in 0 until params.k) {
            byteDecode(dkPke, i * 384, 12, strictModQ = true)
        }
        val ek = dk.copyOfRange(params.dkPkeSize, params.dkPkeSize + params.ekSize)
        for (i in 0 until params.k) {
            byteDecode(ek, i * 384, 12, strictModQ = true)
        }
        val h = dk.copyOfRange(params.dkPkeSize + params.ekSize, params.dkPkeSize + params.ekSize + 32)
        val expectedH = KmpHashesAndAeads.sha3_256(ek)
        require(KmpHashesAndAeads.constantTimeEquals(h, expectedH)) {
            "Expanded ${params.algorithm.identifier} dk failed FIPS 203 §7.3 H(ek) hash check"
        }
    }

    // Minimal pure-Kotlin RFC 9935 PKCS#8 / CHOICE ASN.1 DER extractor
    private fun extractRfc9935PrivateKey(
        algorithm: KemAlgorithm,
        bytes: ByteArray,
    ): ByteArray? {
        if (bytes.size < 4) return null
        val expectedOid =
            when (algorithm) {
                KemAlgorithm.ML_KEM_512 -> byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01)
                KemAlgorithm.ML_KEM_768 -> byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02)
                KemAlgorithm.ML_KEM_1024 -> byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03)
                else -> return null
            }
        val params = paramsFor(algorithm)

        fun parseChoice(inner: ByteArray): ByteArray? {
            if (inner.size == 64 || inner.size == params.dkSize) return inner
            val tlv = DerReader.readTlv(inner, 0) ?: return null
            if (tlv.end != inner.size) return null
            return when (tlv.tag) {
                0x80 -> tlv.value.takeIf { it.size == 64 }
                0x04 -> tlv.value.takeIf { it.size == params.dkSize || it.size == 64 }
                0x30 -> {
                    val first = DerReader.readTlv(tlv.value, 0) ?: return null
                    if (first.tag != 0x04 || first.value.size != 64) return null
                    val second = DerReader.readTlv(tlv.value, first.end) ?: return null
                    if (second.tag != 0x04 || second.value.size != params.dkSize || second.end != tlv.value.size) return null
                    // RFC 9935 §5: verify expanded key matches seed
                    val (_, derivedDk) = keyGenInternal(algorithm, first.value)
                    require(KmpHashesAndAeads.constantTimeEquals(derivedDk, second.value)) {
                        "RFC 9935 'both' ML-KEM expanded key does not match seed"
                    }
                    first.value
                }
                else -> null
            }
        }

        val outer = DerReader.readTlv(bytes, 0) ?: return null
        if (outer.end != bytes.size) return null
        if (outer.tag == 0x30) {
            // Try PKCS#8 PrivateKeyInfo: SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING privateKey }
            val ver = DerReader.readTlv(outer.value, 0)
            if (ver != null && ver.tag == 0x02 && ver.value.size == 1 && ver.value[0] == 0.toByte()) {
                val algId = DerReader.readTlv(outer.value, ver.end)
                if (algId != null && algId.tag == 0x30) {
                    val oid = DerReader.readTlv(algId.value, 0)
                    if (oid != null && oid.tag == 0x06) {
                        require(oid.end == algId.value.size) {
                            "RFC 9935 ML-KEM AlgorithmIdentifier parameters must be absent"
                        }
                        require(oid.value.contentEquals(expectedOid)) {
                            "Imported PKCS#8 ML-KEM OID does not match requested ${algorithm.identifier}"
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

    // =========================== PQ/T Hybrid KEMs ===========================

    private data class HybridSpec(
        val algorithm: KemAlgorithm,
        val pqAlgorithm: KemAlgorithm,
        val traditionalElementSize: Int,
        val traditionalScalarSize: Int,
        val traditionalSeedSize: Int,
        val labelBytes: ByteArray,
        val isX25519: Boolean,
        val ecCurve: KmpClassicalCurves.WeierstrassCurve?,
    )

    private val HYBRID_SPECS: Map<KemAlgorithm, HybridSpec> =
        mapOf(
            KemAlgorithm.MLKEM768_P256 to
                HybridSpec(
                    algorithm = KemAlgorithm.MLKEM768_P256,
                    pqAlgorithm = KemAlgorithm.ML_KEM_768,
                    traditionalElementSize = 65,
                    traditionalScalarSize = 32,
                    traditionalSeedSize = 128,
                    labelBytes = "MLKEM768-P256".encodeToByteArray(),
                    isX25519 = false,
                    ecCurve = KmpClassicalCurves.P256,
                ),
            KemAlgorithm.MLKEM1024_P384 to
                HybridSpec(
                    algorithm = KemAlgorithm.MLKEM1024_P384,
                    pqAlgorithm = KemAlgorithm.ML_KEM_1024,
                    traditionalElementSize = 97,
                    traditionalScalarSize = 48,
                    traditionalSeedSize = 48,
                    labelBytes = "MLKEM1024-P384".encodeToByteArray(),
                    isX25519 = false,
                    ecCurve = KmpClassicalCurves.P384,
                ),
            KemAlgorithm.MLKEM768_X25519 to
                HybridSpec(
                    algorithm = KemAlgorithm.MLKEM768_X25519,
                    pqAlgorithm = KemAlgorithm.ML_KEM_768,
                    traditionalElementSize = 32,
                    traditionalScalarSize = 32,
                    traditionalSeedSize = 32,
                    labelBytes = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c),
                    isX25519 = true,
                    ecCurve = null,
                ),
        )

    private data class ExpandedHybridKey(
        val spec: HybridSpec,
        val pqDk: ByteArray,
        val tradScalarBytes: ByteArray,
        val ekT: ByteArray,
        val publicKeyBytes: ByteArray,
    )

    private fun expandHybridSeed(
        algorithm: KemAlgorithm,
        seed: ByteArray,
    ): ExpandedHybridKey {
        val spec = requireNotNull(HYBRID_SPECS[algorithm]) { "Unsupported hybrid KEM: ${algorithm.identifier}" }
        require(seed.size == algorithm.seedBytes) {
            "${algorithm.identifier} private seed must be ${algorithm.seedBytes} bytes, got ${seed.size}"
        }
        val seedFull = KmpHashesAndAeads.shake256(64 + spec.traditionalSeedSize, seed)
        val seedPq = seedFull.copyOfRange(0, 64)
        val seedT = seedFull.copyOfRange(64, seedFull.size)
        val (ekPq, dkPq) = keyGenInternal(spec.pqAlgorithm, seedPq)
        val tradScalar: ByteArray
        val ekT: ByteArray
        if (spec.isX25519) {
            tradScalar = seedT
            ekT = KmpClassicalCurves.x25519PublicFromPrivate(seedT)
        } else {
            val curve = requireNotNull(spec.ecCurve)
            tradScalar = rejectionSampleEcScalar(curve, seedT)
            ekT = KmpClassicalCurves.ecPublicFromPrivate(curve, tradScalar)
        }
        return ExpandedHybridKey(
            spec = spec,
            pqDk = dkPq,
            tradScalarBytes = tradScalar,
            ekT = ekT,
            publicKeyBytes = ekPq + ekT,
        )
    }

    private fun rejectionSampleEcScalar(
        curve: KmpClassicalCurves.WeierstrassCurve,
        seed: ByteArray,
    ): ByteArray {
        var offset = 0
        while (offset + curve.coordSize <= seed.size) {
            val candidate = seed.copyOfRange(offset, offset + curve.coordSize)
            val v = KmpBigInt.fromBytesBigEndian(candidate)
            if (!v.isZero && v < curve.n) return candidate
            offset += curve.coordSize
        }
        throw IllegalStateException("Rejection sampling exhausted ${curve.name} scalar seed")
    }

    private fun c2priCombiner(
        ssPq: ByteArray,
        ssT: ByteArray,
        ctT: ByteArray,
        ekT: ByteArray,
        labelBytes: ByteArray,
    ): ByteArray = KmpHashesAndAeads.sha3_256(ssPq, ssT, ctT, ekT, labelBytes)

    fun generateHybridOrPureKeyPair(algorithm: KemAlgorithm): Pair<ByteArray, ByteArray> {
        if (!algorithm.isHybrid) return generateKeyPair(algorithm)
        val seed = CryptographyRandom.nextBytes(algorithm.seedBytes)
        val expanded = expandHybridSeed(algorithm, seed)
        return expanded.publicKeyBytes to seed
    }

    fun normalizeHybridOrPureImportedPrivateKey(
        algorithm: KemAlgorithm,
        privateKeyBytes: ByteArray,
        publicKeyBytes: ByteArray? = null,
    ): Pair<ByteArray, ByteArray> {
        if (!algorithm.isHybrid) return normalizeImportedPrivateKey(algorithm, privateKeyBytes, publicKeyBytes)
        val expanded = expandHybridSeed(algorithm, privateKeyBytes)
        if (publicKeyBytes != null) {
            require(expanded.publicKeyBytes.contentEquals(publicKeyBytes)) {
                "Imported ${algorithm.identifier} public key bytes do not match private seed"
            }
        }
        return expanded.publicKeyBytes to privateKeyBytes.copyOf()
    }

    fun encapsulateHybridOrPure(
        algorithm: KemAlgorithm,
        publicKeyBytes: ByteArray,
    ): KemEncapsulationResult {
        if (!algorithm.isHybrid) return encapsulate(algorithm, publicKeyBytes)
        val spec = requireNotNull(HYBRID_SPECS[algorithm]) { "Unsupported hybrid KEM: ${algorithm.identifier}" }
        require(publicKeyBytes.size == algorithm.publicKeyBytes) {
            "${algorithm.identifier} encapsulation key must be ${algorithm.publicKeyBytes} bytes, got ${publicKeyBytes.size}"
        }
        val pqPubLen = spec.pqAlgorithm.publicKeyBytes
        val pqPubBytes = publicKeyBytes.copyOfRange(0, pqPubLen)
        val ekT = publicKeyBytes.copyOfRange(pqPubLen, publicKeyBytes.size)
        val pqEncap = encapsulate(spec.pqAlgorithm, pqPubBytes)
        val ctT: ByteArray
        val ssT: ByteArray
        if (spec.isX25519) {
            val ephSeed = CryptographyRandom.nextBytes(32)
            ctT = KmpClassicalCurves.x25519PublicFromPrivate(ephSeed)
            ssT = KmpClassicalCurves.x25519Agreement(ephSeed, ekT)
        } else {
            val curve = requireNotNull(spec.ecCurve)
            val ephD = KmpClassicalCurves.generateRandomEcScalar(curve)
            ctT = KmpClassicalCurves.ecPublicFromPrivate(curve, ephD)
            ssT = KmpClassicalCurves.ecdhAgreement(curve, ephD, ekT)
        }
        val ssH = c2priCombiner(pqEncap.sharedSecret, ssT, ctT, ekT, spec.labelBytes)
        return KemEncapsulationResult(ciphertext = pqEncap.ciphertext + ctT, sharedSecret = ssH)
    }

    fun decapsulateHybridOrPure(
        algorithm: KemAlgorithm,
        privateKeyBytes: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        if (!algorithm.isHybrid) return decapsulate(algorithm, privateKeyBytes, ciphertext)
        val spec = requireNotNull(HYBRID_SPECS[algorithm]) { "Unsupported hybrid KEM: ${algorithm.identifier}" }
        require(ciphertext.size == algorithm.ciphertextBytes) {
            "${algorithm.identifier} ciphertext must be ${algorithm.ciphertextBytes} bytes, got ${ciphertext.size}"
        }
        val expanded = expandHybridSeed(algorithm, privateKeyBytes)
        val pqCtLen = spec.pqAlgorithm.ciphertextBytes
        val ctPq = ciphertext.copyOfRange(0, pqCtLen)
        val ctT = ciphertext.copyOfRange(pqCtLen, ciphertext.size)
        val ssPq = decapsulate(spec.pqAlgorithm, expanded.pqDk, ctPq)
        val ssT =
            if (spec.isX25519) {
                KmpClassicalCurves.x25519Agreement(expanded.tradScalarBytes, ctT)
            } else {
                val curve = requireNotNull(spec.ecCurve)
                KmpClassicalCurves.ecdhAgreement(curve, expanded.tradScalarBytes, ctT)
            }
        return c2priCombiner(ssPq, ssT, ctT, expanded.ekT, spec.labelBytes)
    }
}

/** Minimal pure-Kotlin ASN.1 DER TLV reader for RFC 9881 / RFC 9909 / RFC 9935 PKCS#8 private key imports. */
internal object DerReader {
    data class Tlv(
        val tag: Int,
        val value: ByteArray,
        val end: Int,
    )

    fun readTlv(
        bytes: ByteArray,
        offset: Int,
    ): Tlv? {
        if (offset < 0 || offset > bytes.size - 2) return null
        val tag = bytes[offset].toInt() and 0xFF
        val lenByte = bytes[offset + 1].toInt() and 0xFF
        val len: Int
        val valStart: Int
        if (lenByte < 0x80) {
            len = lenByte
            valStart = offset + 2
        } else {
            val numLenBytes = lenByte and 0x7F
            if (numLenBytes == 0 || numLenBytes > 4 || offset + 2 + numLenBytes > bytes.size) return null
            // DER requires minimal-length encoding (first length byte must be non-zero, and value >= 0x80)
            val firstLenByte = bytes[offset + 2].toInt() and 0xFF
            if (firstLenByte == 0) return null
            var acc = 0L
            for (i in 0 until numLenBytes) {
                acc = (acc shl 8) or (bytes[offset + 2 + i].toLong() and 0xFFL)
            }
            if (acc < 0x80L || acc > Int.MAX_VALUE.toLong()) return null
            len = acc.toInt()
            valStart = offset + 2 + numLenBytes
        }
        if (len > bytes.size - valStart) return null
        val end = valStart + len
        return Tlv(tag = tag, value = bytes.copyOfRange(valStart, end), end = end)
    }
}
