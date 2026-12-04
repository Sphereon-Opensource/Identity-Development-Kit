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

/**
 * Pure Kotlin Multiplatform synchronous cryptographic hash, XOF, MAC, and AEAD primitives:
 * - FIPS 202: Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256 (streaming XOF)
 * - FIPS 180-4: SHA-256, SHA-384, SHA-512
 * - RFC 2104: HMAC-SHA256, HMAC-SHA384, HMAC-SHA512
 * - RFC 8017: MGF1-SHA256, MGF1-SHA512
 * - FIPS 197 + NIST SP 800-38D: AES-128-GCM, AES-256-GCM
 * - RFC 8439: ChaCha20-Poly1305
 *
 * Runs identically across JVM, JS, WasmJs, iOS (Arm64 / SimulatorArm64), and LinuxX64 with zero
 * platform-async dependencies.
 */
internal object KmpHashesAndAeads {
    // =========================== Constant-Time Helpers ===========================

    fun constantTimeEquals(
        a: ByteArray,
        b: ByteArray,
    ): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    fun concat(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var offset = 0
        for (p in parts) {
            p.copyInto(out, offset)
            offset += p.size
        }
        return out
    }

    // =========================== FIPS 202: Keccak-f[1600] ===========================

    private val KECCAK_RC =
        longArrayOf(
            0x0000000000000001L, 0x0000000000008082L, -0x7fffffffffff7f76L, -0x7fffffff7fff8000L,
            0x000000000000808bL, 0x0000000080000001L, -0x7fffffff7fff7f7fL, -0x7fffffffffff7ff7L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, -0x7fffffffffffff75L, -0x7fffffffffff7f77L, -0x7fffffffffff7ffdL,
            -0x7fffffffffff7ffeL, -0x7fffffffffffff80L, 0x000000000000800aL, -0x7fffffff7ffffff6L,
            -0x7fffffff7fff7f7fL, -0x7fffffffffff7f80L, 0x0000000080000001L, -0x7fffffff7fff7ff8L,
        )

    private val KECCAK_RHO =
        intArrayOf(
            0, 1, 62, 28, 27,
            36, 44, 6, 55, 20,
            3, 10, 43, 25, 39,
            41, 45, 15, 21, 8,
            18, 2, 61, 56, 14,
        )

    private val KECCAK_PI =
        intArrayOf(
            0, 6, 12, 18, 24,
            3, 9, 10, 16, 22,
            1, 7, 13, 19, 20,
            4, 5, 11, 17, 23,
            2, 8, 14, 15, 21,
        )

    private fun keccakF1600(state: LongArray) {
        val c = LongArray(5)
        val b = LongArray(25)
        for (round in 0 until 24) {
            // Theta
            for (x in 0 until 5) {
                c[x] = state[x] xor state[x + 5] xor state[x + 10] xor state[x + 15] xor state[x + 20]
            }
            for (x in 0 until 5) {
                val d = c[(x + 4) % 5] xor c[(x + 1) % 5].rotateLeft(1)
                for (y in 0 until 25 step 5) {
                    state[x + y] = state[x + y] xor d
                }
            }
            // Rho and Pi
            for (i in 0 until 25) {
                val x = i % 5
                val y = i / 5
                val newX = y
                val newY = (2 * x + 3 * y) % 5
                b[newX + 5 * newY] = state[i].rotateLeft(KECCAK_RHO[i])
            }
            // Chi
            for (y in 0 until 25 step 5) {
                for (x in 0 until 5) {
                    state[x + y] = b[x + y] xor (b[(x + 1) % 5 + y].inv() and b[(x + 2) % 5 + y])
                }
            }
            // Iota
            state[0] = state[0] xor KECCAK_RC[round]
        }
    }

    /** Streaming FIPS 202 Keccak sponge supporting SHA3-256, SHA3-512, SHAKE128, and SHAKE256. */
    class KeccakSponge(
        private val rateBytes: Int,
        private val domainSuffix: Byte,
    ) {
        private val state = LongArray(25)
        private val block = ByteArray(rateBytes)
        private var pos = 0
        private var squeezing = false

        fun update(
            input: ByteArray,
            offset: Int = 0,
            length: Int = input.size - offset,
        ): KeccakSponge {
            require(!squeezing) { "Cannot absorb after squeezing has started" }
            var idx = offset
            val end = offset + length
            while (idx < end) {
                val take = minOf(rateBytes - pos, end - idx)
                input.copyInto(block, pos, idx, idx + take)
                pos += take
                idx += take
                if (pos == rateBytes) {
                    absorbBlock()
                    pos = 0
                }
            }
            return this
        }

        fun updateByte(b: Byte): KeccakSponge {
            require(!squeezing) { "Cannot absorb after squeezing has started" }
            block[pos++] = b
            if (pos == rateBytes) {
                absorbBlock()
                pos = 0
            }
            return this
        }

        private fun finishAbsorb() {
            if (squeezing) return
            for (i in pos until rateBytes) {
                block[i] = 0
            }
            block[pos] = (block[pos].toInt() xor domainSuffix.toInt()).toByte()
            block[rateBytes - 1] = (block[rateBytes - 1].toInt() xor 0x80).toByte()
            absorbBlock()
            extractBlock()
            pos = 0
            squeezing = true
        }

        fun squeeze(
            out: ByteArray,
            offset: Int = 0,
            length: Int = out.size - offset,
        ) {
            finishAbsorb()
            var idx = offset
            val end = offset + length
            while (idx < end) {
                if (pos == rateBytes) {
                    keccakF1600(state)
                    extractBlock()
                    pos = 0
                }
                val take = minOf(rateBytes - pos, end - idx)
                block.copyInto(out, idx, pos, pos + take)
                pos += take
                idx += take
            }
        }

        fun squeeze(length: Int): ByteArray {
            val out = ByteArray(length)
            squeeze(out, 0, length)
            return out
        }

        private fun absorbBlock() {
            val lanes = rateBytes ushr 3
            for (i in 0 until lanes) {
                val b0 = block[i * 8].toLong() and 0xFFL
                val b1 = (block[i * 8 + 1].toLong() and 0xFFL) shl 8
                val b2 = (block[i * 8 + 2].toLong() and 0xFFL) shl 16
                val b3 = (block[i * 8 + 3].toLong() and 0xFFL) shl 24
                val b4 = (block[i * 8 + 4].toLong() and 0xFFL) shl 32
                val b5 = (block[i * 8 + 5].toLong() and 0xFFL) shl 40
                val b6 = (block[i * 8 + 6].toLong() and 0xFFL) shl 48
                val b7 = (block[i * 8 + 7].toLong() and 0xFFL) shl 56
                state[i] = state[i] xor (b0 or b1 or b2 or b3 or b4 or b5 or b6 or b7)
            }
            keccakF1600(state)
        }

        private fun extractBlock() {
            val lanes = rateBytes ushr 3
            for (i in 0 until lanes) {
                val v = state[i]
                block[i * 8] = (v and 0xFFL).toByte()
                block[i * 8 + 1] = ((v ushr 8) and 0xFFL).toByte()
                block[i * 8 + 2] = ((v ushr 16) and 0xFFL).toByte()
                block[i * 8 + 3] = ((v ushr 24) and 0xFFL).toByte()
                block[i * 8 + 4] = ((v ushr 32) and 0xFFL).toByte()
                block[i * 8 + 5] = ((v ushr 40) and 0xFFL).toByte()
                block[i * 8 + 6] = ((v ushr 48) and 0xFFL).toByte()
                block[i * 8 + 7] = ((v ushr 56) and 0xFFL).toByte()
            }
        }
    }

    fun shake128Xof(): KeccakSponge = KeccakSponge(rateBytes = 168, domainSuffix = 0x1F)

    fun shake256Xof(): KeccakSponge = KeccakSponge(rateBytes = 136, domainSuffix = 0x1F)

    fun sha3_256(vararg inputs: ByteArray): ByteArray {
        val sponge = KeccakSponge(rateBytes = 136, domainSuffix = 0x06)
        for (input in inputs) sponge.update(input)
        return sponge.squeeze(32)
    }

    fun sha3_512(vararg inputs: ByteArray): ByteArray {
        val sponge = KeccakSponge(rateBytes = 72, domainSuffix = 0x06)
        for (input in inputs) sponge.update(input)
        return sponge.squeeze(64)
    }

    fun shake128(
        outputLength: Int,
        vararg inputs: ByteArray,
    ): ByteArray {
        val sponge = shake128Xof()
        for (input in inputs) sponge.update(input)
        return sponge.squeeze(outputLength)
    }

    fun shake256(
        outputLength: Int,
        vararg inputs: ByteArray,
    ): ByteArray {
        val sponge = shake256Xof()
        for (input in inputs) sponge.update(input)
        return sponge.squeeze(outputLength)
    }

    // =========================== FIPS 180-4: SHA-256 ===========================

    private val SHA256_K =
        intArrayOf(
            0x428a2f98, 0x71374491, -0x4a3f0431, -0x164a245b, 0x3956c25b, 0x59f111f1, -0x6dc07d5c, -0x54e3a12b,
            -0x27f85568, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, -0x7f214e02, -0x6423f959, -0x3e640e8c,
            -0x1b64963f, -0x1041b87a, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            -0x67c1aeae, -0x57ce3993, -0x4ffcd838, -0x40a68039, -0x391ff40d, -0x2a586eb9, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, -0x7e3d36d2, -0x6d8dd37b,
            -0x5d40175f, -0x57e599b5, -0x3db47490, -0x3893ae5d, -0x2e6d17e7, -0x2966f9dc, -0x0bf1ca7b, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, -0x7b3787ec, -0x7338fdf8, -0x6f410006, -0x5baf9315, -0x41065c09, -0x398e870e,
        )

    fun sha256(vararg inputs: ByteArray): ByteArray {
        val totalLen = inputs.sumOf { it.size }
        val padLen = ((56 - (totalLen + 1) % 64) + 64) % 64
        val msg = ByteArray(totalLen + 1 + padLen + 8)
        var offset = 0
        for (p in inputs) {
            p.copyInto(msg, offset)
            offset += p.size
        }
        msg[offset] = 0x80.toByte()
        val bitLen = totalLen.toLong() * 8L
        for (i in 0 until 8) {
            msg[msg.size - 8 + i] = ((bitLen ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }

        var h0 = 0x6a09e667
        var h1 = -0x4498517b
        var h2 = 0x3c6ef372
        var h3 = -0x5ab00ac6
        var h4 = 0x510e527f
        var h5 = -0x64fa9774
        var h6 = 0x1f83d9ab
        var h7 = 0x5be0cd19

        val w = IntArray(64)
        var blk = 0
        while (blk < msg.size) {
            for (i in 0 until 16) {
                val j = blk + i * 4
                w[i] =
                    ((msg[j].toInt() and 0xFF) shl 24) or
                        ((msg[j + 1].toInt() and 0xFF) shl 16) or
                        ((msg[j + 2].toInt() and 0xFF) shl 8) or
                        (msg[j + 3].toInt() and 0xFF)
            }
            for (i in 16 until 64) {
                val s0 = w[i - 15].rotateRight(7) xor w[i - 15].rotateRight(18) xor (w[i - 15] ushr 3)
                val s1 = w[i - 2].rotateRight(17) xor w[i - 2].rotateRight(19) xor (w[i - 2] ushr 10)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }
            var a = h0
            var b = h1
            var c = h2
            var d = h3
            var e = h4
            var f = h5
            var g = h6
            var h = h7
            for (i in 0 until 64) {
                val s1 = e.rotateRight(6) xor e.rotateRight(11) xor e.rotateRight(25)
                val ch = (e and f) xor (e.inv() and g)
                val temp1 = h + s1 + ch + SHA256_K[i] + w[i]
                val s0 = a.rotateRight(2) xor a.rotateRight(13) xor a.rotateRight(22)
                val maj = (a and b) xor (a and c) xor (b and c)
                val temp2 = s0 + maj
                h = g
                g = f
                f = e
                e = d + temp1
                d = c
                c = b
                b = a
                a = temp1 + temp2
            }
            h0 += a
            h1 += b
            h2 += c
            h3 += d
            h4 += e
            h5 += f
            h6 += g
            h7 += h
            blk += 64
        }
        val out = ByteArray(32)
        val hs = intArrayOf(h0, h1, h2, h3, h4, h5, h6, h7)
        for (i in 0 until 8) {
            val v = hs[i]
            out[i * 4] = (v ushr 24).toByte()
            out[i * 4 + 1] = (v ushr 16).toByte()
            out[i * 4 + 2] = (v ushr 8).toByte()
            out[i * 4 + 3] = v.toByte()
        }
        return out
    }

    // =========================== FIPS 180-4: SHA-384 & SHA-512 ===========================

    private val SHA512_K =
        longArrayOf(
            0x428a2f98d728ae22L, 0x7137449123ef65cdL, -0x4a3f043013b2c4d1L, -0x164a245a7e762444L,
            0x3956c25bf348b538L, 0x59f111f1b605d019L, -0x6dc07d5b50e6b065L, -0x54e3a12a25927ee8L,
            -0x27f855675cfcfdbeL, 0x12835b0145706fbeL, 0x243185be4ee4b28cL, 0x550c7dc3d5ffb4e2L,
            0x72be5d74f27b896fL, -0x7f214e01c4e9694fL, -0x6423f958da38edcbL, -0x3e640e8b3096d96cL,
            -0x1b64963e610eb52eL, -0x1041b879c7b0da1dL, 0x0fc19dc68b8cd5b5L, 0x240ca1cc77ac9c65L,
            0x2de92c6f592b0275L, 0x4a7484aa6ea6e483L, 0x5cb0a9dcbd41fbd4L, 0x76f988da831153b5L,
            -0x67c1aead11992055L, -0x57ce3992d24bcdf0L, -0x4ffcd8376704dec1L, -0x40a680384110f11cL,
            -0x391ff40cc257703eL, -0x2a586eb86cf558dbL, 0x06ca6351e003826fL, 0x142929670a0e6e70L,
            0x27b70a8546d22ffcL, 0x2e1b21385c26c926L, 0x4d2c6dfc5ac42aedL, 0x53380d139d95b3dfL,
            0x650a73548baf63deL, 0x766a0abb3c77b2a8L, -0x7e3d36d1b812511aL, -0x6d8dd37aeb7dcac5L,
            -0x5d40175eb30efc9cL, -0x57e599b443bdcfffL, -0x3db4748f2f07686fL, -0x3893ae5cf9ab41d0L,
            -0x2e6d17e62910ade8L, -0x2966f9dbaa9a56f0L, -0x0bf1ca7aa88edfd6L, 0x106aa07032bbd1b8L,
            0x19a4c116b8d2d0c8L, 0x1e376c085141ab53L, 0x2748774cdf8eeb99L, 0x34b0bcb5e19b48a8L,
            0x391c0cb3c5c95a63L, 0x4ed8aa4ae3418acbL, 0x5b9cca4f7763e373L, 0x682e6ff3d6b2b8a3L,
            0x748f82ee5defb2fcL, 0x78a5636f43172f60L, -0x7b3787eb5e0f548eL, -0x7338fdf7e59bc614L,
            -0x6f410005dc9ce1d8L, -0x5baf9314217d4217L, -0x41065c084d3986ebL, -0x398e870d1c8dacd5L,
            -0x35d8c13115d99e64L, -0x2e794738de3f3df9L, -0x15258229321f14e2L, -0x0a82b08011912e88L,
            0x06f067aa72176fbaL, 0x0a637dc5a2c898a6L, 0x113f9804bef90daeL, 0x1b710b35131c471bL,
            0x28db77f523047d84L, 0x32caab7b40c72493L, 0x3c9ebe0a15c9bebcL, 0x431d67c49c100d4cL,
            0x4cc5d4becb3e42b6L, 0x597f299cfc657e2aL, 0x5fcb6fab3ad6faecL, 0x6c44198c4a475817L,
        )

    private fun sha512Family(
        iv: LongArray,
        outputBytes: Int,
        vararg inputs: ByteArray,
    ): ByteArray {
        val totalLen = inputs.sumOf { it.size }
        val padLen = ((112 - (totalLen + 1) % 128) + 128) % 128
        val msg = ByteArray(totalLen + 1 + padLen + 16)
        var offset = 0
        for (p in inputs) {
            p.copyInto(msg, offset)
            offset += p.size
        }
        msg[offset] = 0x80.toByte()
        val bitLen = totalLen.toLong() * 8L
        for (i in 0 until 8) {
            msg[msg.size - 8 + i] = ((bitLen ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }

        var h0 = iv[0]
        var h1 = iv[1]
        var h2 = iv[2]
        var h3 = iv[3]
        var h4 = iv[4]
        var h5 = iv[5]
        var h6 = iv[6]
        var h7 = iv[7]

        val w = LongArray(80)
        var blk = 0
        while (blk < msg.size) {
            for (i in 0 until 16) {
                val j = blk + i * 8
                w[i] =
                    ((msg[j].toLong() and 0xFFL) shl 56) or
                        ((msg[j + 1].toLong() and 0xFFL) shl 48) or
                        ((msg[j + 2].toLong() and 0xFFL) shl 40) or
                        ((msg[j + 3].toLong() and 0xFFL) shl 32) or
                        ((msg[j + 4].toLong() and 0xFFL) shl 24) or
                        ((msg[j + 5].toLong() and 0xFFL) shl 16) or
                        ((msg[j + 6].toLong() and 0xFFL) shl 8) or
                        (msg[j + 7].toLong() and 0xFFL)
            }
            for (i in 16 until 80) {
                val s0 = w[i - 15].rotateRight(1) xor w[i - 15].rotateRight(8) xor (w[i - 15] ushr 7)
                val s1 = w[i - 2].rotateRight(19) xor w[i - 2].rotateRight(61) xor (w[i - 2] ushr 6)
                w[i] = w[i - 16] + s0 + w[i - 7] + s1
            }
            var a = h0
            var b = h1
            var c = h2
            var d = h3
            var e = h4
            var f = h5
            var g = h6
            var h = h7
            for (i in 0 until 80) {
                val s1 = e.rotateRight(14) xor e.rotateRight(18) xor e.rotateRight(41)
                val ch = (e and f) xor (e.inv() and g)
                val temp1 = h + s1 + ch + SHA512_K[i] + w[i]
                val s0 = a.rotateRight(28) xor a.rotateRight(34) xor a.rotateRight(39)
                val maj = (a and b) xor (a and c) xor (b and c)
                val temp2 = s0 + maj
                h = g
                g = f
                f = e
                e = d + temp1
                d = c
                c = b
                b = a
                a = temp1 + temp2
            }
            h0 += a
            h1 += b
            h2 += c
            h3 += d
            h4 += e
            h5 += f
            h6 += g
            h7 += h
            blk += 128
        }
        val hs = longArrayOf(h0, h1, h2, h3, h4, h5, h6, h7)
        val out = ByteArray(outputBytes)
        for (i in 0 until outputBytes / 8) {
            val v = hs[i]
            out[i * 8] = (v ushr 56).toByte()
            out[i * 8 + 1] = (v ushr 48).toByte()
            out[i * 8 + 2] = (v ushr 40).toByte()
            out[i * 8 + 3] = (v ushr 32).toByte()
            out[i * 8 + 4] = (v ushr 24).toByte()
            out[i * 8 + 5] = (v ushr 16).toByte()
            out[i * 8 + 6] = (v ushr 8).toByte()
            out[i * 8 + 7] = v.toByte()
        }
        return out
    }

    private val SHA384_IV =
        longArrayOf(
            -0x344462a23efa6128L, 0x629a292a367cd507L, -0x6ea6fea5cf8f22e9L, 0x152fecd8f70e5939L,
            0x67332667ffc00b31L, -0x714bb57897a7eaefL, -0x24f3d1f29b067059L, 0x47b5481dbefa4fa4L,
        )

    private val SHA512_IV =
        longArrayOf(
            0x6a09e667f3bcc908L, -0x4498517a7b3558c5L, 0x3c6ef372fe94f82bL, -0x5ab00ac5a0e2c90fL,
            0x510e527fade682d1L, -0x64fa9773d4c193e1L, 0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L,
        )

    fun sha384(vararg inputs: ByteArray): ByteArray = sha512Family(SHA384_IV, 48, *inputs)

    fun sha512(vararg inputs: ByteArray): ByteArray = sha512Family(SHA512_IV, 64, *inputs)

    // =========================== RFC 2104: HMAC ===========================

    private fun hmacGeneric(
        blockSize: Int,
        hashFn: (ByteArray, ByteArray) -> ByteArray,
        hashSingle: (ByteArray) -> ByteArray,
        key: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val k = if (key.size > blockSize) hashSingle(key) else key
        val oPad = ByteArray(blockSize) { 0x5C }
        val iPad = ByteArray(blockSize) { 0x36 }
        for (i in k.indices) {
            oPad[i] = (oPad[i].toInt() xor k[i].toInt()).toByte()
            iPad[i] = (iPad[i].toInt() xor k[i].toInt()).toByte()
        }
        val inner = hashFn(iPad, data)
        return hashFn(oPad, inner)
    }

    fun hmacSha256(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray = hmacGeneric(64, { a, b -> sha256(a, b) }, { sha256(it) }, key, data)

    fun hmacSha384(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray = hmacGeneric(128, { a, b -> sha384(a, b) }, { sha384(it) }, key, data)

    fun hmacSha512(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray = hmacGeneric(128, { a, b -> sha512(a, b) }, { sha512(it) }, key, data)

    fun mgf1Sha256(
        seed: ByteArray,
        length: Int,
    ): ByteArray = mgf1(seed, length, 32) { a, b -> sha256(a, b) }

    fun mgf1Sha512(
        seed: ByteArray,
        length: Int,
    ): ByteArray = mgf1(seed, length, 64) { a, b -> sha512(a, b) }

    private fun mgf1(
        seed: ByteArray,
        length: Int,
        hashLen: Int,
        hashFn: (ByteArray, ByteArray) -> ByteArray,
    ): ByteArray {
        val out = ByteArray(length)
        var offset = 0
        var counter = 0
        val ctrBytes = ByteArray(4)
        while (offset < length) {
            ctrBytes[0] = (counter ushr 24).toByte()
            ctrBytes[1] = (counter ushr 16).toByte()
            ctrBytes[2] = (counter ushr 8).toByte()
            ctrBytes[3] = counter.toByte()
            val block = hashFn(seed, ctrBytes)
            val take = minOf(hashLen, length - offset)
            block.copyInto(out, offset, 0, take)
            offset += take
            counter++
        }
        return out
    }

    // =========================== FIPS 197 + SP 800-38D: AES-GCM ===========================

    private val AES_SBOX =
        intArrayOf(
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
        )

    private val AES_RCON = intArrayOf(0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)

    private fun xtime(b: Int): Int = ((b shl 1) xor (if ((b and 0x80) != 0) 0x1b else 0)) and 0xFF

    private fun aesExpandKey(key: ByteArray): IntArray {
        val nk = key.size / 4
        val nr = nk + 6
        val w = IntArray(4 * (nr + 1))
        for (i in 0 until nk) {
            w[i] =
                ((key[4 * i].toInt() and 0xFF) shl 24) or
                    ((key[4 * i + 1].toInt() and 0xFF) shl 16) or
                    ((key[4 * i + 2].toInt() and 0xFF) shl 8) or
                    (key[4 * i + 3].toInt() and 0xFF)
        }
        for (i in nk until w.size) {
            var temp = w[i - 1]
            if (i % nk == 0) {
                val rot = (temp shl 8) or (temp ushr 24)
                val sub =
                    (AES_SBOX[(rot ushr 24) and 0xFF] shl 24) or
                        (AES_SBOX[(rot ushr 16) and 0xFF] shl 16) or
                        (AES_SBOX[(rot ushr 8) and 0xFF] shl 8) or
                        AES_SBOX[rot and 0xFF]
                temp = sub xor (AES_RCON[i / nk] shl 24)
            } else if (nk > 6 && i % nk == 4) {
                temp =
                    (AES_SBOX[(temp ushr 24) and 0xFF] shl 24) or
                        (AES_SBOX[(temp ushr 16) and 0xFF] shl 16) or
                        (AES_SBOX[(temp ushr 8) and 0xFF] shl 8) or
                        AES_SBOX[temp and 0xFF]
            }
            w[i] = w[i - nk] xor temp
        }
        return w
    }

    private fun aesEncryptBlock(
        roundKeys: IntArray,
        input: ByteArray,
    ): ByteArray {
        val nr = roundKeys.size / 4 - 1
        val s = IntArray(16) { input[it].toInt() and 0xFF }
        fun addRoundKey(round: Int) {
            for (c in 0 until 4) {
                val rk = roundKeys[round * 4 + c]
                s[c * 4] = s[c * 4] xor ((rk ushr 24) and 0xFF)
                s[c * 4 + 1] = s[c * 4 + 1] xor ((rk ushr 16) and 0xFF)
                s[c * 4 + 2] = s[c * 4 + 2] xor ((rk ushr 8) and 0xFF)
                s[c * 4 + 3] = s[c * 4 + 3] xor (rk and 0xFF)
            }
        }
        addRoundKey(0)
        for (round in 1..nr) {
            for (i in 0 until 16) s[i] = AES_SBOX[s[i]]
            // ShiftRows (column-major layout: index = col*4 + row)
            var t = s[1]
            s[1] = s[5]
            s[5] = s[9]
            s[9] = s[13]
            s[13] = t
            t = s[2]
            s[2] = s[10]
            s[10] = t
            t = s[6]
            s[6] = s[14]
            s[14] = t
            t = s[15]
            s[15] = s[11]
            s[11] = s[7]
            s[7] = s[3]
            s[3] = t
            if (round < nr) {
                for (c in 0 until 4) {
                    val i = c * 4
                    val a0 = s[i]
                    val a1 = s[i + 1]
                    val a2 = s[i + 2]
                    val a3 = s[i + 3]
                    val u = a0 xor a1 xor a2 xor a3
                    s[i] = a0 xor u xor xtime(a0 xor a1)
                    s[i + 1] = a1 xor u xor xtime(a1 xor a2)
                    s[i + 2] = a2 xor u xor xtime(a2 xor a3)
                    s[i + 3] = a3 xor u xor xtime(a3 xor a0)
                }
            }
            addRoundKey(round)
        }
        return ByteArray(16) { s[it].toByte() }
    }

    private fun ghashMultiply(
        x: ByteArray,
        h: ByteArray,
    ): ByteArray {
        val z = ByteArray(16)
        val v = h.copyOf()
        for (i in 0 until 128) {
            if (((x[i ushr 3].toInt() ushr (7 - (i and 7))) and 1) != 0) {
                for (j in 0 until 16) {
                    z[j] = (z[j].toInt() xor v[j].toInt()).toByte()
                }
            }
            val lsb = v[15].toInt() and 1
            var carry = 0
            for (j in 0 until 16) {
                val cur = v[j].toInt() and 0xFF
                v[j] = ((cur ushr 1) or carry).toByte()
                carry = (cur and 1) shl 7
            }
            if (lsb != 0) {
                v[0] = (v[0].toInt() xor 0xE1).toByte()
            }
        }
        return z
    }

    private fun ghash(
        h: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        var y = ByteArray(16)
        fun updateBlocks(data: ByteArray) {
            var offset = 0
            while (offset < data.size) {
                val take = minOf(16, data.size - offset)
                for (i in 0 until take) {
                    y[i] = (y[i].toInt() xor data[offset + i].toInt()).toByte()
                }
                y = ghashMultiply(y, h)
                offset += take
            }
        }
        updateBlocks(aad)
        updateBlocks(ciphertext)
        val lenBlock = ByteArray(16)
        val aadBits = aad.size.toLong() * 8L
        val ctBits = ciphertext.size.toLong() * 8L
        for (i in 0 until 8) {
            lenBlock[i] = ((aadBits ushr ((7 - i) * 8)) and 0xFFL).toByte()
            lenBlock[8 + i] = ((ctBits ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }
        for (i in 0 until 16) y[i] = (y[i].toInt() xor lenBlock[i].toInt()).toByte()
        return ghashMultiply(y, h)
    }

    private fun inc32(counter: ByteArray) {
        var c =
            ((counter[12].toInt() and 0xFF) shl 24) or
                ((counter[13].toInt() and 0xFF) shl 16) or
                ((counter[14].toInt() and 0xFF) shl 8) or
                (counter[15].toInt() and 0xFF)
        c += 1
        counter[12] = (c ushr 24).toByte()
        counter[13] = (c ushr 16).toByte()
        counter[14] = (c ushr 8).toByte()
        counter[15] = c.toByte()
    }

    private fun gctr(
        roundKeys: IntArray,
        icb: ByteArray,
        input: ByteArray,
    ): ByteArray {
        if (input.isEmpty()) return ByteArray(0)
        val out = ByteArray(input.size)
        val cb = icb.copyOf()
        var offset = 0
        while (offset < input.size) {
            val stream = aesEncryptBlock(roundKeys, cb)
            val take = minOf(16, input.size - offset)
            for (i in 0 until take) {
                out[offset + i] = (input[offset + i].toInt() xor stream[i].toInt()).toByte()
            }
            inc32(cb)
            offset += take
        }
        return out
    }

    fun aesGcmEncrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        require(key.size == 16 || key.size == 32) { "AES-GCM key must be 16 or 32 bytes" }
        require(nonce.size == 12) { "AES-GCM nonce must be 12 bytes" }
        val roundKeys = aesExpandKey(key)
        val h = aesEncryptBlock(roundKeys, ByteArray(16))
        val j0 = ByteArray(16)
        nonce.copyInto(j0)
        j0[15] = 1
        val cb = j0.copyOf()
        inc32(cb)
        val ciphertext = gctr(roundKeys, cb, plaintext)
        val s = ghash(h, aad, ciphertext)
        val tag = gctr(roundKeys, j0, s)
        return ciphertext + tag
    }

    fun aesGcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray {
        require(key.size == 16 || key.size == 32) { "AES-GCM key must be 16 or 32 bytes" }
        require(nonce.size == 12) { "AES-GCM nonce must be 12 bytes" }
        require(ciphertextWithTag.size >= 16) { "AES-GCM ciphertext too short" }
        val roundKeys = aesExpandKey(key)
        val h = aesEncryptBlock(roundKeys, ByteArray(16))
        val j0 = ByteArray(16)
        nonce.copyInto(j0)
        j0[15] = 1
        val ctLen = ciphertextWithTag.size - 16
        val ciphertext = ciphertextWithTag.copyOfRange(0, ctLen)
        val tag = ciphertextWithTag.copyOfRange(ctLen, ciphertextWithTag.size)
        val s = ghash(h, aad, ciphertext)
        val expectedTag = gctr(roundKeys, j0, s)
        if (!constantTimeEquals(tag, expectedTag)) {
            throw IllegalStateException("AES-GCM authentication tag verification failed")
        }
        val cb = j0.copyOf()
        inc32(cb)
        return gctr(roundKeys, cb, ciphertext)
    }

    // =========================== RFC 8439: ChaCha20-Poly1305 ===========================

    private fun quarterRound(
        st: IntArray,
        a: Int,
        b: Int,
        c: Int,
        d: Int,
    ) {
        st[a] += st[b]
        st[d] = (st[d] xor st[a]).rotateLeft(16)
        st[c] += st[d]
        st[b] = (st[b] xor st[c]).rotateLeft(12)
        st[a] += st[b]
        st[d] = (st[d] xor st[a]).rotateLeft(8)
        st[c] += st[d]
        st[b] = (st[b] xor st[c]).rotateLeft(7)
    }

    private fun leInt(
        b: ByteArray,
        off: Int,
    ): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun chacha20Block(
        key: ByteArray,
        counter: Int,
        nonce: ByteArray,
    ): ByteArray {
        val init =
            intArrayOf(
                0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
                leInt(key, 0), leInt(key, 4), leInt(key, 8), leInt(key, 12),
                leInt(key, 16), leInt(key, 20), leInt(key, 24), leInt(key, 28),
                counter, leInt(nonce, 0), leInt(nonce, 4), leInt(nonce, 8),
            )
        val st = init.copyOf()
        for (i in 0 until 10) {
            quarterRound(st, 0, 4, 8, 12)
            quarterRound(st, 1, 5, 9, 13)
            quarterRound(st, 2, 6, 10, 14)
            quarterRound(st, 3, 7, 11, 15)
            quarterRound(st, 0, 5, 10, 15)
            quarterRound(st, 1, 6, 11, 12)
            quarterRound(st, 2, 7, 8, 13)
            quarterRound(st, 3, 4, 9, 14)
        }
        val out = ByteArray(64)
        for (i in 0 until 16) {
            val v = st[i] + init[i]
            out[i * 4] = (v and 0xFF).toByte()
            out[i * 4 + 1] = ((v ushr 8) and 0xFF).toByte()
            out[i * 4 + 2] = ((v ushr 16) and 0xFF).toByte()
            out[i * 4 + 3] = ((v ushr 24) and 0xFF).toByte()
        }
        return out
    }

    private fun chacha20Xor(
        key: ByteArray,
        initialCounter: Int,
        nonce: ByteArray,
        input: ByteArray,
    ): ByteArray {
        val out = ByteArray(input.size)
        var offset = 0
        var counter = initialCounter
        while (offset < input.size) {
            val block = chacha20Block(key, counter++, nonce)
            val take = minOf(64, input.size - offset)
            for (i in 0 until take) {
                out[offset + i] = (input[offset + i].toInt() xor block[i].toInt()).toByte()
            }
            offset += take
        }
        return out
    }

    private val POLY1305_P = KmpBigInt.ONE.shiftLeft(130) - KmpBigInt.fromInt(5)

    private fun poly1305Mac(
        otk: ByteArray,
        msg: ByteArray,
    ): ByteArray {
        val rBytes = otk.copyOfRange(0, 16)
        // Clamp r per RFC 8439 §2.5
        rBytes[3] = (rBytes[3].toInt() and 0x0F).toByte()
        rBytes[7] = (rBytes[7].toInt() and 0x0F).toByte()
        rBytes[11] = (rBytes[11].toInt() and 0x0F).toByte()
        rBytes[15] = (rBytes[15].toInt() and 0x0F).toByte()
        rBytes[4] = (rBytes[4].toInt() and 0xFC).toByte()
        rBytes[8] = (rBytes[8].toInt() and 0xFC).toByte()
        rBytes[12] = (rBytes[12].toInt() and 0xFC).toByte()
        val r = KmpBigInt.fromBytesLittleEndian(rBytes)
        val s = KmpBigInt.fromBytesLittleEndian(otk.copyOfRange(16, 32))

        var acc = KmpBigInt.ZERO
        var offset = 0
        while (offset < msg.size) {
            val take = minOf(16, msg.size - offset)
            val blk = ByteArray(take + 1)
            msg.copyInto(blk, 0, offset, offset + take)
            blk[take] = 0x01
            val n = KmpBigInt.fromBytesLittleEndian(blk)
            acc = (acc + n).modMul(r, POLY1305_P)
            offset += take
        }
        val tag = (acc + s).toFixedBytesLittleEndian(17)
        return tag.copyOfRange(0, 16)
    }

    private fun poly1305AeadInput(
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        val aadPad = (16 - (aad.size % 16)) % 16
        val ctPad = (16 - (ciphertext.size % 16)) % 16
        val out = ByteArray(aad.size + aadPad + ciphertext.size + ctPad + 16)
        aad.copyInto(out, 0)
        ciphertext.copyInto(out, aad.size + aadPad)
        val lenOff = aad.size + aadPad + ciphertext.size + ctPad
        val aadLen = aad.size.toLong()
        val ctLen = ciphertext.size.toLong()
        for (i in 0 until 8) {
            out[lenOff + i] = ((aadLen ushr (i * 8)) and 0xFFL).toByte()
            out[lenOff + 8 + i] = ((ctLen ushr (i * 8)) and 0xFFL).toByte()
        }
        return out
    }

    fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        require(key.size == 32) { "ChaCha20-Poly1305 key must be 32 bytes" }
        require(nonce.size == 12) { "ChaCha20-Poly1305 nonce must be 12 bytes" }
        val otk = chacha20Block(key, 0, nonce).copyOfRange(0, 32)
        val ciphertext = chacha20Xor(key, 1, nonce, plaintext)
        val tag = poly1305Mac(otk, poly1305AeadInput(aad, ciphertext))
        return ciphertext + tag
    }

    fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray {
        require(key.size == 32) { "ChaCha20-Poly1305 key must be 32 bytes" }
        require(nonce.size == 12) { "ChaCha20-Poly1305 nonce must be 12 bytes" }
        require(ciphertextWithTag.size >= 16) { "ChaCha20-Poly1305 ciphertext too short" }
        val otk = chacha20Block(key, 0, nonce).copyOfRange(0, 32)
        val ctLen = ciphertextWithTag.size - 16
        val ciphertext = ciphertextWithTag.copyOfRange(0, ctLen)
        val tag = ciphertextWithTag.copyOfRange(ctLen, ciphertextWithTag.size)
        val expectedTag = poly1305Mac(otk, poly1305AeadInput(aad, ciphertext))
        if (!constantTimeEquals(tag, expectedTag)) {
            throw IllegalStateException("ChaCha20-Poly1305 authentication tag verification failed")
        }
        return chacha20Xor(key, 1, nonce, ciphertext)
    }
}
