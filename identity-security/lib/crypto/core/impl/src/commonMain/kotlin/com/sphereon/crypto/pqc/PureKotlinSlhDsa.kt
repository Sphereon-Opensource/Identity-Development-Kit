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
 * Pure Kotlin Multiplatform FIPS 205 SLH-DSA implementation covering all 12 standardized parameter
 * sets (`SLH-DSA-SHA2-{128,192,256}{s,f}` and `SLH-DSA-SHAKE-{128,192,256}{s,f}`).
 *
 * Bit-for-bit compliant with NIST FIPS 205 (August 2024) and RFC 9909 PKCS#8 private key imports.
 */
object PureKotlinSlhDsa {
    private const val ADRS_WOTS_HASH = 0
    private const val ADRS_WOTS_PK = 1
    private const val ADRS_TREE = 2
    private const val ADRS_FORS_TREE = 3
    private const val ADRS_FORS_ROOTS = 4
    private const val ADRS_WOTS_PRF = 5
    private const val ADRS_FORS_PRF = 6

    data class SlhDsaParams(
        val algorithm: SignatureAlgorithm,
        val n: Int,
        val h: Int,
        val d: Int,
        val a: Int,
        val k: Int,
        val m: Int,
        val isShake: Boolean,
        val oidBytes: ByteArray,
    ) {
        val hPrime: Int get() = h / d
        val len1: Int get() = 2 * n
        val len2: Int get() = if (n == 16 || n == 24) 3 else 3 // floor(log16(len1 * 15)) + 1 = 3 for n in {16, 24, 32}
        val len: Int get() = len1 + len2
        val pkSize: Int get() = 2 * n
        val skSize: Int get() = 4 * n
        val sigSize: Int get() = n + k * (1 + a) * n + (h + d * len) * n
    }

    private fun slhOid(lastByte: Int): ByteArray =
        byteArrayOf(0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, lastByte.toByte())

    private val PARAMS: Map<SignatureAlgorithm, SlhDsaParams> =
        mapOf(
            SignatureAlgorithm.SLH_DSA_SHA2_128S to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHA2_128S, 16, 63, 7, 12, 14, 30, false, slhOid(0x14)),
            SignatureAlgorithm.SLH_DSA_SHA2_128F to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHA2_128F, 16, 66, 22, 6, 33, 34, false, slhOid(0x15)),
            SignatureAlgorithm.SLH_DSA_SHA2_192S to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHA2_192S, 24, 63, 7, 14, 17, 39, false, slhOid(0x16)),
            SignatureAlgorithm.SLH_DSA_SHA2_192F to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHA2_192F, 24, 66, 22, 8, 33, 42, false, slhOid(0x17)),
            SignatureAlgorithm.SLH_DSA_SHA2_256S to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHA2_256S, 32, 64, 8, 14, 22, 47, false, slhOid(0x18)),
            SignatureAlgorithm.SLH_DSA_SHA2_256F to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHA2_256F, 32, 68, 17, 9, 35, 49, false, slhOid(0x19)),
            SignatureAlgorithm.SLH_DSA_SHAKE_128S to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHAKE_128S, 16, 63, 7, 12, 14, 30, true, slhOid(0x1A)),
            SignatureAlgorithm.SLH_DSA_SHAKE_128F to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHAKE_128F, 16, 66, 22, 6, 33, 34, true, slhOid(0x1B)),
            SignatureAlgorithm.SLH_DSA_SHAKE_192S to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHAKE_192S, 24, 63, 7, 14, 17, 39, true, slhOid(0x1C)),
            SignatureAlgorithm.SLH_DSA_SHAKE_192F to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHAKE_192F, 24, 66, 22, 8, 33, 42, true, slhOid(0x1D)),
            SignatureAlgorithm.SLH_DSA_SHAKE_256S to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHAKE_256S, 32, 64, 8, 14, 22, 47, true, slhOid(0x1E)),
            SignatureAlgorithm.SLH_DSA_SHAKE_256F to SlhDsaParams(SignatureAlgorithm.SLH_DSA_SHAKE_256F, 32, 68, 17, 9, 35, 49, true, slhOid(0x1F)),
        )

    fun paramsOrNull(algorithm: SignatureAlgorithm): SlhDsaParams? = PARAMS[algorithm]

    // =========================== ADRS (FIPS 205 §4.2) ===========================

    private class Adrs(
        val bytes: ByteArray = ByteArray(32),
    ) {
        fun copy(): Adrs = Adrs(bytes.copyOf())

        fun setLayerAddress(layer: Int) = putInt(0, layer)

        fun setTreeAddress(tree: Long) {
            putInt(4, 0)
            putInt(8, (tree ushr 32).toInt())
            putInt(12, tree.toInt())
        }

        fun setTypeAndClear(type: Int) {
            putInt(16, type)
            for (i in 20 until 32) bytes[i] = 0
        }

        fun setKeyPairAddress(kp: Int) = putInt(20, kp)

        fun setChainAddress(chain: Int) = putInt(24, chain)

        fun setTreeHeight(height: Int) = putInt(24, height)

        fun setHashAddress(hash: Int) = putInt(28, hash)

        fun setTreeIndex(index: Int) = putInt(28, index)

        fun getKeyPairAddress(): Int = getInt(20)

        fun getTreeIndex(): Int = getInt(28)

        /** Compressed 22-byte ADRS^c for SHA2 instantiations (FIPS 205 §11.2). */
        fun compressed(): ByteArray {
            val out = ByteArray(22)
            out[0] = bytes[3]
            bytes.copyInto(out, 1, 8, 16)
            out[9] = bytes[19]
            bytes.copyInto(out, 10, 20, 32)
            return out
        }

        private fun putInt(
            off: Int,
            v: Int,
        ) {
            bytes[off] = (v ushr 24).toByte()
            bytes[off + 1] = (v ushr 16).toByte()
            bytes[off + 2] = (v ushr 8).toByte()
            bytes[off + 3] = v.toByte()
        }

        private fun getInt(off: Int): Int =
            ((bytes[off].toInt() and 0xFF) shl 24) or
                ((bytes[off + 1].toInt() and 0xFF) shl 16) or
                ((bytes[off + 2].toInt() and 0xFF) shl 8) or
                (bytes[off + 3].toInt() and 0xFF)
    }

    // =========================== Tweakable Hash Functions (FIPS 205 §11) ===========================

    private fun f(
        p: SlhDsaParams,
        pkSeed: ByteArray,
        adrs: Adrs,
        m1: ByteArray,
    ): ByteArray =
        if (p.isShake) {
            KmpHashesAndAeads.shake256(p.n, pkSeed, adrs.bytes, m1)
        } else {
            val pad = ByteArray(64 - p.n)
            KmpHashesAndAeads.sha256(pkSeed, pad, adrs.compressed(), m1).copyOfRange(0, p.n)
        }

    private fun h(
        p: SlhDsaParams,
        pkSeed: ByteArray,
        adrs: Adrs,
        m2: ByteArray,
    ): ByteArray =
        if (p.isShake) {
            KmpHashesAndAeads.shake256(p.n, pkSeed, adrs.bytes, m2)
        } else if (p.n == 16) {
            val pad = ByteArray(64 - p.n)
            KmpHashesAndAeads.sha256(pkSeed, pad, adrs.compressed(), m2).copyOfRange(0, p.n)
        } else {
            val pad = ByteArray(128 - p.n)
            KmpHashesAndAeads.sha512(pkSeed, pad, adrs.compressed(), m2).copyOfRange(0, p.n)
        }

    private fun tLen(
        p: SlhDsaParams,
        pkSeed: ByteArray,
        adrs: Adrs,
        ml: ByteArray,
    ): ByteArray = h(p, pkSeed, adrs, ml)

    private fun prf(
        p: SlhDsaParams,
        pkSeed: ByteArray,
        skSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray =
        if (p.isShake) {
            KmpHashesAndAeads.shake256(p.n, pkSeed, adrs.bytes, skSeed)
        } else {
            val pad = ByteArray(64 - p.n)
            KmpHashesAndAeads.sha256(pkSeed, pad, adrs.compressed(), skSeed).copyOfRange(0, p.n)
        }

    private fun prfMsg(
        p: SlhDsaParams,
        skPrf: ByteArray,
        optRand: ByteArray,
        mPrime: ByteArray,
    ): ByteArray =
        if (p.isShake) {
            KmpHashesAndAeads.shake256(p.n, skPrf, optRand, mPrime)
        } else if (p.n == 16) {
            KmpHashesAndAeads.hmacSha256(skPrf, KmpHashesAndAeads.concat(optRand, mPrime)).copyOfRange(0, p.n)
        } else {
            KmpHashesAndAeads.hmacSha512(skPrf, KmpHashesAndAeads.concat(optRand, mPrime)).copyOfRange(0, p.n)
        }

    private fun hMsg(
        p: SlhDsaParams,
        r: ByteArray,
        pkSeed: ByteArray,
        pkRoot: ByteArray,
        mPrime: ByteArray,
    ): ByteArray =
        if (p.isShake) {
            KmpHashesAndAeads.shake256(p.m, r, pkSeed, pkRoot, mPrime)
        } else if (p.n == 16) {
            val inner = KmpHashesAndAeads.sha256(r, pkSeed, pkRoot, mPrime)
            KmpHashesAndAeads.mgf1Sha256(KmpHashesAndAeads.concat(r, pkSeed, inner), p.m)
        } else {
            val inner = KmpHashesAndAeads.sha512(r, pkSeed, pkRoot, mPrime)
            KmpHashesAndAeads.mgf1Sha512(KmpHashesAndAeads.concat(r, pkSeed, inner), p.m)
        }

    // =========================== WOTS+ (FIPS 205 §5) ===========================

    private fun chain(
        p: SlhDsaParams,
        x: ByteArray,
        start: Int,
        steps: Int,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        var tmp = x
        val local = adrs.copy()
        for (j in start until start + steps) {
            local.setHashAddress(j)
            tmp = f(p, pkSeed, local, tmp)
        }
        return tmp
    }

    private fun wotsMessageAndChecksum(
        p: SlhDsaParams,
        msg: ByteArray,
    ): IntArray {
        val out = IntArray(p.len)
        var csum = 0
        for (i in 0 until p.n) {
            val b = msg[i].toInt() and 0xFF
            val hi = b ushr 4
            val lo = b and 0x0F
            out[2 * i] = hi
            out[2 * i + 1] = lo
            csum += (15 - hi) + (15 - lo)
        }
        // len2 = 3 nibbles for w = 16
        out[p.len1] = (csum ushr 8) and 0x0F
        out[p.len1 + 1] = (csum ushr 4) and 0x0F
        out[p.len1 + 2] = csum and 0x0F
        return out
    }

    private fun wotsPkGen(
        p: SlhDsaParams,
        skSeed: ByteArray,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        val skAdrs = adrs.copy()
        skAdrs.setTypeAndClear(ADRS_WOTS_PRF)
        skAdrs.setKeyPairAddress(adrs.getKeyPairAddress())
        val hashAdrs = adrs.copy()
        val tmp = ByteArray(p.len * p.n)
        for (i in 0 until p.len) {
            skAdrs.setChainAddress(i)
            val sk = prf(p, pkSeed, skSeed, skAdrs)
            hashAdrs.setChainAddress(i)
            val pkPart = chain(p, sk, 0, 15, pkSeed, hashAdrs)
            pkPart.copyInto(tmp, i * p.n)
        }
        val pkAdrs = adrs.copy()
        pkAdrs.setTypeAndClear(ADRS_WOTS_PK)
        pkAdrs.setKeyPairAddress(adrs.getKeyPairAddress())
        return tLen(p, pkSeed, pkAdrs, tmp)
    }

    private fun wotsSign(
        p: SlhDsaParams,
        msg: ByteArray,
        skSeed: ByteArray,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        val digits = wotsMessageAndChecksum(p, msg)
        val skAdrs = adrs.copy()
        skAdrs.setTypeAndClear(ADRS_WOTS_PRF)
        skAdrs.setKeyPairAddress(adrs.getKeyPairAddress())
        val hashAdrs = adrs.copy()
        val sig = ByteArray(p.len * p.n)
        for (i in 0 until p.len) {
            skAdrs.setChainAddress(i)
            val sk = prf(p, pkSeed, skSeed, skAdrs)
            hashAdrs.setChainAddress(i)
            val part = chain(p, sk, 0, digits[i], pkSeed, hashAdrs)
            part.copyInto(sig, i * p.n)
        }
        return sig
    }

    private fun wotsPkFromSig(
        p: SlhDsaParams,
        sig: ByteArray,
        sigOffset: Int,
        msg: ByteArray,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        val digits = wotsMessageAndChecksum(p, msg)
        val hashAdrs = adrs.copy()
        val tmp = ByteArray(p.len * p.n)
        for (i in 0 until p.len) {
            hashAdrs.setChainAddress(i)
            val sigPart = sig.copyOfRange(sigOffset + i * p.n, sigOffset + (i + 1) * p.n)
            val pkPart = chain(p, sigPart, digits[i], 15 - digits[i], pkSeed, hashAdrs)
            pkPart.copyInto(tmp, i * p.n)
        }
        val pkAdrs = adrs.copy()
        pkAdrs.setTypeAndClear(ADRS_WOTS_PK)
        pkAdrs.setKeyPairAddress(adrs.getKeyPairAddress())
        return tLen(p, pkSeed, pkAdrs, tmp)
    }

    // =========================== XMSS & Hypertree (FIPS 205 §6–§7) ===========================

    private fun xmssNode(
        p: SlhDsaParams,
        skSeed: ByteArray,
        index: Int,
        height: Int,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        if (height == 0) {
            val leafAdrs = adrs.copy()
            leafAdrs.setTypeAndClear(ADRS_WOTS_HASH)
            leafAdrs.setKeyPairAddress(index)
            return wotsPkGen(p, skSeed, pkSeed, leafAdrs)
        }
        val left = xmssNode(p, skSeed, 2 * index, height - 1, pkSeed, adrs)
        val right = xmssNode(p, skSeed, 2 * index + 1, height - 1, pkSeed, adrs)
        val treeAdrs = adrs.copy()
        treeAdrs.setTypeAndClear(ADRS_TREE)
        treeAdrs.setTreeHeight(height)
        treeAdrs.setTreeIndex(index)
        return h(p, pkSeed, treeAdrs, left + right)
    }

    private fun xmssSign(
        p: SlhDsaParams,
        msg: ByteArray,
        skSeed: ByteArray,
        idx: Int,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        val auth = ByteArray(p.hPrime * p.n)
        for (j in 0 until p.hPrime) {
            val kIdx = (idx ushr j) xor 1
            xmssNode(p, skSeed, kIdx, j, pkSeed, adrs).copyInto(auth, j * p.n)
        }
        val wotsAdrs = adrs.copy()
        wotsAdrs.setTypeAndClear(ADRS_WOTS_HASH)
        wotsAdrs.setKeyPairAddress(idx)
        val sig = wotsSign(p, msg, skSeed, pkSeed, wotsAdrs)
        return sig + auth
    }

    private fun xmssPkFromSig(
        p: SlhDsaParams,
        idx: Int,
        sigXmss: ByteArray,
        offset: Int,
        msg: ByteArray,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        val wotsAdrs = adrs.copy()
        wotsAdrs.setTypeAndClear(ADRS_WOTS_HASH)
        wotsAdrs.setKeyPairAddress(idx)
        var node = wotsPkFromSig(p, sigXmss, offset, msg, pkSeed, wotsAdrs)
        val authBase = offset + p.len * p.n
        val treeAdrs = adrs.copy()
        treeAdrs.setTypeAndClear(ADRS_TREE)
        var curIdx = idx
        for (k in 0 until p.hPrime) {
            treeAdrs.setTreeHeight(k + 1)
            val authNode = sigXmss.copyOfRange(authBase + k * p.n, authBase + (k + 1) * p.n)
            val combined =
                if ((curIdx and 1) == 0) {
                    node + authNode
                } else {
                    authNode + node
                }
            curIdx = curIdx ushr 1
            treeAdrs.setTreeIndex(curIdx)
            node = h(p, pkSeed, treeAdrs, combined)
        }
        return node
    }

    private fun htSign(
        p: SlhDsaParams,
        msg: ByteArray,
        skSeed: ByteArray,
        pkSeed: ByteArray,
        idxTreeInit: Long,
        idxLeafInit: Int,
    ): ByteArray {
        var idxTree = idxTreeInit
        var idxLeaf = idxLeafInit
        val adrs = Adrs()
        adrs.setLayerAddress(0)
        adrs.setTreeAddress(idxTree)
        var sigTmp = xmssSign(p, msg, skSeed, idxLeaf, pkSeed, adrs)
        var root = xmssPkFromSig(p, idxLeaf, sigTmp, 0, msg, pkSeed, adrs)
        val xmssLen = (p.len + p.hPrime) * p.n
        val sigHt = ByteArray(p.d * xmssLen)
        sigTmp.copyInto(sigHt, 0)
        val leafMask = (1 shl p.hPrime) - 1
        for (j in 1 until p.d) {
            idxLeaf = (idxTree and leafMask.toLong()).toInt()
            idxTree = idxTree ushr p.hPrime
            adrs.setLayerAddress(j)
            adrs.setTreeAddress(idxTree)
            sigTmp = xmssSign(p, root, skSeed, idxLeaf, pkSeed, adrs)
            sigTmp.copyInto(sigHt, j * xmssLen)
            if (j < p.d - 1) {
                root = xmssPkFromSig(p, idxLeaf, sigTmp, 0, root, pkSeed, adrs)
            }
        }
        return sigHt
    }

    private fun htVerify(
        p: SlhDsaParams,
        msg: ByteArray,
        sigHt: ByteArray,
        htOffset: Int,
        pkSeed: ByteArray,
        idxTreeInit: Long,
        idxLeafInit: Int,
        pkRoot: ByteArray,
    ): Boolean {
        var idxTree = idxTreeInit
        var idxLeaf = idxLeafInit
        val xmssLen = (p.len + p.hPrime) * p.n
        val adrs = Adrs()
        adrs.setLayerAddress(0)
        adrs.setTreeAddress(idxTree)
        var node = xmssPkFromSig(p, idxLeaf, sigHt, htOffset, msg, pkSeed, adrs)
        val leafMask = (1 shl p.hPrime) - 1
        for (j in 1 until p.d) {
            idxLeaf = (idxTree and leafMask.toLong()).toInt()
            idxTree = idxTree ushr p.hPrime
            adrs.setLayerAddress(j)
            adrs.setTreeAddress(idxTree)
            node = xmssPkFromSig(p, idxLeaf, sigHt, htOffset + j * xmssLen, node, pkSeed, adrs)
        }
        return KmpHashesAndAeads.constantTimeEquals(node, pkRoot)
    }

    // =========================== FORS (FIPS 205 §8) ===========================

    private fun forsSkGen(
        p: SlhDsaParams,
        skSeed: ByteArray,
        pkSeed: ByteArray,
        adrs: Adrs,
        idx: Int,
    ): ByteArray {
        val skAdrs = adrs.copy()
        skAdrs.setTypeAndClear(ADRS_FORS_PRF)
        skAdrs.setKeyPairAddress(adrs.getKeyPairAddress())
        skAdrs.setTreeIndex(idx)
        return prf(p, pkSeed, skSeed, skAdrs)
    }

    private fun forsNode(
        p: SlhDsaParams,
        skSeed: ByteArray,
        index: Int,
        height: Int,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        if (height == 0) {
            val sk = forsSkGen(p, skSeed, pkSeed, adrs, index)
            val leafAdrs = adrs.copy()
            leafAdrs.setTreeHeight(0)
            leafAdrs.setTreeIndex(index)
            return f(p, pkSeed, leafAdrs, sk)
        }
        val left = forsNode(p, skSeed, 2 * index, height - 1, pkSeed, adrs)
        val right = forsNode(p, skSeed, 2 * index + 1, height - 1, pkSeed, adrs)
        val nodeAdrs = adrs.copy()
        nodeAdrs.setTreeHeight(height)
        nodeAdrs.setTreeIndex(index)
        return h(p, pkSeed, nodeAdrs, left + right)
    }

    private fun base2b(
        bytes: ByteArray,
        b: Int,
        outLen: Int,
    ): IntArray {
        val out = IntArray(outLen)
        var inIdx = 0
        var bits = 0
        var total = 0
        val mask = (1 shl b) - 1
        for (i in 0 until outLen) {
            while (bits < b) {
                total = (total shl 8) or (bytes[inIdx++].toInt() and 0xFF)
                bits += 8
            }
            bits -= b
            out[i] = (total ushr bits) and mask
        }
        return out
    }

    private fun forsSign(
        p: SlhDsaParams,
        md: ByteArray,
        skSeed: ByteArray,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        val indices = base2b(md, p.a, p.k)
        val out = ByteArray(p.k * (1 + p.a) * p.n)
        var offset = 0
        for (i in 0 until p.k) {
            val treeOffset = i shl p.a
            forsSkGen(p, skSeed, pkSeed, adrs, treeOffset + indices[i]).copyInto(out, offset)
            offset += p.n
            for (j in 0 until p.a) {
                val s = (indices[i] ushr j) xor 1
                forsNode(p, skSeed, (i shl (p.a - j)) + s, j, pkSeed, adrs).copyInto(out, offset)
                offset += p.n
            }
        }
        return out
    }

    private fun forsPkFromSig(
        p: SlhDsaParams,
        sigFors: ByteArray,
        sigOffset: Int,
        md: ByteArray,
        pkSeed: ByteArray,
        adrs: Adrs,
    ): ByteArray {
        val indices = base2b(md, p.a, p.k)
        val roots = ByteArray(p.k * p.n)
        var offset = sigOffset
        val treeAdrs = adrs.copy()
        for (i in 0 until p.k) {
            val sk = sigFors.copyOfRange(offset, offset + p.n)
            offset += p.n
            var nodeIdx = (i shl p.a) + indices[i]
            treeAdrs.setTreeHeight(0)
            treeAdrs.setTreeIndex(nodeIdx)
            var node = f(p, pkSeed, treeAdrs, sk)
            for (j in 0 until p.a) {
                val auth = sigFors.copyOfRange(offset, offset + p.n)
                offset += p.n
                treeAdrs.setTreeHeight(j + 1)
                val combined =
                    if (((indices[i] ushr j) and 1) == 0) {
                        nodeIdx = nodeIdx ushr 1
                        node + auth
                    } else {
                        nodeIdx = (nodeIdx - 1) ushr 1
                        auth + node
                    }
                treeAdrs.setTreeIndex(nodeIdx)
                node = h(p, pkSeed, treeAdrs, combined)
            }
            node.copyInto(roots, i * p.n)
        }
        val pkAdrs = adrs.copy()
        pkAdrs.setTypeAndClear(ADRS_FORS_ROOTS)
        pkAdrs.setKeyPairAddress(adrs.getKeyPairAddress())
        return tLen(p, pkSeed, pkAdrs, roots)
    }

    // =========================== FIPS 205 Public Operations ===========================

    /** FIPS 205 Algorithm 18: `slh_keygen_internal`, returning `(pk, sk)`. */
    fun keyGenInternal(
        algorithm: SignatureAlgorithm,
        skSeed: ByteArray,
        skPrf: ByteArray,
        pkSeed: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val p = requireNotNull(paramsOrNull(algorithm)) { "Not an SLH-DSA algorithm: $algorithm" }
        require(skSeed.size == p.n && skPrf.size == p.n && pkSeed.size == p.n) {
            "SLH-DSA seeds must each be ${p.n} bytes"
        }
        val adrs = Adrs()
        adrs.setLayerAddress(p.d - 1)
        val pkRoot = xmssNode(p, skSeed, 0, p.hPrime, pkSeed, adrs)
        val pk = pkSeed + pkRoot
        val sk = KmpHashesAndAeads.concat(skSeed, skPrf, pkSeed, pkRoot)
        return pk to sk
    }

    fun generateKeyPair(algorithm: SignatureAlgorithm): Pair<ByteArray, ByteArray> {
        val p = requireNotNull(paramsOrNull(algorithm)) { "Not an SLH-DSA algorithm: $algorithm" }
        return keyGenInternal(
            algorithm = algorithm,
            skSeed = CryptographyRandom.nextBytes(p.n),
            skPrf = CryptographyRandom.nextBytes(p.n),
            pkSeed = CryptographyRandom.nextBytes(p.n),
        )
    }

    /** FIPS 205 Algorithm 19: `slh_sign_internal(M', SK, addrnd)`. */
    fun signInternal(
        algorithm: SignatureAlgorithm,
        skBytes: ByteArray,
        mPrime: ByteArray,
        optRand: ByteArray? = null,
    ): ByteArray {
        val p = requireNotNull(paramsOrNull(algorithm)) { "Not an SLH-DSA algorithm: $algorithm" }
        val sk = decodeRawSk(p, skBytes)
        val skSeed = sk.copyOfRange(0, p.n)
        val skPrf = sk.copyOfRange(p.n, 2 * p.n)
        val pkSeed = sk.copyOfRange(2 * p.n, 3 * p.n)
        val pkRoot = sk.copyOfRange(3 * p.n, 4 * p.n)

        val rand = optRand ?: pkSeed
        val r = prfMsg(p, skPrf, rand, mPrime)
        val digest = hMsg(p, r, pkSeed, pkRoot, mPrime)
        val (md, idxTree, idxLeaf) = splitDigest(p, digest)

        val adrs = Adrs()
        adrs.setTreeAddress(idxTree)
        adrs.setTypeAndClear(ADRS_FORS_TREE)
        adrs.setKeyPairAddress(idxLeaf)
        val sigFors = forsSign(p, md, skSeed, pkSeed, adrs)
        val pkFors = forsPkFromSig(p, sigFors, 0, md, pkSeed, adrs)
        val sigHt = htSign(p, pkFors, skSeed, pkSeed, idxTree, idxLeaf)
        return KmpHashesAndAeads.concat(r, sigFors, sigHt)
    }

    /** FIPS 205 Algorithm 22: Pure-mode `slh_sign(M, ctx, SK)`. */
    fun sign(
        algorithm: SignatureAlgorithm,
        privateKeyBytes: ByteArray,
        message: ByteArray,
        context: ByteArray = ByteArray(0),
        deterministic: Boolean = false,
    ): ByteArray {
        val p = requireNotNull(paramsOrNull(algorithm)) { "Not an SLH-DSA algorithm: $algorithm" }
        require(context.size <= 255) { "SLH-DSA context length must be <= 255 bytes" }
        val mPrime = buildPureMessagePrime(message, context)
        val optRand = if (deterministic) null else CryptographyRandom.nextBytes(p.n)
        return signInternal(algorithm, privateKeyBytes, mPrime, optRand)
    }

    /** FIPS 205 Algorithm 20: `slh_verify_internal(M', SIG, PK)`. */
    fun verifyInternal(
        algorithm: SignatureAlgorithm,
        pk: ByteArray,
        mPrime: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val p = paramsOrNull(algorithm) ?: return false
        if (pk.size != p.pkSize || signature.size != p.sigSize) return false
        val pkSeed = pk.copyOfRange(0, p.n)
        val pkRoot = pk.copyOfRange(p.n, 2 * p.n)
        val r = signature.copyOfRange(0, p.n)
        val digest = hMsg(p, r, pkSeed, pkRoot, mPrime)
        val (md, idxTree, idxLeaf) = splitDigest(p, digest)

        val adrs = Adrs()
        adrs.setTreeAddress(idxTree)
        adrs.setTypeAndClear(ADRS_FORS_TREE)
        adrs.setKeyPairAddress(idxLeaf)
        val forsLen = p.k * (1 + p.a) * p.n
        val pkFors = forsPkFromSig(p, signature, p.n, md, pkSeed, adrs)
        return htVerify(p, pkFors, signature, p.n + forsLen, pkSeed, idxTree, idxLeaf, pkRoot)
    }

    /** FIPS 205 Algorithm 24: Pure-mode `slh_verify(M, SIG, ctx, PK)`. */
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

    fun normalizeImportedPrivateKey(
        algorithm: SignatureAlgorithm,
        privateKeyBytes: ByteArray,
        publicKeyBytes: ByteArray? = null,
    ): Pair<ByteArray, ByteArray> {
        val p = requireNotNull(paramsOrNull(algorithm)) { "Not an SLH-DSA algorithm: $algorithm" }
        val rawSk = decodeRawSk(p, privateKeyBytes)
        val derivedPk = rawSk.copyOfRange(2 * p.n, 4 * p.n)
        if (publicKeyBytes != null) {
            require(derivedPk.contentEquals(publicKeyBytes)) {
                "Imported SLH-DSA public key bytes do not match private key material"
            }
        }
        return derivedPk to rawSk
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

    private fun splitDigest(
        p: SlhDsaParams,
        digest: ByteArray,
    ): Triple<ByteArray, Long, Int> {
        val kaBytes = (p.k * p.a + 7) / 8
        val treeBits = p.h - p.hPrime
        val treeBytes = (treeBits + 7) / 8
        val leafBytes = (p.hPrime + 7) / 8

        val md = digest.copyOfRange(0, kaBytes)
        var idxTree = 0L
        for (i in 0 until treeBytes) {
            idxTree = (idxTree shl 8) or (digest[kaBytes + i].toLong() and 0xFFL)
        }
        if (treeBits < 64) {
            idxTree = idxTree and ((1L shl treeBits) - 1L)
        }
        var idxLeaf = 0
        for (i in 0 until leafBytes) {
            idxLeaf = (idxLeaf shl 8) or (digest[kaBytes + treeBytes + i].toInt() and 0xFF)
        }
        idxLeaf = idxLeaf and ((1 shl p.hPrime) - 1)
        return Triple(md, idxTree, idxLeaf)
    }

    private fun decodeRawSk(
        p: SlhDsaParams,
        privateKeyBytes: ByteArray,
    ): ByteArray {
        if (privateKeyBytes.size == p.skSize) return privateKeyBytes.copyOf()
        // RFC 9909 PKCS#8 DER PrivateKeyInfo
        val outer = DerReader.readTlv(privateKeyBytes, 0)
        if (outer != null && outer.tag == 0x30 && outer.end == privateKeyBytes.size) {
            val ver = DerReader.readTlv(outer.value, 0)
            if (ver != null && ver.tag == 0x02 && ver.value.size == 1 && ver.value[0] == 0.toByte()) {
                val algId = DerReader.readTlv(outer.value, ver.end)
                if (algId != null && algId.tag == 0x30) {
                    val oid = DerReader.readTlv(algId.value, 0)
                    if (oid != null && oid.tag == 0x06) {
                        require(oid.end == algId.value.size) {
                            "RFC 9909 SLH-DSA AlgorithmIdentifier parameters must be absent"
                        }
                        require(oid.value.contentEquals(p.oidBytes)) {
                            "Imported PKCS#8 SLH-DSA OID does not match requested ${p.algorithm}"
                        }
                        val privOctet = DerReader.readTlv(outer.value, algId.end)
                        if (privOctet != null && privOctet.tag == 0x04) {
                            val inner = privOctet.value
                            if (inner.size == p.skSize) return inner
                            val nested = DerReader.readTlv(inner, 0)
                            if (nested != null && nested.tag == 0x04 && nested.value.size == p.skSize && nested.end == inner.size) {
                                return nested.value
                            }
                        }
                    }
                }
            }
        }
        throw IllegalArgumentException(
            "Invalid SLH-DSA private key length ${privateKeyBytes.size} for ${p.algorithm}; expected ${p.skSize} raw bytes or RFC 9909 PKCS#8 DER",
        )
    }
}
