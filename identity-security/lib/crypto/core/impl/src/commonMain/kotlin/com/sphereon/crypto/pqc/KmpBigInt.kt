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
 * Pure Kotlin Multiplatform unsigned arbitrary-precision integer arithmetic.
 *
 * Stores magnitude in little-endian 32-bit unsigned limbs (`limbs[0]` is least significant).
 * Used for pure-Kotlin KMP elliptic-curve and Montgomery-ladder operations on non-JVM targets.
 */
internal class KmpBigInt private constructor(
    private val limbs: IntArray,
) : Comparable<KmpBigInt> {
    val isZero: Boolean
        get() = limbs.isEmpty()

    val bitLength: Int
        get() {
            if (limbs.isEmpty()) return 0
            val top = limbs[limbs.lastIndex]
            return (limbs.size - 1) * 32 + (32 - top.countLeadingZeroBits())
        }

    fun testBit(index: Int): Boolean {
        if (index < 0) return false
        val wordIdx = index ushr 5
        if (wordIdx >= limbs.size) return false
        return ((limbs[wordIdx] ushr (index and 31)) and 1) != 0
    }

    override fun compareTo(other: KmpBigInt): Int {
        if (limbs.size != other.limbs.size) {
            return limbs.size.compareTo(other.limbs.size)
        }
        for (i in limbs.lastIndex downTo 0) {
            val a = limbs[i].toUInt()
            val b = other.limbs[i].toUInt()
            if (a != b) return a.compareTo(b)
        }
        return 0
    }

    override fun equals(other: Any?): Boolean =
        other is KmpBigInt && limbs.contentEquals(other.limbs)

    override fun hashCode(): Int = limbs.contentHashCode()

    operator fun plus(other: KmpBigInt): KmpBigInt {
        val maxLen = maxOf(limbs.size, other.limbs.size)
        val out = IntArray(maxLen + 1)
        var carry = 0UL
        for (i in 0 until maxLen) {
            val a = if (i < limbs.size) limbs[i].toUInt().toULong() else 0UL
            val b = if (i < other.limbs.size) other.limbs[i].toUInt().toULong() else 0UL
            val sum = a + b + carry
            out[i] = sum.toInt()
            carry = sum shr 32
        }
        out[maxLen] = carry.toInt()
        return fromLimbs(out)
    }

    /** Requires `this >= other`. */
    operator fun minus(other: KmpBigInt): KmpBigInt {
        require(this >= other) { "KmpBigInt subtraction underflow" }
        val out = IntArray(limbs.size)
        var borrow = 0L
        for (i in limbs.indices) {
            val a = limbs[i].toUInt().toLong()
            val b = if (i < other.limbs.size) other.limbs[i].toUInt().toLong() else 0L
            val diff = a - b - borrow
            if (diff < 0L) {
                out[i] = (diff + 0x1_0000_0000L).toInt()
                borrow = 1L
            } else {
                out[i] = diff.toInt()
                borrow = 0L
            }
        }
        return fromLimbs(out)
    }

    operator fun times(other: KmpBigInt): KmpBigInt {
        if (isZero || other.isZero) return ZERO
        val out = IntArray(limbs.size + other.limbs.size)
        for (i in limbs.indices) {
            val a = limbs[i].toUInt().toULong()
            var carry = 0UL
            for (j in other.limbs.indices) {
                val b = other.limbs[j].toUInt().toULong()
                val cur = out[i + j].toUInt().toULong()
                val prod = a * b + cur + carry
                out[i + j] = prod.toInt()
                carry = prod shr 32
            }
            out[i + other.limbs.size] = (out[i + other.limbs.size].toUInt().toULong() + carry).toInt()
        }
        return fromLimbs(out)
    }

    fun shiftLeft(bits: Int): KmpBigInt {
        if (bits <= 0 || isZero) return this
        val wordShift = bits ushr 5
        val bitShift = bits and 31
        val out = IntArray(limbs.size + wordShift + if (bitShift == 0) 0 else 1)
        if (bitShift == 0) {
            limbs.copyInto(out, destinationOffset = wordShift)
        } else {
            var carry = 0
            val rShift = 32 - bitShift
            for (i in limbs.indices) {
                val v = limbs[i]
                out[i + wordShift] = (v shl bitShift) or carry
                carry = v ushr rShift
            }
            out[limbs.size + wordShift] = carry
        }
        return fromLimbs(out)
    }

    fun shiftRight(bits: Int): KmpBigInt {
        if (bits <= 0 || isZero) return this
        val wordShift = bits ushr 5
        if (wordShift >= limbs.size) return ZERO
        val bitShift = bits and 31
        val newLen = limbs.size - wordShift
        val out = IntArray(newLen)
        if (bitShift == 0) {
            limbs.copyInto(out, startIndex = wordShift)
        } else {
            val lShift = 32 - bitShift
            for (i in 0 until newLen) {
                val lo = limbs[i + wordShift] ushr bitShift
                val hi = if (i + wordShift + 1 < limbs.size) limbs[i + wordShift + 1] shl lShift else 0
                out[i] = lo or hi
            }
        }
        return fromLimbs(out)
    }

    /** Returns `(quotient, remainder)` for unsigned division by positive [divisor]. */
    fun divRem(divisor: KmpBigInt): Pair<KmpBigInt, KmpBigInt> {
        require(!divisor.isZero) { "Division by zero" }
        val cmp = this.compareTo(divisor)
        if (cmp < 0) return ZERO to this
        if (cmp == 0) return ONE to ZERO
        if (divisor.limbs.size == 1) {
            val d = divisor.limbs[0].toUInt().toULong()
            val q = IntArray(limbs.size)
            var rem = 0UL
            for (i in limbs.lastIndex downTo 0) {
                val cur = (rem shl 32) or limbs[i].toUInt().toULong()
                q[i] = (cur / d).toInt()
                rem = cur % d
            }
            return fromLimbs(q) to fromULong(rem)
        }
        // Knuth-style bit-aligned shift-subtract (fast for 256..1024-bit crypto operands)
        val qLimbs = IntArray(limbs.size)
        var rem = this
        val dBits = divisor.bitLength
        while (rem >= divisor) {
            val shift = rem.bitLength - dBits
            var shifted = divisor.shiftLeft(shift)
            val actualShift =
                if (shifted > rem) {
                    shifted = divisor.shiftLeft(shift - 1)
                    shift - 1
                } else {
                    shift
                }
            rem -= shifted
            qLimbs[actualShift ushr 5] = qLimbs[actualShift ushr 5] or (1 shl (actualShift and 31))
        }
        return fromLimbs(qLimbs) to rem
    }

    fun mod(modulus: KmpBigInt): KmpBigInt = divRem(modulus).second

    fun modAdd(
        other: KmpBigInt,
        modulus: KmpBigInt,
    ): KmpBigInt {
        val sum = this + other
        return if (sum >= modulus) sum - modulus else sum
    }

    fun modSub(
        other: KmpBigInt,
        modulus: KmpBigInt,
    ): KmpBigInt =
        if (this >= other) {
            this - other
        } else {
            (this + modulus) - other
        }

    fun modMul(
        other: KmpBigInt,
        modulus: KmpBigInt,
    ): KmpBigInt = (this * other).mod(modulus)

    fun modPow(
        exponent: KmpBigInt,
        modulus: KmpBigInt,
    ): KmpBigInt {
        require(!modulus.isZero) { "Modulus must be positive" }
        if (modulus == ONE) return ZERO
        var result = ONE
        var base = this.mod(modulus)
        val bits = exponent.bitLength
        for (i in 0 until bits) {
            if (exponent.testBit(i)) {
                result = result.modMul(base, modulus)
            }
            base = base.modMul(base, modulus)
        }
        return result
    }

    /**
     * Modular inverse modulo an odd prime [primeModulus] via Fermat's Little Theorem:
     * `a^(p - 2) mod p`.
     */
    fun modInversePrime(primeModulus: KmpBigInt): KmpBigInt {
        val a = this.mod(primeModulus)
        require(!a.isZero) { "Zero has no modular inverse" }
        return a.modPow(primeModulus - TWO, primeModulus)
    }

    fun toFixedBytesBigEndian(length: Int): ByteArray {
        val out = ByteArray(length)
        val minBytes = (bitLength + 7) ushr 3
        require(minBytes <= length) { "KmpBigInt requires $minBytes bytes, exceeds target $length" }
        var dst = length - 1
        for (i in limbs.indices) {
            val w = limbs[i]
            if (dst >= 0) out[dst--] = (w and 0xFF).toByte()
            if (dst >= 0) out[dst--] = ((w ushr 8) and 0xFF).toByte()
            if (dst >= 0) out[dst--] = ((w ushr 16) and 0xFF).toByte()
            if (dst >= 0) out[dst--] = ((w ushr 24) and 0xFF).toByte()
        }
        return out
    }

    fun toFixedBytesLittleEndian(length: Int): ByteArray {
        val out = ByteArray(length)
        val minBytes = (bitLength + 7) ushr 3
        require(minBytes <= length) { "KmpBigInt requires $minBytes bytes, exceeds target $length" }
        var dst = 0
        for (i in limbs.indices) {
            val w = limbs[i]
            if (dst < length) out[dst++] = (w and 0xFF).toByte()
            if (dst < length) out[dst++] = ((w ushr 8) and 0xFF).toByte()
            if (dst < length) out[dst++] = ((w ushr 16) and 0xFF).toByte()
            if (dst < length) out[dst++] = ((w ushr 24) and 0xFF).toByte()
        }
        return out
    }

    companion object {
        val ZERO: KmpBigInt = KmpBigInt(IntArray(0))
        val ONE: KmpBigInt = KmpBigInt(intArrayOf(1))
        val TWO: KmpBigInt = KmpBigInt(intArrayOf(2))
        val THREE: KmpBigInt = KmpBigInt(intArrayOf(3))

        private fun fromLimbs(raw: IntArray): KmpBigInt {
            var len = raw.size
            while (len > 0 && raw[len - 1] == 0) {
                len--
            }
            return if (len == 0) {
                ZERO
            } else if (len == raw.size) {
                KmpBigInt(raw)
            } else {
                KmpBigInt(raw.copyOf(len))
            }
        }

        fun fromULong(value: ULong): KmpBigInt {
            if (value == 0UL) return ZERO
            val lo = value.toInt()
            val hi = (value shr 32).toInt()
            return if (hi == 0) KmpBigInt(intArrayOf(lo)) else KmpBigInt(intArrayOf(lo, hi))
        }

        fun fromInt(value: Int): KmpBigInt {
            require(value >= 0) { "KmpBigInt is unsigned: $value" }
            return if (value == 0) ZERO else KmpBigInt(intArrayOf(value))
        }

        fun fromBytesBigEndian(bytes: ByteArray): KmpBigInt {
            var start = 0
            while (start < bytes.size && bytes[start] == 0.toByte()) {
                start++
            }
            if (start == bytes.size) return ZERO
            val byteLen = bytes.size - start
            val limbCount = (byteLen + 3) ushr 2
            val limbs = IntArray(limbCount)
            var idx = bytes.size - 1
            for (w in 0 until limbCount) {
                var v = 0
                if (idx >= start) v = v or (bytes[idx--].toInt() and 0xFF)
                if (idx >= start) v = v or ((bytes[idx--].toInt() and 0xFF) shl 8)
                if (idx >= start) v = v or ((bytes[idx--].toInt() and 0xFF) shl 16)
                if (idx >= start) v = v or ((bytes[idx--].toInt() and 0xFF) shl 24)
                limbs[w] = v
            }
            return fromLimbs(limbs)
        }

        fun fromBytesLittleEndian(bytes: ByteArray): KmpBigInt {
            var end = bytes.size
            while (end > 0 && bytes[end - 1] == 0.toByte()) {
                end--
            }
            if (end == 0) return ZERO
            val limbCount = (end + 3) ushr 2
            val limbs = IntArray(limbCount)
            var idx = 0
            for (w in 0 until limbCount) {
                var v = 0
                if (idx < end) v = v or (bytes[idx++].toInt() and 0xFF)
                if (idx < end) v = v or ((bytes[idx++].toInt() and 0xFF) shl 8)
                if (idx < end) v = v or ((bytes[idx++].toInt() and 0xFF) shl 16)
                if (idx < end) v = v or ((bytes[idx++].toInt() and 0xFF) shl 24)
                limbs[w] = v
            }
            return fromLimbs(limbs)
        }

        fun fromHex(hex: String): KmpBigInt {
            val clean = hex.trim().removePrefix("0x").removePrefix("0X").replace(" ", "")
            val padded = if (clean.length % 2 == 1) "0$clean" else clean
            val bytes = ByteArray(padded.length / 2)
            for (i in bytes.indices) {
                bytes[i] = padded.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            return fromBytesBigEndian(bytes)
        }
    }
}
