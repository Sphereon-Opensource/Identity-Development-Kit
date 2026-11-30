/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.core.api.qr

/**
 * A QR code (ISO/IEC 18004) for a UTF-8 text in byte mode, at error correction level M, in the smallest
 * version from 1 to 15 that holds it (at most 412 bytes). The mask is chosen with the standard penalty
 * rules. Pure Kotlin, so it runs on every target; use it where a server draws a code itself, for example
 * an authenticator key URI on a sign-in page.
 *
 * [size] is the number of modules per side, without quiet zone. [isDark] reads one module.
 */
class QrCode private constructor(
    val version: Int,
    private val modules: Array<BooleanArray>,
) {
    val size: Int get() = modules.size

    fun isDark(x: Int, y: Int): Boolean = modules[y][x]

    /**
     * The code as a standalone SVG document: one path of unit squares in a view box measured in modules,
     * with a [quietZone] of light modules around it and [moduleSize] pixels per module for the default
     * rendering size.
     */
    fun toSvg(quietZone: Int = 4, moduleSize: Int = 4, dark: String = "#000000", light: String = "#ffffff"): String {
        val total = size + 2 * quietZone
        val path = StringBuilder()
        for (y in 0 until size) {
            for (x in 0 until size) {
                if (modules[y][x]) path.append('M').append(x + quietZone).append(' ').append(y + quietZone).append("h1v1h-1z")
            }
        }
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 $total $total\" width=\"${total * moduleSize}\" " +
            "height=\"${total * moduleSize}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\">" +
            "<rect width=\"$total\" height=\"$total\" fill=\"$light\"/><path fill=\"$dark\" d=\"$path\"/></svg>"
    }

    companion object {
        const val MAX_VERSION: Int = 15

        // Error correction level M: codewords per block and number of blocks, by version (index 0 unused).
        private val ECC_PER_BLOCK = intArrayOf(-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24)
        private val BLOCKS = intArrayOf(-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10)
        private const val FORMAT_BITS_M = 0

        /** Encodes [text]; fails with [IllegalArgumentException] when it does not fit version [MAX_VERSION]. */
        fun encode(text: String): QrCode {
            val data = text.encodeToByteArray()
            val version = (1..MAX_VERSION).firstOrNull { v -> 4 + countBits(v) + 8 * data.size <= dataCodewords(v) * 8 }
                ?: throw IllegalArgumentException("Text of ${data.size} bytes does not fit a version $MAX_VERSION QR code")
            val codewords = addEccAndInterleave(version, dataCodewordsFor(version, data))
            return Builder(version).build(codewords)
        }

        private fun countBits(version: Int): Int = if (version <= 9) 8 else 16

        private fun rawDataModules(version: Int): Int {
            var result = (16 * version + 128) * version + 64
            if (version >= 2) {
                val align = version / 7 + 2
                result -= (25 * align - 10) * align - 55
                if (version >= 7) result -= 36
            }
            return result
        }

        private fun dataCodewords(version: Int): Int = rawDataModules(version) / 8 - ECC_PER_BLOCK[version] * BLOCKS[version]

        private fun dataCodewordsFor(version: Int, data: ByteArray): ByteArray {
            val bits = BitBuffer()
            bits.append(0b0100, 4)
            bits.append(data.size, countBits(version))
            data.forEach { bits.append(it.toInt() and 0xff, 8) }
            val capacity = dataCodewords(version) * 8
            bits.append(0, minOf(4, capacity - bits.length))
            bits.append(0, (8 - bits.length % 8) % 8)
            var pad = 0xEC
            while (bits.length < capacity) {
                bits.append(pad, 8)
                pad = pad xor (0xEC xor 0x11)
            }
            return bits.toBytes()
        }

        private fun addEccAndInterleave(version: Int, data: ByteArray): ByteArray {
            val numBlocks = BLOCKS[version]
            val eccLen = ECC_PER_BLOCK[version]
            val rawCodewords = rawDataModules(version) / 8
            val numShortBlocks = numBlocks - rawCodewords % numBlocks
            val shortBlockLen = rawCodewords / numBlocks
            val divisor = reedSolomonDivisor(eccLen)
            val blocks = ArrayList<ByteArray>(numBlocks)
            var k = 0
            for (i in 0 until numBlocks) {
                val dataLen = shortBlockLen - eccLen + (if (i < numShortBlocks) 0 else 1)
                val dat = data.copyOfRange(k, k + dataLen)
                k += dataLen
                val ecc = reedSolomonRemainder(dat, divisor)
                // Short blocks get a placeholder byte so every block has the same length while interleaving.
                val block = if (i < numShortBlocks) dat + byteArrayOf(0) + ecc else dat + ecc
                blocks += block
            }
            val result = ByteArray(rawCodewords)
            var n = 0
            for (i in blocks[0].indices) {
                for (j in blocks.indices) {
                    if (i != shortBlockLen - eccLen || j >= numShortBlocks) result[n++] = blocks[j][i]
                }
            }
            return result
        }

        private fun reedSolomonDivisor(degree: Int): IntArray {
            val result = IntArray(degree)
            result[degree - 1] = 1
            var root = 1
            for (i in 0 until degree) {
                for (j in 0 until degree) {
                    result[j] = gfMultiply(result[j], root)
                    if (j + 1 < degree) result[j] = result[j] xor result[j + 1]
                }
                root = gfMultiply(root, 0x02)
            }
            return result
        }

        private fun reedSolomonRemainder(data: ByteArray, divisor: IntArray): ByteArray {
            val result = IntArray(divisor.size)
            for (b in data) {
                val factor = (b.toInt() and 0xff) xor result[0]
                for (i in 0 until result.size - 1) result[i] = result[i + 1]
                result[result.size - 1] = 0
                for (i in result.indices) result[i] = result[i] xor gfMultiply(divisor[i], factor)
            }
            return ByteArray(result.size) { result[it].toByte() }
        }

        private fun gfMultiply(x: Int, y: Int): Int {
            var z = 0
            for (i in 7 downTo 0) {
                z = (z shl 1) xor ((z ushr 7) * 0x11D)
                z = z xor (((y ushr i) and 1) * x)
            }
            return z
        }
    }

    private class BitBuffer {
        private val bits = ArrayList<Boolean>()
        val length: Int get() = bits.size

        fun append(value: Int, count: Int) {
            for (i in count - 1 downTo 0) bits += ((value ushr i) and 1) != 0
        }

        fun toBytes(): ByteArray {
            val out = ByteArray(bits.size / 8)
            bits.forEachIndexed { i, bit -> if (bit) out[i ushr 3] = (out[i ushr 3].toInt() or (1 shl (7 - (i and 7)))).toByte() }
            return out
        }
    }

    private class Builder(private val version: Int) {
        private val size = version * 4 + 17
        private val modules = Array(size) { BooleanArray(size) }
        private val function = Array(size) { BooleanArray(size) }

        fun build(codewords: ByteArray): QrCode {
            drawFunctionPatterns()
            drawCodewords(codewords)
            var bestMask = 0
            var bestPenalty = Int.MAX_VALUE
            for (mask in 0..7) {
                applyMask(mask)
                drawFormatBits(mask)
                val penalty = penalty()
                if (penalty < bestPenalty) {
                    bestPenalty = penalty
                    bestMask = mask
                }
                applyMask(mask)
            }
            applyMask(bestMask)
            drawFormatBits(bestMask)
            return QrCode(version, modules)
        }

        private fun set(x: Int, y: Int, dark: Boolean) {
            modules[y][x] = dark
            function[y][x] = true
        }

        private fun drawFunctionPatterns() {
            for (i in 0 until size) {
                set(6, i, i % 2 == 0)
                set(i, 6, i % 2 == 0)
            }
            drawFinder(3, 3)
            drawFinder(size - 4, 3)
            drawFinder(3, size - 4)
            val positions = alignmentPositions()
            val n = positions.size
            for (i in 0 until n) {
                for (j in 0 until n) {
                    if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0)) continue
                    drawAlignment(positions[i], positions[j])
                }
            }
            drawFormatBits(0)
            drawVersion()
        }

        private fun drawFinder(cx: Int, cy: Int) {
            for (dy in -4..4) {
                for (dx in -4..4) {
                    val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                    val x = cx + dx
                    val y = cy + dy
                    if (x in 0 until size && y in 0 until size) set(x, y, dist != 2 && dist != 4)
                }
            }
        }

        private fun drawAlignment(cx: Int, cy: Int) {
            for (dy in -2..2) {
                for (dx in -2..2) set(cx + dx, cy + dy, maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1)
            }
        }

        private fun alignmentPositions(): IntArray {
            if (version == 1) return IntArray(0)
            val n = version / 7 + 2
            val step = (version * 4 + n * 2 + 1) / (n * 2 - 2) * 2
            val result = IntArray(n)
            result[0] = 6
            var pos = size - 7
            for (i in n - 1 downTo 1) {
                result[i] = pos
                pos -= step
            }
            return result
        }

        private fun drawFormatBits(mask: Int) {
            val data = (FORMAT_BITS_M shl 3) or mask
            var rem = data
            repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
            val bits = ((data shl 10) or rem) xor 0x5412
            fun bit(i: Int) = ((bits ushr i) and 1) != 0
            for (i in 0..5) set(8, i, bit(i))
            set(8, 7, bit(6))
            set(8, 8, bit(7))
            set(7, 8, bit(8))
            for (i in 9..14) set(14 - i, 8, bit(i))
            for (i in 0..7) set(size - 1 - i, 8, bit(i))
            for (i in 8..14) set(8, size - 15 + i, bit(i))
            set(8, size - 8, true)
        }

        private fun drawVersion() {
            if (version < 7) return
            var rem = version
            repeat(12) { rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25) }
            val bits = (version shl 12) or rem
            for (i in 0..17) {
                val bit = ((bits ushr i) and 1) != 0
                val a = size - 11 + i % 3
                val b = i / 3
                set(a, b, bit)
                set(b, a, bit)
            }
        }

        private fun drawCodewords(data: ByteArray) {
            var i = 0
            var right = size - 1
            while (right >= 1) {
                if (right == 6) right = 5
                for (vert in 0 until size) {
                    for (j in 0..1) {
                        val x = right - j
                        val upward = ((right + 1) and 2) == 0
                        val y = if (upward) size - 1 - vert else vert
                        if (!function[y][x] && i < data.size * 8) {
                            modules[y][x] = ((data[i ushr 3].toInt() ushr (7 - (i and 7))) and 1) != 0
                            i++
                        }
                    }
                }
                right -= 2
            }
        }

        private fun applyMask(mask: Int) {
            for (y in 0 until size) {
                for (x in 0 until size) {
                    val invert = when (mask) {
                        0 -> (x + y) % 2 == 0
                        1 -> y % 2 == 0
                        2 -> x % 3 == 0
                        3 -> (x + y) % 3 == 0
                        4 -> (x / 3 + y / 2) % 2 == 0
                        5 -> x * y % 2 + x * y % 3 == 0
                        6 -> (x * y % 2 + x * y % 3) % 2 == 0
                        else -> ((x + y) % 2 + x * y % 3) % 2 == 0
                    }
                    if (invert && !function[y][x]) modules[y][x] = !modules[y][x]
                }
            }
        }

        /** The four penalty rules of ISO/IEC 18004 section 7.8.3. */
        private fun penalty(): Int {
            var result = 0
            for (line in 0 until size) {
                result += linePenalty { modules[line][it] }
                result += linePenalty { modules[it][line] }
            }
            for (y in 0 until size - 1) {
                for (x in 0 until size - 1) {
                    val c = modules[y][x]
                    if (c == modules[y][x + 1] && c == modules[y + 1][x] && c == modules[y + 1][x + 1]) result += 3
                }
            }
            val dark = modules.sumOf { row -> row.count { it } }
            val total = size * size
            val k = (kotlin.math.abs(dark * 20 - total * 10) + total - 1) / total - 1
            result += k.coerceAtLeast(0) * 10
            return result
        }

        private fun linePenalty(at: (Int) -> Boolean): Int {
            var result = 0
            var runColor = at(0)
            var runLength = 1
            for (i in 1 until size) {
                val c = at(i)
                if (c == runColor) {
                    runLength++
                } else {
                    if (runLength >= 5) result += 3 + (runLength - 5)
                    runColor = c
                    runLength = 1
                }
            }
            if (runLength >= 5) result += 3 + (runLength - 5)
            // Finder-like 1:1:3:1:1 runs with four light modules on one side.
            for (i in 0..size - 7) {
                if (at(i) && !at(i + 1) && at(i + 2) && at(i + 3) && at(i + 4) && !at(i + 5) && at(i + 6)) {
                    val lightBefore = (1..4).all { i - it < 0 || !at(i - it) }
                    val lightAfter = (1..4).all { i + 6 + it >= size || !at(i + 6 + it) }
                    if (lightBefore || lightAfter) result += 40
                }
            }
            return result
        }
    }
}
