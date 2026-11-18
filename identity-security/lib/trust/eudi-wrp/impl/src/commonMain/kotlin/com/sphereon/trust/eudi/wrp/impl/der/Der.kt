/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl.der

/**
 * Minimal DER reader and writer for the certificate fields this module reads and the extensions it builds.
 * Only definite lengths are accepted, as DER requires.
 */
internal class DerElement(
    /** The full identifier octet (class, constructed bit and tag number below 31). */
    val tag: Int,
    val content: ByteArray,
    /** The complete encoding including tag and length. */
    val encoded: ByteArray,
) {
    val constructed: Boolean get() = tag and 0x20 != 0
    val tagClass: Int get() = tag and 0xC0
    val tagNumber: Int get() = tag and 0x1F

    /** Child elements of a constructed element. */
    val children: List<DerElement> by lazy { if (constructed) Der.parseAll(content) else emptyList() }

    fun isContext(number: Int): Boolean = tagClass == Der.CLASS_CONTEXT && tagNumber == number
}

internal object Der {
    const val CLASS_UNIVERSAL = 0x00
    const val CLASS_CONTEXT = 0x80

    const val BOOLEAN = 0x01
    const val INTEGER = 0x02
    const val BIT_STRING = 0x03
    const val OCTET_STRING = 0x04
    const val NULL = 0x05
    const val OID = 0x06
    const val UTF8_STRING = 0x0C
    const val PRINTABLE_STRING = 0x13
    const val T61_STRING = 0x14
    const val IA5_STRING = 0x16
    const val UTC_TIME = 0x17
    const val GENERALIZED_TIME = 0x18
    const val UNIVERSAL_STRING = 0x1C
    const val BMP_STRING = 0x1E
    const val SEQUENCE = 0x30
    const val SET = 0x31

    fun parse(bytes: ByteArray): DerElement {
        val (element, next) = read(bytes, 0)
        require(next == bytes.size) { "Trailing data after DER element" }
        return element
    }

    fun parseAll(bytes: ByteArray): List<DerElement> {
        val out = mutableListOf<DerElement>()
        var offset = 0
        while (offset < bytes.size) {
            val (element, next) = read(bytes, offset)
            out += element
            offset = next
        }
        return out
    }

    private fun read(
        bytes: ByteArray,
        start: Int,
    ): Pair<DerElement, Int> {
        require(start < bytes.size) { "DER truncated at tag" }
        val tag = bytes[start].toInt() and 0xFF
        require(tag and 0x1F != 0x1F) { "High tag numbers are not supported" }
        var offset = start + 1
        require(offset < bytes.size) { "DER truncated at length" }
        val first = bytes[offset].toInt() and 0xFF
        offset++
        val length: Int =
            if (first < 0x80) {
                first
            } else {
                val count = first and 0x7F
                require(count in 1..4) { "Unsupported DER length encoding" }
                var len = 0
                repeat(count) {
                    require(offset < bytes.size) { "DER truncated in length" }
                    len = (len shl 8) or (bytes[offset].toInt() and 0xFF)
                    offset++
                }
                require(len >= 0) { "DER length overflow" }
                len
            }
        val end = offset + length
        require(end <= bytes.size && end >= offset) { "DER content exceeds input" }
        return DerElement(tag, bytes.copyOfRange(offset, end), bytes.copyOfRange(start, end)) to end
    }

    // ---------------------------------------------------------------- writing

    fun encode(
        tag: Int,
        content: ByteArray,
    ): ByteArray = byteArrayOf(tag.toByte()) + length(content.size) + content

    private fun length(len: Int): ByteArray =
        when {
            len < 0x80 -> byteArrayOf(len.toByte())
            len <= 0xFF -> byteArrayOf(0x81.toByte(), len.toByte())
            len <= 0xFFFF -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
            len <= 0xFFFFFF -> byteArrayOf(0x83.toByte(), (len shr 16).toByte(), (len shr 8).toByte(), len.toByte())
            else -> byteArrayOf(0x84.toByte(), (len shr 24).toByte(), (len shr 16).toByte(), (len shr 8).toByte(), len.toByte())
        }

    fun sequence(vararg parts: ByteArray): ByteArray = encode(SEQUENCE, concat(parts.toList()))

    fun sequence(parts: List<ByteArray>): ByteArray = encode(SEQUENCE, concat(parts))

    fun set(parts: List<ByteArray>): ByteArray = encode(SET, concat(parts.sortedWith(::compareDer)))

    fun octetString(value: ByteArray): ByteArray = encode(OCTET_STRING, value)

    fun boolean(value: Boolean): ByteArray = encode(BOOLEAN, byteArrayOf(if (value) 0xFF.toByte() else 0x00))

    fun utf8(value: String): ByteArray = encode(UTF8_STRING, value.encodeToByteArray())

    fun printable(value: String): ByteArray = encode(PRINTABLE_STRING, value.encodeToByteArray())

    fun ia5(value: String): ByteArray = encode(IA5_STRING, value.encodeToByteArray())

    fun contextPrimitive(
        number: Int,
        content: ByteArray,
    ): ByteArray = encode(CLASS_CONTEXT or number, content)

    fun contextConstructed(
        number: Int,
        content: ByteArray,
    ): ByteArray = encode(CLASS_CONTEXT or 0x20 or number, content)

    /** BIT STRING with the given named bits set, encoded with the minimum length (DER). */
    fun namedBits(vararg bits: Int): ByteArray {
        val highest = bits.maxOrNull() ?: return encode(BIT_STRING, byteArrayOf(0))
        val byteCount = highest / 8 + 1
        val data = ByteArray(byteCount)
        bits.forEach { bit -> data[bit / 8] = (data[bit / 8].toInt() or (0x80 ushr (bit % 8))).toByte() }
        val unused = 7 - (highest % 8)
        return encode(BIT_STRING, byteArrayOf(unused.toByte()) + data)
    }

    fun oid(dotted: String): ByteArray = encode(OID, oidContent(dotted))

    fun oidContent(dotted: String): ByteArray {
        val arcs = dotted.split('.').map { it.toLong() }
        require(arcs.size >= 2) { "OID needs at least two arcs: $dotted" }
        val out = mutableListOf<Byte>()
        out += base128(arcs[0] * 40 + arcs[1])
        arcs.drop(2).forEach { out += base128(it) }
        return out.toByteArray()
    }

    private fun base128(value: Long): List<Byte> {
        require(value >= 0) { "Negative OID arc" }
        if (value == 0L) return listOf(0)
        val groups = mutableListOf<Byte>()
        var v = value
        while (v > 0) {
            groups += (v and 0x7F).toByte()
            v = v shr 7
        }
        groups.reverse()
        return groups.mapIndexed { i, b -> if (i < groups.size - 1) (b.toInt() or 0x80).toByte() else b }
    }

    fun oidString(content: ByteArray): String {
        require(content.isNotEmpty()) { "Empty OID" }
        val arcs = mutableListOf<Long>()
        var value = 0L
        var first = true
        for (b in content) {
            val v = b.toInt() and 0xFF
            value = (value shl 7) or (v and 0x7F).toLong()
            if (v and 0x80 == 0) {
                if (first) {
                    val a = if (value < 40) 0 else if (value < 80) 1 else 2
                    arcs += a.toLong()
                    arcs += value - a * 40
                    first = false
                } else {
                    arcs += value
                }
                value = 0
            }
        }
        return arcs.joinToString(".")
    }

    /** Decodes an X.500 directory string (UTF8, Printable, IA5, T61, BMP, Universal). */
    fun string(element: DerElement): String =
        when (element.tag) {
            BMP_STRING -> {
                val sb = StringBuilder()
                var i = 0
                while (i + 1 < element.content.size) {
                    sb.append((((element.content[i].toInt() and 0xFF) shl 8) or (element.content[i + 1].toInt() and 0xFF)).toChar())
                    i += 2
                }
                sb.toString()
            }
            UNIVERSAL_STRING -> {
                val sb = StringBuilder()
                var i = 0
                while (i + 3 < element.content.size) {
                    val cp =
                        ((element.content[i].toInt() and 0xFF) shl 24) or ((element.content[i + 1].toInt() and 0xFF) shl 16) or
                            ((element.content[i + 2].toInt() and 0xFF) shl 8) or (element.content[i + 3].toInt() and 0xFF)
                    if (cp < 0x10000) {
                        sb.append(cp.toChar())
                    } else {
                        val v = cp - 0x10000
                        sb.append((0xD800 + (v shr 10)).toChar())
                        sb.append((0xDC00 + (v and 0x3FF)).toChar())
                    }
                    i += 4
                }
                sb.toString()
            }
            T61_STRING -> element.content.map { (it.toInt() and 0xFF).toChar() }.joinToString("")
            else -> element.content.decodeToString()
        }

    fun concat(parts: List<ByteArray>): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var offset = 0
        parts.forEach {
            it.copyInto(out, offset)
            offset += it.size
        }
        return out
    }

    private fun compareDer(
        a: ByteArray,
        b: ByteArray,
    ): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val x = a[i].toInt() and 0xFF
            val y = b[i].toInt() and 0xFF
            if (x != y) return x - y
        }
        return a.size - b.size
    }
}
