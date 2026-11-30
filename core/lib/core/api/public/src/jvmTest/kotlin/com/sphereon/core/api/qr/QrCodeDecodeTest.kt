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

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Draws codes of several sizes and reads them back with ZXing, an independent decoder. */
class QrCodeDecodeTest {
    @Test
    fun shortTextRoundTrips() {
        assertRoundTrip("HELLO")
    }

    @Test
    fun authenticatorKeyUrisOfTypicalAndLongLengthRoundTrip() {
        assertRoundTrip(
            "otpauth://totp/Example%20Bank:alice%40example.org?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" +
                "&issuer=Example%20Bank&algorithm=SHA1&digits=6&period=30",
        )
        assertRoundTrip("otpauth://totp/" + "x".repeat(300))
    }

    @Test
    fun everyVersionUpToTheMaximumRoundTrips() {
        for (length in listOf(1, 14, 15, 30, 60, 100, 150, 200, 213, 214, 260, 330, 400, 412)) {
            assertRoundTrip("a".repeat(length - 1) + "z")
        }
    }

    @Test
    fun textBeyondTheMaximumVersionIsRefused() {
        assertFailsWith<IllegalArgumentException> { QrCode.encode("a".repeat(413)) }
    }

    @Test
    fun svgDrawsEveryDarkModule() {
        val code = QrCode.encode("HELLO")
        val svg = code.toSvg()
        assertTrue(svg.startsWith("<svg xmlns=\"http://www.w3.org/2000/svg\""))
        val dark = (0 until code.size).sumOf { y -> (0 until code.size).count { x -> code.isDark(x, y) } }
        assertEquals(dark, Regex("h1v1h-1z").findAll(svg).count())
    }

    private fun assertRoundTrip(text: String) {
        val code = QrCode.encode(text)
        assertEquals(code.version * 4 + 17, code.size)
        val decoded = QRCodeReader().decode(bitmap(code), mapOf(DecodeHintType.PURE_BARCODE to true))
        assertEquals(text, decoded.text, "version ${code.version}")
    }

    private fun bitmap(code: QrCode, scale: Int = 4, quiet: Int = 4): BinaryBitmap {
        val side = (code.size + 2 * quiet) * scale
        val pixels = ByteArray(side * side) { 0xff.toByte() }
        for (y in 0 until code.size) {
            for (x in 0 until code.size) {
                if (!code.isDark(x, y)) continue
                for (dy in 0 until scale) for (dx in 0 until scale) {
                    pixels[((y + quiet) * scale + dy) * side + (x + quiet) * scale + dx] = 0
                }
            }
        }
        val source = object : LuminanceSource(side, side) {
            override fun getRow(y: Int, row: ByteArray?): ByteArray = pixels.copyOfRange(y * side, (y + 1) * side)

            override fun getMatrix(): ByteArray = pixels
        }
        return BinaryBitmap(HybridBinarizer(source))
    }
}
