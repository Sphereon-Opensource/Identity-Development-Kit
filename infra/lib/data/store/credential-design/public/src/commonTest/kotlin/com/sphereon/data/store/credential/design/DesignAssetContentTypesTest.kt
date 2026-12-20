/*
 * Copyright 2023-2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.data.store.credential.design

import com.sphereon.data.store.credential.design.model.DesignAssetType
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DesignAssetContentTypesTest {
    private val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D)
    private val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10)
    private val webp = "RIFF".encodeToByteArray() + byteArrayOf(0x24, 0x00, 0x00, 0x00) + "WEBPVP8 ".encodeToByteArray()
    private val pdf = "%PDF-1.7\n%âã\n1 0 obj\n".encodeToByteArray()
    private val svg = """<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"/>""".encodeToByteArray()
    private val html = "<!DOCTYPE html><html><body><script>alert(1)</script></body></html>".encodeToByteArray()
    private val zip = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00)
    private val random = byteArrayOf(0x13, 0x37, 0x00, 0x7F, 0x42, 0x01, 0x02, 0x03)

    @Test
    fun detectsPngBySignature() {
        assertEquals("image/png", detectDesignAssetContentType(png))
    }

    @Test
    fun detectsJpegBySignature() {
        assertEquals("image/jpeg", detectDesignAssetContentType(jpeg))
    }

    @Test
    fun detectsWebpByRiffContainerTag() {
        assertEquals("image/webp", detectDesignAssetContentType(webp))
    }

    @Test
    fun riffWithoutWebpTagIsNotWebp() {
        val wav = "RIFF".encodeToByteArray() + byteArrayOf(0x24, 0x00, 0x00, 0x00) + "WAVEfmt ".encodeToByteArray()
        assertNull(detectDesignAssetContentType(wav))
    }

    @Test
    fun detectsPdfByHeader() {
        assertEquals("application/pdf", detectDesignAssetContentType(pdf))
    }

    @Test
    fun detectsBareSvg() {
        assertEquals("image/svg+xml", detectDesignAssetContentType(svg))
    }

    @Test
    fun detectsSvgAfterXmlPrologCommentsAndDoctype() {
        val withProlog =
            """
            ${'﻿'}<?xml version="1.0" encoding="UTF-8" standalone="no"?>
            <!-- Generator: a drawing tool, <svg> mentioned in a comment -->
            <?xml-stylesheet href="style.css" type="text/css"?>
            <!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd" [
              <!ENTITY brand "Example">
            ]>
            <!-- another comment -->
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>
            """.trimIndent().encodeToByteArray()
        assertEquals("image/svg+xml", detectDesignAssetContentType(withProlog))
    }

    @Test
    fun detectsSvgWithNamespacePrefixAndWithoutAttributes() {
        assertEquals("image/svg+xml", detectDesignAssetContentType("<svg:svg xmlns:svg=\"http://www.w3.org/2000/svg\"/>".encodeToByteArray()))
        assertEquals("image/svg+xml", detectDesignAssetContentType("<svg></svg>".encodeToByteArray()))
    }

    @Test
    fun xmlWithAnotherRootIsNotSvg() {
        val xml = """<?xml version="1.0"?><!-- <svg> --><html><svg/></html>""".encodeToByteArray()
        assertNull(detectDesignAssetContentType(xml))
        assertNull(detectDesignAssetContentType("<svgx/>".encodeToByteArray()))
    }

    @Test
    fun unterminatedPrologIsNotSvg() {
        assertNull(detectDesignAssetContentType("<!-- never closed <svg/>".encodeToByteArray()))
        assertNull(detectDesignAssetContentType("<?xml version=\"1.0\"".encodeToByteArray()))
    }

    @Test
    fun htmlZipRandomAndEmptyBytesAreNotDetected() {
        assertNull(detectDesignAssetContentType(html))
        assertNull(detectDesignAssetContentType(zip))
        assertNull(detectDesignAssetContentType(random))
        assertNull(detectDesignAssetContentType(ByteArray(0)))
    }

    @Test
    fun logoAndBackgroundAcceptImagesOnly() {
        for (assetType in listOf(DesignAssetType.LOGO, DesignAssetType.BACKGROUND_IMAGE)) {
            assertEquals("image/png", detectAllowedDesignAssetContentType(assetType, png).value)
            assertEquals("image/jpeg", detectAllowedDesignAssetContentType(assetType, jpeg).value)
            assertEquals("image/webp", detectAllowedDesignAssetContentType(assetType, webp).value)
            assertEquals("image/svg+xml", detectAllowedDesignAssetContentType(assetType, svg).value)
            assertTrue(detectAllowedDesignAssetContentType(assetType, pdf).isErr)
        }
    }

    @Test
    fun svgTemplateAcceptsSvgOnly() {
        assertEquals("image/svg+xml", detectAllowedDesignAssetContentType(DesignAssetType.SVG_TEMPLATE, svg).value)
        assertTrue(detectAllowedDesignAssetContentType(DesignAssetType.SVG_TEMPLATE, png).isErr)
        assertTrue(detectAllowedDesignAssetContentType(DesignAssetType.SVG_TEMPLATE, pdf).isErr)
    }

    @Test
    fun pdfTemplateAcceptsPdfOnly() {
        assertEquals("application/pdf", detectAllowedDesignAssetContentType(DesignAssetType.PDF_TEMPLATE, pdf).value)
        assertTrue(detectAllowedDesignAssetContentType(DesignAssetType.PDF_TEMPLATE, svg).isErr)
        assertTrue(detectAllowedDesignAssetContentType(DesignAssetType.PDF_TEMPLATE, png).isErr)
    }

    @Test
    fun refusalIsAValidationErrorNamingTheAllowedTypes() {
        for (content in listOf(html, zip, random)) {
            val result = detectAllowedDesignAssetContentType(DesignAssetType.LOGO, content)
            assertTrue(result.isErr)
            assertEquals("ILLEGAL_ARGUMENT_ERROR", result.error.code)
            val message = result.error.message.defaultMessage
            listOf("image/png", "image/jpeg", "image/webp", "image/svg+xml").forEach { allowed ->
                assertTrue(allowed in message, "Expected '$allowed' in: $message")
            }
        }
        val pdfAsLogo = detectAllowedDesignAssetContentType(DesignAssetType.LOGO, pdf)
        assertTrue("application/pdf" in pdfAsLogo.error.message.defaultMessage)
    }

    @Test
    fun urlExtensionFollowsEachDetectedType() {
        assertEquals("png", PublicDesignAssetPaths.extensionForContentType(detectDesignAssetContentType(png)))
        assertEquals("jpg", PublicDesignAssetPaths.extensionForContentType(detectDesignAssetContentType(jpeg)))
        assertEquals("webp", PublicDesignAssetPaths.extensionForContentType(detectDesignAssetContentType(webp)))
        assertEquals("svg", PublicDesignAssetPaths.extensionForContentType(detectDesignAssetContentType(svg)))
        assertEquals("pdf", PublicDesignAssetPaths.extensionForContentType(detectDesignAssetContentType(pdf)))
    }
}
