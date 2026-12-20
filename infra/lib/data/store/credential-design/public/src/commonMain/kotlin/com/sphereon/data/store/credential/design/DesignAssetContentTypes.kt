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

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.validation.validate
import com.sphereon.data.store.credential.design.model.DesignAssetType
import io.konform.validation.Validation

const val DESIGN_ASSET_PNG: String = "image/png"
const val DESIGN_ASSET_JPEG: String = "image/jpeg"
const val DESIGN_ASSET_WEBP: String = "image/webp"
const val DESIGN_ASSET_SVG: String = "image/svg+xml"
const val DESIGN_ASSET_PDF: String = "application/pdf"

private val PNG_SIGNATURE = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
private val JPEG_SIGNATURE = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())
private val RIFF_TAG = "RIFF".encodeToByteArray()
private val WEBP_TAG = "WEBP".encodeToByteArray()
private val PDF_HEADER = "%PDF-".encodeToByteArray()
private val UTF8_BOM = byteArrayOf(0xEF.toByte(), 0xBB.toByte(), 0xBF.toByte())

/**
 * Detects the media type of a design asset from its bytes, independent of what the uploading
 * client claims. Recognises PNG, JPEG and WebP by their signatures, PDF by its `%PDF-` header and
 * SVG as XML text whose root element is `svg` (an XML declaration, comments, processing
 * instructions and a doctype may precede it).
 *
 * @return one of [DESIGN_ASSET_PNG], [DESIGN_ASSET_JPEG], [DESIGN_ASSET_WEBP], [DESIGN_ASSET_PDF]
 *   or [DESIGN_ASSET_SVG], or `null` when the bytes are none of these
 */
fun detectDesignAssetContentType(data: ByteArray): String? =
    when {
        data.startsWith(PNG_SIGNATURE) -> DESIGN_ASSET_PNG
        data.startsWith(JPEG_SIGNATURE) -> DESIGN_ASSET_JPEG
        data.startsWith(RIFF_TAG) && data.startsWith(WEBP_TAG, offset = 8) -> DESIGN_ASSET_WEBP
        data.startsWith(PDF_HEADER) -> DESIGN_ASSET_PDF
        hasSvgRootElement(data) -> DESIGN_ASSET_SVG
        else -> null
    }

/** The media types an asset of [assetType] may have, in the order they are named to a caller. */
fun allowedDesignAssetContentTypes(assetType: DesignAssetType): List<String> =
    when (assetType) {
        DesignAssetType.LOGO, DesignAssetType.BACKGROUND_IMAGE ->
            listOf(DESIGN_ASSET_PNG, DESIGN_ASSET_JPEG, DESIGN_ASSET_WEBP, DESIGN_ASSET_SVG)
        DesignAssetType.SVG_TEMPLATE -> listOf(DESIGN_ASSET_SVG)
        DesignAssetType.PDF_TEMPLATE -> listOf(DESIGN_ASSET_PDF)
    }

/** An uploaded asset's [assetType] together with the media type detected from its bytes, if any. */
data class DesignAssetContent(
    val assetType: DesignAssetType,
    val detectedContentType: String?,
)

val designAssetContentValidator: Validation<DesignAssetContent> =
    Validation {
        dynamic { content ->
            val allowed = allowedDesignAssetContentTypes(content.assetType)
            DesignAssetContent::detectedContentType {
                constrain(
                    "a ${content.assetType} asset must be ${allowed.joinToString(", ")}; " +
                        "the uploaded content is ${content.detectedContentType ?: "none of these"}",
                ) { detected -> detected in allowed }
            }
        }
    }

/**
 * Detects the media type of [data] and checks that an asset of [assetType] may have it.
 *
 * @return the detected media type, to be stored with the asset in place of any client-declared type;
 *   or an ILLEGAL_ARGUMENT_ERROR naming the allowed types when the content does not fit [assetType]
 */
fun detectAllowedDesignAssetContentType(
    assetType: DesignAssetType,
    data: ByteArray,
): IdkResult<String, IdkError> {
    val detected = detectDesignAssetContentType(data)
    return validate(designAssetContentValidator, DesignAssetContent(assetType, detected)) { details ->
        IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Validation failed: ${details.joinToString("; ") { it.message }}")
    }.map { detected!! }
}

private fun ByteArray.startsWith(
    prefix: ByteArray,
    offset: Int = 0,
): Boolean {
    if (size < offset + prefix.size) return false
    return prefix.indices.all { this[offset + it] == prefix[it] }
}

/**
 * True when [data] is XML text whose root element is `svg` (with or without a namespace prefix).
 * Skips a UTF-8 byte order mark, whitespace, the XML declaration, processing instructions, comments
 * and a doctype (including an internal subset) before the root element.
 */
private fun hasSvgRootElement(data: ByteArray): Boolean {
    val bytes = if (data.startsWith(UTF8_BOM)) data.copyOfRange(UTF8_BOM.size, data.size) else data
    val text = bytes.decodeToString()
    var index = 0
    while (true) {
        while (index < text.length && text[index].isWhitespace()) index++
        if (index >= text.length || text[index] != '<') return false
        index =
            when {
                text.startsWith("<?", index) -> text.indexOf("?>", index + 2).takeIf { it >= 0 }?.plus(2) ?: return false
                text.startsWith("<!--", index) -> text.indexOf("-->", index + 4).takeIf { it >= 0 }?.plus(3) ?: return false
                text.startsWith("<!DOCTYPE", index) -> endOfDoctype(text, index) ?: return false
                else -> return isSvgElementName(text, index + 1)
            }
    }
}

/** Returns the index just past the doctype that starts at [start], or `null` when it is not closed. */
private fun endOfDoctype(
    text: String,
    start: Int,
): Int? {
    var inSubset = false
    for (index in start until text.length) {
        when (text[index]) {
            '[' -> inSubset = true
            ']' -> inSubset = false
            '>' -> if (!inSubset) return index + 1
        }
    }
    return null
}

private fun isSvgElementName(
    text: String,
    nameStart: Int,
): Boolean {
    var nameEnd = nameStart
    while (nameEnd < text.length && !text[nameEnd].isWhitespace() && text[nameEnd] != '>' && text[nameEnd] != '/') nameEnd++
    if (nameEnd >= text.length) return false
    return text.substring(nameStart, nameEnd).substringAfterLast(':') == "svg"
}
