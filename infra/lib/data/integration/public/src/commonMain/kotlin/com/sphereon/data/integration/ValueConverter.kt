/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.data.integration

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonUnquotedLiteral

/**
 * Deterministic scalar conversion behind the CONVERT transformation step. Every failure is a
 * [ConversionException] whose detail never contains the converted value. Numbers are parsed, scaled and written
 * as exact decimals: a result that cannot be held exactly is a lossy conversion, never a rounded one.
 */
internal object ValueConverter {

    fun convert(
        value: JsonElement,
        conversion: ValueConversion,
    ): JsonElement {
        validate(conversion)
        if (value is JsonNull) return JsonNull

        var current: JsonElement = value
        var sourceType = conversion.sourceType
        if (conversion.entryCodes.isNotEmpty()) {
            val code = scalar(value, sourceType).content
            val mapped = conversion.entryCodes[code] ?: throw ConversionException(ConversionFailureReason.UNMAPPED_ENTRY_CODE, "no entry for the source code")
            current = JsonPrimitive(mapped)
            sourceType = ConversionValueType.Text
        }
        val target = conversion.targetType
        return when (sourceType) {
            ConversionValueType.Text ->
                when (target) {
                    ConversionValueType.Text -> JsonPrimitive(scalar(current, sourceType).content)
                    ConversionValueType.Numeric -> emitNumeric(scale(parseNumber(scalar(current, sourceType).content), conversion), conversion)
                    ConversionValueType.Boolean -> JsonPrimitive(parseBooleanText(scalar(current, sourceType).content))
                    ConversionValueType.DateTime -> dateTime(current, sourceType, conversion)
                    else -> unsupported(conversion)
                }
            ConversionValueType.Numeric ->
                when (target) {
                    ConversionValueType.Text -> {
                        parseNumber(scalar(current, sourceType).content)
                        JsonPrimitive(scalar(current, sourceType).content)
                    }
                    ConversionValueType.Numeric -> emitNumeric(scale(parseNumber(scalar(current, sourceType).content), conversion), conversion)
                    ConversionValueType.Boolean -> {
                        val n = parseNumber(scalar(current, sourceType).content)
                        when {
                            n.isZero -> JsonPrimitive(false)
                            n.isOne -> JsonPrimitive(true)
                            else -> throw ConversionException(ConversionFailureReason.LOSSY, "only 0 and 1 convert to a boolean")
                        }
                    }
                    else -> unsupported(conversion)
                }
            ConversionValueType.Boolean ->
                when (target) {
                    ConversionValueType.Text -> JsonPrimitive(parseBooleanLiteral(scalar(current, sourceType).content).toString())
                    ConversionValueType.Numeric -> JsonPrimitive(if (parseBooleanLiteral(scalar(current, sourceType).content)) 1 else 0)
                    ConversionValueType.Boolean -> JsonPrimitive(parseBooleanLiteral(scalar(current, sourceType).content))
                    else -> unsupported(conversion)
                }
            ConversionValueType.DateTime ->
                when (target) {
                    ConversionValueType.Text, ConversionValueType.DateTime -> dateTime(current, sourceType, conversion)
                    else -> unsupported(conversion)
                }
            else -> unsupported(conversion)
        }
    }

    private fun unsupported(conversion: ValueConversion): Nothing =
        throw ConversionException(
            ConversionFailureReason.UNSUPPORTED_CONVERSION,
            "no conversion from ${conversion.sourceType.name} to ${conversion.targetType.name}",
        )

    private fun validate(c: ValueConversion) {
        val convertible = setOf(ConversionValueType.Text, ConversionValueType.Numeric, ConversionValueType.Boolean, ConversionValueType.DateTime)
        if (c.sourceType !in convertible || c.targetType !in convertible) unsupported(c)
        val su = c.sourceUnit
        val tu = c.targetUnit
        if (su != null && tu != null && su != tu && c.unitFactor == null) {
            throw ConversionException(ConversionFailureReason.INVALID_CONVERSION, "different units need a unitFactor")
        }
        if (c.unitFactor != null) {
            factorOf(c)
            if (c.targetType != ConversionValueType.Numeric ||
                (c.sourceType != ConversionValueType.Numeric && c.sourceType != ConversionValueType.Text) ||
                c.entryCodes.isNotEmpty()
            ) {
                throw ConversionException(ConversionFailureReason.INVALID_CONVERSION, "unitFactor applies to a Text or Numeric source and a Numeric target without entry codes")
            }
        }
        if (c.targetType == ConversionValueType.Numeric && c.targetFormat !in setOf(null, "integer", "decimal")) {
            throw ConversionException(ConversionFailureReason.INVALID_CONVERSION, "a Numeric target format is integer or decimal")
        }
    }

    private fun scalar(
        value: JsonElement,
        type: ConversionValueType,
    ): JsonPrimitive {
        val p = value as? JsonPrimitive ?: throw ConversionException(ConversionFailureReason.INVALID_SOURCE_VALUE, "the source is not a scalar")
        if (p is JsonNull) throw ConversionException(ConversionFailureReason.INVALID_SOURCE_VALUE, "the source is null")
        val stringTyped = type == ConversionValueType.Text || type == ConversionValueType.DateTime
        if (p.isString != stringTyped) {
            throw ConversionException(ConversionFailureReason.INVALID_SOURCE_VALUE, "the source is not a ${type.name} value")
        }
        return p
    }

    private fun parseBooleanText(text: String): Boolean =
        when (text.lowercase()) {
            "true" -> true
            "false" -> false
            else -> throw ConversionException(ConversionFailureReason.INVALID_SOURCE_VALUE, "the text is not true or false")
        }

    private fun parseBooleanLiteral(text: String): Boolean = parseBooleanText(text)

    /** Parses a numeric value exactly; a number whose digits or exponent cannot be held exactly is lossy. */
    private fun parseNumber(text: String): ExactDecimal =
        when (val parsed = ExactDecimal.parse(text)) {
            is ExactDecimal.Parsed.Value -> parsed.value
            ExactDecimal.Parsed.Invalid -> throw ConversionException(ConversionFailureReason.INVALID_SOURCE_VALUE, "the value is not a number")
            ExactDecimal.Parsed.OutOfRange ->
                throw ConversionException(ConversionFailureReason.LOSSY, "the number has more digits or a larger exponent than can be held exactly")
        }

    /** The configured factor, exactly; null when the conversion has none. */
    private fun factorOf(c: ValueConversion): ExactDecimal? {
        val text = c.unitFactor ?: return null
        val factor =
            (ExactDecimal.parse(text) as? ExactDecimal.Parsed.Value)?.value
                ?: throw ConversionException(ConversionFailureReason.INVALID_CONVERSION, "unitFactor must be an exact decimal number")
        if (factor.isZero) throw ConversionException(ConversionFailureReason.INVALID_CONVERSION, "unitFactor must not be zero")
        return factor
    }

    private fun scale(
        n: ExactDecimal,
        c: ValueConversion,
    ): ExactDecimal {
        val factor = factorOf(c) ?: return n
        return n.times(factor)
            ?: throw ConversionException(ConversionFailureReason.LOSSY, "the scaled number has more digits than can be held exactly")
    }

    /**
     * A whole number that fits a Long is written as one; any other value as its exact canonical decimal text, so no
     * binary floating point rounding reaches the output.
     */
    @OptIn(ExperimentalSerializationApi::class)
    private fun emitNumeric(
        n: ExactDecimal,
        c: ValueConversion,
    ): JsonElement {
        if (c.targetFormat == "integer" && !n.isInteger) {
            throw ConversionException(ConversionFailureReason.LOSSY, "the number is not a whole number")
        }
        n.toLongOrNull()?.let { return JsonPrimitive(it) }
        return JsonUnquotedLiteral(n.toString())
    }

    private fun dateTime(
        value: JsonElement,
        sourceType: ConversionValueType,
        c: ValueConversion,
    ): JsonElement {
        val text = scalar(value, if (sourceType == ConversionValueType.DateTime) ConversionValueType.DateTime else ConversionValueType.Text).content
        return JsonPrimitive(formatDateTime(parseDateTime(text, c.sourceFormat), c.targetFormat))
    }
}
