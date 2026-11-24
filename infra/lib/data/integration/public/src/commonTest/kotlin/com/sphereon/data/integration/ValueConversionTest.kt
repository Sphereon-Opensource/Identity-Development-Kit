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

import com.sphereon.core.api.error.sourceAs
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonUnquotedLiteral
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

class ValueConversionTest {
    private class Case(
        val name: String,
        val input: JsonElement,
        val conversion: ValueConversion,
        val expected: JsonElement,
    )

    private fun run(
        input: JsonElement,
        conversion: ValueConversion,
    ) = DeterministicTransformationExecutor.execute(
        TransformationExecutionRequest(
            definition =
                TransformationDefinition(
                    transformationId = TransformationId("convert"),
                    displayName = "convert",
                    language = TransformationLanguage.ATTRIBUTE_MAPPER,
                    steps =
                        listOf(
                            TransformationStep(
                                stepType = TransformationStepType.CONVERT,
                                sourcePath = "v",
                                targetPath = "out",
                                conversion = conversion,
                            ),
                        ),
                ),
            input = JsonObject(mapOf("v" to input)),
        ),
    )

    private fun conv(
        from: ConversionValueType,
        to: ConversionValueType,
        sourceFormat: String? = null,
        targetFormat: String? = null,
        unitFactor: String? = null,
        sourceUnit: String? = null,
        targetUnit: String? = null,
        entryCodes: Map<String, String> = emptyMap(),
    ) = ValueConversion(from, to, sourceFormat, targetFormat, sourceUnit, targetUnit, unitFactor, entryCodes)

    /** A JSON number written as exactly [text]. */
    @OptIn(ExperimentalSerializationApi::class)
    private fun number(text: String): JsonElement = JsonUnquotedLiteral(text)

    @Test
    fun exactDecimalTextRoundTripsAndDividesExactly() {
        val values = listOf("0", "1", "-1", "110", "0.25", "-0.0125", "123.45", "9223372036854775807", "-9223372036854775808", "0.1234567890123456789", "1000000000000000000000")
        for (value in values) {
            assertEquals(value, ExactDecimals.canonical(value), "canonical form of $value")
            // The converter writes a value it reads back unchanged.
            val out = (run(JsonPrimitive(value), conv(ConversionValueType.Text, ConversionValueType.Numeric)).value.output as JsonObject)["out"]
            assertEquals(value, (out as JsonPrimitive).content, "round trip of $value")
        }
        assertEquals("1.5", ExactDecimals.canonical("+1.50"))
        assertEquals("1500", ExactDecimals.canonical("1.5e3"))
        assertEquals(null, ExactDecimals.canonical("1,5"))
        assertEquals("1000", ExactDecimals.ratio("1000", "1"))
        assertEquals("0.01", ExactDecimals.ratio("0.01", "1"))
        assertEquals("100", ExactDecimals.ratio("1", "0.01"))
        assertEquals("0.000001", ExactDecimals.ratio("0.001", "1000"))
        assertEquals("3600", ExactDecimals.ratio("3600", "1"))
        assertEquals("0.0125", ExactDecimals.ratio("1", "80"))
        assertEquals("-2.5", ExactDecimals.ratio("5", "-2"))
        // One sixtieth has no finite decimal expansion: there is no exact factor.
        assertEquals(null, ExactDecimals.ratio("60", "3600"))
        assertEquals(null, ExactDecimals.ratio("1", "3"))
        assertEquals(null, ExactDecimals.ratio("1", "0"))
    }

    private fun assertFails(
        input: JsonElement,
        conversion: ValueConversion,
        reason: ConversionFailureReason,
    ) {
        val result = run(input, conversion)
        assertEquals(true, result.isErr, "expected a failure for $input")
        val error = result.error.sourceAs<TransformationError.ConversionFailed>()
        assertNotNull(error)
        assertEquals(reason, error.reason)
        assertEquals("v", error.path)
        assertEquals(0, error.stepIndex)
    }

    @Test
    fun conversionTable() {
        val T = ConversionValueType.Text
        val N = ConversionValueType.Numeric
        val B = ConversionValueType.Boolean
        val D = ConversionValueType.DateTime
        val cases =
            listOf(
                Case("text to integer", JsonPrimitive("42"), conv(T, N, targetFormat = "integer"), JsonPrimitive(42L)),
                Case("text to decimal", JsonPrimitive("12.5"), conv(T, N), JsonPrimitive(12.5)),
                Case("text whole to decimal stays whole", JsonPrimitive("7"), conv(T, N), JsonPrimitive(7L)),
                Case("text exponent to integer", JsonPrimitive("1e3"), conv(T, N, targetFormat = "integer"), JsonPrimitive(1000L)),
                Case("integer to text", JsonPrimitive(42), conv(N, T), JsonPrimitive("42")),
                Case("decimal to text keeps source digits", JsonPrimitive(12.5), conv(N, T), JsonPrimitive("12.5")),
                Case("numeric to integer", JsonPrimitive(5.0), conv(N, N, targetFormat = "integer"), JsonPrimitive(5L)),
                Case("text true to boolean", JsonPrimitive("TRUE"), conv(T, B), JsonPrimitive(true)),
                Case("text false to boolean", JsonPrimitive("false"), conv(T, B), JsonPrimitive(false)),
                Case("boolean to text", JsonPrimitive(true), conv(B, T), JsonPrimitive("true")),
                Case("boolean to numeric", JsonPrimitive(false), conv(B, N), JsonPrimitive(0)),
                Case("numeric one to boolean", JsonPrimitive(1), conv(N, B), JsonPrimitive(true)),
                Case("numeric zero to boolean", JsonPrimitive(0), conv(N, B), JsonPrimitive(false)),
                Case("null passes through", JsonNull, conv(T, N), JsonNull),
                Case("iso date identity", JsonPrimitive("2026-11-23"), conv(D, D), JsonPrimitive("2026-11-23")),
                Case("iso datetime utc identity", JsonPrimitive("2026-11-23T10:15:30Z"), conv(D, D), JsonPrimitive("2026-11-23T10:15:30Z")),
                Case("iso fraction identity", JsonPrimitive("2026-11-23T10:15:30.250+01:00"), conv(D, D), JsonPrimitive("2026-11-23T10:15:30.250+01:00")),
                Case("iso date to dutch pattern", JsonPrimitive("2026-11-23"), conv(D, T, targetFormat = "dd-MM-yyyy"), JsonPrimitive("23-11-2026")),
                Case("dutch pattern to iso date", JsonPrimitive("23-11-2026"), conv(T, D, sourceFormat = "dd-MM-yyyy"), JsonPrimitive("2026-11-23")),
                Case("pattern datetime to iso", JsonPrimitive("23/11/2026 10:15"), conv(T, D, sourceFormat = "dd/MM/yyyy HH:mm"), JsonPrimitive("2026-11-23T10:15")),
                Case(
                    "iso datetime to pattern with offset",
                    JsonPrimitive("2026-11-23T10:15:30+01:00"),
                    conv(D, T, targetFormat = "yyyyMMdd'T'HHmmssXXX"),
                    JsonPrimitive("20261123T101530+01:00"),
                ),
                Case("zero time may be dropped", JsonPrimitive("2026-11-23T00:00:00Z"), conv(D, T, targetFormat = "yyyy-MM-dd"), JsonPrimitive("2026-11-23")),
                Case("leap day", JsonPrimitive("29.02.2028"), conv(T, D, sourceFormat = "dd.MM.yyyy"), JsonPrimitive("2028-02-29")),
                Case("milliseconds pattern", JsonPrimitive("2026-11-23T10:15:30.250Z"), conv(D, T, targetFormat = "yyyy-MM-dd HH:mm:ss.SSS XXX"), JsonPrimitive("2026-11-23 10:15:30.250 Z")),
                Case("entry code to text", JsonPrimitive("M"), conv(T, T, entryCodes = mapOf("M" to "male", "F" to "female")), JsonPrimitive("male")),
                Case("numeric entry code to numeric", JsonPrimitive(2), conv(N, N, entryCodes = mapOf("1" to "10", "2" to "20")), JsonPrimitive(20L)),
                Case("km to m", JsonPrimitive(1.5), conv(N, N, unitFactor = "1000", sourceUnit = "km", targetUnit = "m"), JsonPrimitive(1500L)),
                Case("whole km to integer m", JsonPrimitive(2), conv(N, N, targetFormat = "integer", unitFactor = "1000", sourceUnit = "km", targetUnit = "m"), JsonPrimitive(2000L)),
                Case("text to scaled numeric", JsonPrimitive("250"), conv(T, N, unitFactor = "0.001"), number("0.25")),
                // Exact scaling: binary floating point would give 110.00000000000001 here and refuse it as lossy.
                Case("decimal scaled to an exact integer", JsonPrimitive("1.1"), conv(T, N, targetFormat = "integer", unitFactor = "100"), JsonPrimitive(110L)),
                Case("decimal scaled without a format stays exact", JsonPrimitive("1.1"), conv(T, N, unitFactor = "100"), JsonPrimitive(110L)),
                Case("numeric decimal scaled exactly", JsonPrimitive(0.1), conv(N, N, unitFactor = "3"), number("0.3")),
                Case("cm to m", JsonPrimitive("12345"), conv(T, N, unitFactor = "0.01", sourceUnit = "cm", targetUnit = "m"), number("123.45")),
                Case("negative value", JsonPrimitive("-2.5"), conv(T, N, unitFactor = "-4"), JsonPrimitive(10L)),
                Case("negative decimal", JsonPrimitive("-0.125"), conv(T, N, unitFactor = "0.1"), number("-0.0125")),
                Case("many decimals", JsonPrimitive("0.000000000123456789"), conv(T, N), number("0.000000000123456789")),
                Case("nineteen significant digits", JsonPrimitive("0.1234567890123456789"), conv(T, N), number("0.1234567890123456789")),
                Case("long beyond 2^53 kept exactly", JsonPrimitive(9_007_199_254_740_993L), conv(N, N), JsonPrimitive(9_007_199_254_740_993L)),
                Case("long beyond 2^53 scaled exactly", JsonPrimitive(9_007_199_254_740_993L), conv(N, N, targetFormat = "integer", unitFactor = "1000"), JsonPrimitive(9_007_199_254_740_993_000L)),
                Case("largest long", JsonPrimitive(Long.MAX_VALUE), conv(N, N, targetFormat = "integer"), JsonPrimitive(Long.MAX_VALUE)),
                Case("smallest long", JsonPrimitive(Long.MIN_VALUE), conv(N, N, targetFormat = "integer"), JsonPrimitive(Long.MIN_VALUE)),
                Case("whole number past a long written exactly", JsonPrimitive("1e30"), conv(T, N, targetFormat = "integer"), number("1000000000000000000000000000000")),
                Case("trailing zeros and exponent are canonical", JsonPrimitive("12.3400e-1"), conv(T, N), number("1.234")),
                Case("negative zero is zero", JsonPrimitive("-0.000"), conv(T, N), JsonPrimitive(0L)),
                Case("factor in exponent notation", JsonPrimitive("5"), conv(T, N, unitFactor = "2.5e-1"), number("1.25")),
            )
        for (case in cases) {
            val result = run(case.input, case.conversion)
            assertEquals(true, result.isOk, case.name + (if (result.isErr) ": " + result.error.code else ""))
            val out = (result.value.output as JsonObject)["out"]
            assertEquals(case.expected, out, case.name)
        }
    }

    @Test
    fun lossyConversionsFail() {
        val T = ConversionValueType.Text
        val N = ConversionValueType.Numeric
        val B = ConversionValueType.Boolean
        val D = ConversionValueType.DateTime
        assertFails(JsonPrimitive("12.5"), conv(T, N, targetFormat = "integer"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive(12.5), conv(N, N, targetFormat = "integer"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("0.12345678901234567890123"), conv(T, N), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("99999999999999999999"), conv(T, N, targetFormat = "integer"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive(2), conv(N, B), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive(1.5), conv(N, N, targetFormat = "integer", unitFactor = "1"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("1.05"), conv(T, N, targetFormat = "integer", unitFactor = "10"), ConversionFailureReason.LOSSY)
        // A scaled value past the exact range fails as lossy instead of becoming a rounded double.
        assertFails(JsonPrimitive(Long.MAX_VALUE), conv(N, N, unitFactor = "3"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive(123_456_789_012_345_679L), conv(N, N, targetFormat = "integer", unitFactor = "1.7"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("1e500"), conv(T, N), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("1e-500"), conv(T, N), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("1e9999999999"), conv(T, N), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("2026-11-23T10:15:30Z"), conv(D, T, targetFormat = "yyyy-MM-dd"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("2026-11-23T10:15:30Z"), conv(D, T, targetFormat = "yyyy-MM-dd HH:mm XXX"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("2026-11-23T10:15:30.5Z"), conv(D, T, targetFormat = "yyyy-MM-dd HH:mm:ss XXX"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("2026-11-23T10:15:30.0005Z"), conv(D, T, targetFormat = "yyyy-MM-dd HH:mm:ss.SSS XXX"), ConversionFailureReason.LOSSY)
        assertFails(JsonPrimitive("2026-11-23T10:15:30+02:00"), conv(D, T, targetFormat = "yyyy-MM-dd HH:mm:ss"), ConversionFailureReason.LOSSY)
    }

    @Test
    fun invalidSourceValuesFail() {
        val T = ConversionValueType.Text
        val N = ConversionValueType.Numeric
        val B = ConversionValueType.Boolean
        val D = ConversionValueType.DateTime
        assertFails(JsonPrimitive("abc"), conv(T, N), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive(" 5"), conv(T, N), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("NaN"), conv(T, N), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("yes"), conv(T, B), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive(5), conv(T, N), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("5"), conv(N, T), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("2026-02-30"), conv(D, D), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("2027-02-29"), conv(D, D), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("2026-13-01"), conv(D, D), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("2026-11-23T25:00:00Z"), conv(D, D), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("23-11-2026"), conv(D, D), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("2026-11-23x"), conv(D, D), ConversionFailureReason.INVALID_SOURCE_VALUE)
        assertFails(JsonPrimitive("2026-11-23"), conv(T, D, sourceFormat = "dd-MM-yyyy"), ConversionFailureReason.INVALID_SOURCE_VALUE)
    }

    @Test
    fun unmappedEntryCodeFails() {
        assertFails(
            JsonPrimitive("X"),
            conv(ConversionValueType.Text, ConversionValueType.Text, entryCodes = mapOf("M" to "male")),
            ConversionFailureReason.UNMAPPED_ENTRY_CODE,
        )
    }

    @Test
    fun unsupportedAndInvalidConfigurationsFail() {
        val T = ConversionValueType.Text
        val N = ConversionValueType.Numeric
        val D = ConversionValueType.DateTime
        assertFails(JsonPrimitive(5), conv(N, D), ConversionFailureReason.UNSUPPORTED_CONVERSION)
        assertFails(JsonPrimitive("x"), conv(T, ConversionValueType.Binary), ConversionFailureReason.UNSUPPORTED_CONVERSION)
        assertFails(JsonPrimitive("x"), conv(ConversionValueType.Reference, T), ConversionFailureReason.UNSUPPORTED_CONVERSION)
        assertFails(JsonPrimitive(1), conv(N, N, sourceUnit = "km", targetUnit = "m"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive(1), conv(N, N, unitFactor = "0"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive(1), conv(N, N, unitFactor = "0.000"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive(1), conv(N, N, unitFactor = "NaN"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive(1), conv(N, N, unitFactor = "1/3"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive(1), conv(N, N, unitFactor = "1e500"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive(1), conv(N, T, unitFactor = "2"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive("1"), conv(T, N, targetFormat = "float"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive("2026-11-23"), conv(D, T, targetFormat = "yyyy-MM"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive("2026-11-23"), conv(D, T, targetFormat = "yyyy-MM-dd HH:mm"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive("2026-11-23"), conv(D, T, targetFormat = "yyyy-MM-dd Q"), ConversionFailureReason.INVALID_CONVERSION)
        assertFails(JsonPrimitive("2026-11-23"), conv(D, T, targetFormat = "yyyy-MM-dd'"), ConversionFailureReason.INVALID_CONVERSION)
    }

    @Test
    fun missingSourceFailsUnlessAllowed() {
        val step =
            TransformationStep(
                stepType = TransformationStepType.CONVERT,
                sourcePath = "absent",
                targetPath = "out",
                conversion = conv(ConversionValueType.Text, ConversionValueType.Numeric),
            )
        fun exec(s: TransformationStep) =
            DeterministicTransformationExecutor.execute(
                TransformationExecutionRequest(
                    definition =
                        TransformationDefinition(
                            transformationId = TransformationId("convert"),
                            displayName = "convert",
                            language = TransformationLanguage.ATTRIBUTE_MAPPER,
                            steps = listOf(s),
                        ),
                    input = JsonObject(emptyMap()),
                ),
            )
        assertEquals(true, exec(step).isErr)
        assertEquals(true, exec(step.copy(allowMissing = true)).isOk)
        assertEquals(true, exec(step.copy(conversion = null)).isErr)
    }
}
