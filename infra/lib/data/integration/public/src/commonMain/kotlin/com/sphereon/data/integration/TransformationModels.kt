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

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlin.time.Instant

@JsExportCompat
@Serializable
enum class TransformationLanguage {
    ATTRIBUTE_MAPPER,
    JSONATA,
    JQ,
    CEL,
    SQL,
    TEMPLATE,
    CUSTOM,
}

/**
 * Versionable transformation description shared across connectors, forms, workflows, credential
 * issuance, inventory normalization, and semantic import/export.
 */
@JsExportCompat
@Serializable
data class TransformationDefinition(
    @SerialName("transformationId")
    val transformationId: TransformationId,
    @SerialName("displayName")
    val displayName: String,
    @SerialName("language")
    val language: TransformationLanguage,
    @SerialName("description")
    val description: String? = null,
    @SerialName("sourceDescriptorId")
    val sourceDescriptorId: ResourceDescriptorId? = null,
    @SerialName("targetDescriptorId")
    val targetDescriptorId: ResourceDescriptorId? = null,
    @SerialName("steps")
    val steps: List<TransformationStep> = emptyList(),
    @SerialName("expression")
    val expression: String? = null,
    @SerialName("metadata")
    val metadata: Map<String, String> = emptyMap(),
    @SerialName("createdAt")
    val createdAt: Instant? = null,
    @SerialName("updatedAt")
    val updatedAt: Instant? = null,
)

@JsExportCompat
@Serializable
enum class TransformationStepType {
    MAP,
    CONSTANT,
    DEFAULT,
    REQUIRE,
    REDACT,
    HASH,
    LOOKUP,

    /**
     * Reads [TransformationStep.sourcePath], converts the value as described by [TransformationStep.conversion]
     * and writes the result to [TransformationStep.targetPath]. Lossy or impossible conversions fail the
     * transformation with [TransformationError.ConversionFailed].
     */
    CONVERT,
    CUSTOM,
}

/**
 * The value types a [ValueConversion] converts between. The constant names equal the OCA capture-base
 * type names (`Text`, `Numeric`, `Boolean`, `Binary`, `DateTime`, `Reference`) so a data model that uses
 * those names can map to this enum by name. Arrays are not a conversion type: convert the element, not the list.
 *
 * Only [Text], [Numeric], [Boolean] and [DateTime] can be converted. [Binary] and [Reference] are
 * part of the vocabulary but a conversion naming them fails as unsupported.
 */
@JsExportCompat
@Serializable
enum class ConversionValueType {
    /** A JSON string. */
    Text,

    /** A JSON number. Integer or decimal is chosen by [ValueConversion.targetFormat] (`integer` or `decimal`). */
    Numeric,

    /** A JSON boolean. */
    Boolean,

    /** Binary data. Not convertible. */
    Binary,

    /** A JSON string holding a date, a time or a date-time. Precision and layout come from the format. */
    DateTime,

    /** A compound value. Not convertible. */
    Reference,
}

/**
 * How a [TransformationStepType.CONVERT] step converts one scalar value.
 *
 * Formats:
 * - [ConversionValueType.Numeric] target: `integer` (the value must be whole) or `decimal` (the default).
 * - [ConversionValueType.DateTime] source or target: null or `iso` is ISO 8601 (`2026-11-23`,
 *   `2026-11-23T10:15:30.5+01:00`); otherwise a pattern made of `yyyy`, `MM`, `dd`, `HH`, `mm`, `ss`,
 *   `SSS` (milliseconds), `XXX` (`Z` or `+HH:mm`), literal characters and single-quoted literal text.
 *   A target that cannot hold a component of the source value (for example a date pattern for a value
 *   with a time) is a lossy conversion and fails.
 *
 * [entryCodes] maps source codes to target codes: the source content is looked up first and the mapped
 * text then continues as a [ConversionValueType.Text] value. A code without an entry fails.
 *
 * [unitFactor] multiplies a numeric value. It is exact decimal text (`1000`, `0.01`), so scaling never goes
 * through binary floating point; a result that cannot be held exactly fails as lossy. [sourceUnit] and
 * [targetUnit] name the units; when both are given and differ, [unitFactor] is required.
 */
@JsExportCompat
@Serializable
data class ValueConversion(
    @SerialName("sourceType")
    val sourceType: ConversionValueType,
    @SerialName("targetType")
    val targetType: ConversionValueType,
    @SerialName("sourceFormat")
    val sourceFormat: String? = null,
    @SerialName("targetFormat")
    val targetFormat: String? = null,
    @SerialName("sourceUnit")
    val sourceUnit: String? = null,
    @SerialName("targetUnit")
    val targetUnit: String? = null,
    @SerialName("unitFactor")
    val unitFactor: String? = null,
    @SerialName("entryCodes")
    val entryCodes: Map<String, String> = emptyMap(),
)

@JsExportCompat
@Serializable
data class TransformationStep(
    @SerialName("stepType")
    val stepType: TransformationStepType,
    /**
     * Dot-separated object field path (optionally prefixed with `$` or `$.`) into the input document.
     * Addresses object fields only; arrays are out of scope for v1 and descending into one is an error,
     * not a capability.
     */
    @SerialName("sourcePath")
    val sourcePath: String? = null,
    /**
     * Dot-separated object field path (optionally prefixed with `$` or `$.`) into the output document.
     * Addresses object fields only; arrays are out of scope for v1 and descending into one is an error,
     * not a capability.
     */
    @SerialName("targetPath")
    val targetPath: String? = null,
    @SerialName("value")
    val value: JsonElement? = null,
    @SerialName("expression")
    val expression: String? = null,
    /**
     * When true, a step whose source (MAP) or target leaf (REDACT) is absent succeeds as a no-op
     * instead of failing with a path-not-found error. Defaults to false so a mismatched path fails
     * loudly rather than letting the affected value pass through untransformed. Only governs a genuinely
     * absent leaf whose parent is addressable; an unaddressable path shape always fails regardless.
     */
    @SerialName("allowMissing")
    val allowMissing: Boolean = false,
    /** The conversion a [TransformationStepType.CONVERT] step applies. Required for that step type. */
    @SerialName("conversion")
    val conversion: ValueConversion? = null,
    @SerialName("metadata")
    val metadata: Map<String, String> = emptyMap(),
)
