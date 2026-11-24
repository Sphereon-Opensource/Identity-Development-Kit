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
import kotlin.time.Instant

/**
 * Connector-neutral description of a resource shape.
 *
 * Inventory, governance, workflow routing, forms, credential issuance, and connectors can all use
 * this descriptor without implying that a connector route exists.
 */
@JsExportCompat
@Serializable
data class ResourceDescriptor(
    @SerialName("resourceDescriptorId")
    val resourceDescriptorId: ResourceDescriptorId,
    @SerialName("displayName")
    val displayName: String,
    @SerialName("resourceKind")
    val resourceKind: ResourceKind,
    @SerialName("representationKind")
    val representationKind: RepresentationKind,
    @SerialName("description")
    val description: String? = null,
    @SerialName("shapeKind")
    val shapeKind: ShapeKind? = null,
    @SerialName("contract")
    val contract: ContractRef? = null,
    @SerialName("fields")
    val fields: List<FieldDescriptor> = emptyList(),
    @SerialName("metadata")
    val metadata: Map<String, String> = emptyMap(),
    @SerialName("createdAt")
    val createdAt: Instant? = null,
    @SerialName("updatedAt")
    val updatedAt: Instant? = null,
)

/**
 * One field of a [ResourceDescriptor].
 *
 * [fieldPath] is where the value sits in the resource's own payload. [canonicalFieldPath] is the stable address
 * the rest of the platform uses for the field (mappings, selectors, record coordinates); it defaults to
 * [fieldPath] and stays the same when the external shape is renamed. Both are dot-separated object paths.
 *
 * [valueType], [format] and [unit] describe the value with the same vocabulary as a
 * [TransformationStepType.CONVERT] step ([ValueConversion]), so a field can be converted to and from other
 * fields without a separate type mapping. [format] follows the [ValueConversion] formats (`integer` or
 * `decimal` for numbers, `iso` or a date pattern for date-times); [unit] is a unit symbol. All three are
 * optional: a field without a value type carries whatever JSON the resource returns.
 */
@JsExportCompat
@Serializable
data class FieldDescriptor(
    @SerialName("fieldDescriptorId")
    val fieldDescriptorId: FieldDescriptorId? = null,
    @SerialName("fieldPath")
    val fieldPath: String,
    @SerialName("canonicalFieldPath")
    val canonicalFieldPath: String = fieldPath,
    @SerialName("valueType")
    val valueType: ConversionValueType? = null,
    @SerialName("format")
    val format: String? = null,
    @SerialName("unit")
    val unit: String? = null,
    @SerialName("displayName")
    val displayName: String? = null,
    @SerialName("required")
    val required: Boolean = false,
    @SerialName("multiValued")
    val multiValued: Boolean = false,
    @SerialName("semanticAttributeId")
    val semanticAttributeId: String? = null,
    @SerialName("sensitivity")
    val sensitivity: String? = null,
    @SerialName("retention")
    val retention: RetentionSpec? = null,
    @SerialName("metadata")
    val metadata: Map<String, String> = emptyMap(),
) {
    init {
        require(fieldPath.isNotBlank()) { "A field descriptor needs a fieldPath." }
        require(canonicalFieldPath.isNotBlank()) { "A field descriptor needs a canonicalFieldPath." }
    }
}

/**
 * A value type with its format, under the short type name discovery reports for a sampled field: `string`,
 * `integer`, `decimal`, `boolean`, `date`, `date-time`, `json` and `binary`.
 */
@JsExportCompat
@Serializable
data class FieldValueShape(
    @SerialName("valueType")
    val valueType: ConversionValueType,
    @SerialName("format")
    val format: String? = null,
) {
    companion object {
        val TEXT: FieldValueShape = FieldValueShape(ConversionValueType.Text)
        val INTEGER: FieldValueShape = FieldValueShape(ConversionValueType.Numeric, "integer")
        val DECIMAL: FieldValueShape = FieldValueShape(ConversionValueType.Numeric, "decimal")
        val BOOLEAN: FieldValueShape = FieldValueShape(ConversionValueType.Boolean)
        val DATE: FieldValueShape = FieldValueShape(ConversionValueType.DateTime, "yyyy-MM-dd")
        val DATE_TIME: FieldValueShape = FieldValueShape(ConversionValueType.DateTime, "iso")
        val JSON: FieldValueShape = FieldValueShape(ConversionValueType.Reference)
        val BINARY: FieldValueShape = FieldValueShape(ConversionValueType.Binary)

        private val byName: Map<String, FieldValueShape> = mapOf(
            "string" to TEXT,
            "integer" to INTEGER,
            "decimal" to DECIMAL,
            "boolean" to BOOLEAN,
            "date" to DATE,
            "date-time" to DATE_TIME,
            "json" to JSON,
            "binary" to BINARY,
        )

        /** The shape of a discovery type name, or null when [name] is not one of them. */
        fun ofTypeName(name: String): FieldValueShape? = byName[name.trim().lowercase()]

        /** The discovery type name of a value type and format, or null when no name describes them. */
        fun typeName(valueType: ConversionValueType?, format: String?): String? {
            if (valueType == null) return null
            val shape = FieldValueShape(valueType, format)
            return byName.entries.firstOrNull { it.value == shape }?.key
                ?: byName.entries.firstOrNull { it.value.valueType == valueType && it.value.format == null }?.key
                ?: if (valueType == ConversionValueType.Numeric) "decimal" else if (valueType == ConversionValueType.DateTime) "date-time" else null
        }
    }
}

/** A copy of this field described by [shape]. */
fun FieldDescriptor.withShape(shape: FieldValueShape): FieldDescriptor = copy(valueType = shape.valueType, format = shape.format)

/** The discovery type name of this field's value type and format, or null when it has no value type. */
fun FieldDescriptor.typeName(): String? = FieldValueShape.typeName(valueType, format)

@JsExportCompat
@Serializable
data class ContractRef(
    @SerialName("contractKind")
    val contractKind: ContractKind,
    @SerialName("uri")
    val uri: String? = null,
    @SerialName("version")
    val version: String? = null,
    @SerialName("contentHash")
    val contentHash: String? = null,
    @SerialName("metadata")
    val metadata: Map<String, String> = emptyMap(),
)
