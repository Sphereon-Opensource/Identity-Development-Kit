/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.catalog.model

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmOverloads

private fun requireAttestationTypeKeyText(value: String, max: Int) {
    val trimmed = value.trim()
    require(trimmed.isNotEmpty()) { "attestation type value must not be blank" }
    require(trimmed.length <= max) { "attestation type value must not exceed $max characters" }
}

/** Credential type identity shared by verification protocols and the TS 11 catalogue. */
@JsExportCompat
@Serializable
enum class AttestationTypeKeyKind { VCT, DOCTYPE, SCHEMA_URI }

@JsExportCompat
@Serializable
data class AttestationTypeKey @JvmOverloads constructor(
    val kind: AttestationTypeKeyKind,
    val value: String,
) {
    init { requireAttestationTypeKeyText(value, 2048) }
}
