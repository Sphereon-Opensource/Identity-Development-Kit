/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.credential.store

import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialStatusPointer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull

private val pointerJson = Json { ignoreUnknownKeys = true }
private val pointerCoseSign1CborCodec: CoseSign1CborCodec = CoseSign1CborCodecImpl()

/**
 * The status references a credential carries: the IETF Token Status List `status.status_list`
 * claim and W3C `credentialStatus` entries of the Bitstring Status List. Only the payload is read;
 * the signature was verified when the credential was received. ISO mdoc status sits in the MSO and
 * is not read here.
 */
fun credentialStatusPointers(
    format: CredentialFormat,
    raw: String,
): List<CredentialStatusPointer> {
    val payload: JsonObject =
        when (format) {
            CredentialFormat.SD_JWT_VC, CredentialFormat.W3C_VC_SD_JWT -> jwtPayload(raw.substringBefore('~'))
            CredentialFormat.JWT_VC_JSON, CredentialFormat.JWT_VC_JSON_LD, CredentialFormat.VC_JWT -> jwtPayload(raw)
            CredentialFormat.LDP_VC, CredentialFormat.VC -> runCatching { pointerJson.parseToJsonElement(raw).jsonObject }.getOrNull()
            // vc+cose: the VCDM 2.0 document, with its `credentialStatus`, is the COSE_Sign1 payload.
            CredentialFormat.VC_COSE -> VcCose.documentOf(raw, pointerCoseSign1CborCodec)
            else -> null
        } ?: return emptyList()
    val pointers = mutableListOf<CredentialStatusPointer>()
    ((payload["status"] as? JsonObject)?.get("status_list") as? JsonObject)?.let { entry ->
        val uri = (entry["uri"] as? JsonPrimitive)?.contentOrNull
        val index = (entry["idx"] as? JsonPrimitive)?.longOrNull
        if (!uri.isNullOrBlank() && index != null && index >= 0) {
            pointers += CredentialStatusPointer(CredentialStatusPointer.TOKEN_STATUS_LIST, uri, index)
        }
    }
    val credential = (payload["vc"] as? JsonObject) ?: payload
    val entries =
        when (val value = credential["credentialStatus"]) {
            is JsonObject -> listOf(value)
            is JsonArray -> value.filterIsInstance<JsonObject>()
            else -> emptyList()
        }
    for (entry in entries) {
        val uri = (entry["statusListCredential"] as? JsonPrimitive)?.contentOrNull ?: continue
        val index = (entry["statusListIndex"] as? JsonPrimitive)?.contentOrNull?.toLongOrNull() ?: continue
        if (uri.isBlank() || index < 0) continue
        val purpose = (entry["statusPurpose"] as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank)
        pointers += CredentialStatusPointer(CredentialStatusPointer.BITSTRING_STATUS_LIST, uri, index, purpose)
    }
    return pointers.distinct()
}

/** Reads the status references of every instance whose body is at hand and has none yet. */
internal fun CredentialRecord.withStatusPointers(): CredentialRecord =
    copy(
        instances =
            instances.map { instance ->
                val raw = instance.raw
                if (raw == null || instance.statusPointers.isNotEmpty()) instance else instance.copy(statusPointers = credentialStatusPointers(instance.format, raw))
            },
    )

private fun jwtPayload(jwt: String): JsonObject? {
    val segments = jwt.split('.')
    if (segments.size < 2) return null
    return runCatching { pointerJson.parseToJsonElement(segments[1].decodeFromBase64Url().decodeToString()).jsonObject }.getOrNull()
}
