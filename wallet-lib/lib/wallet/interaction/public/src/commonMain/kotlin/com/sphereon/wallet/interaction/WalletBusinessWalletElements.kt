/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.wallet.interaction

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Business-wallet elements of `verifier_info` between business wallets: `ebwoid`, a presentation of the
 * verifier's organisation identification attestation, and `ebw_wallet_unit`, a presentation of its business
 * wallet unit attestation. Each is an SD-JWT presentation whose key-binding JWT is bound to the request `nonce`
 * and `client_id`.
 *
 * [read] decodes an element and checks the key-binding claims against the request. It does not verify signatures
 * or the attestation issuer, so a matching binding is reported as [WalletRelyingPartyCheckStatus.NOT_EVALUATED] and
 * only a mismatch or an unreadable element as FAILED. A trust resolver that verifies the elements fills the other
 * checks of [WalletBusinessWalletElementEvidence]; [passed] tells whether all of them passed.
 */
object WalletBusinessWalletElements {
    const val FORMAT_EBWOID: String = "ebwoid"
    const val FORMAT_WALLET_UNIT: String = "ebw_wallet_unit"
    val FORMATS: Set<String> = setOf(FORMAT_EBWOID, FORMAT_WALLET_UNIT)

    private val json = Json { ignoreUnknownKeys = true }

    fun read(
        element: WalletVerifierInfoElement,
        requestNonce: String?,
        requestClientId: String?,
    ): WalletBusinessWalletElementEvidence {
        val presentation =
            (element.data as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: return failed(element.format, "business_wallet_element_not_a_presentation")
        val parts = presentation.split('~')
        if (parts.size < 2) return failed(element.format, "business_wallet_element_not_an_sd_jwt")
        val issuerPayload = jwtPayload(parts.first()) ?: return failed(element.format, "business_wallet_element_unreadable")
        val keyBinding = parts.last().takeIf { it.isNotBlank() }?.let(::jwtPayload)
            ?: return failed(element.format, "business_wallet_element_key_binding_missing")
        val claims = disclosedClaims(issuerPayload, parts.drop(1).dropLast(1))
        val diagnostics = mutableListOf<String>()
        val nonce = keyBinding.string("nonce")
        val audience = keyBinding["aud"].let { aud -> (aud as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } ?: listOfNotNull((aud as? JsonPrimitive)?.contentOrNull) }
        if (requestNonce == null || nonce != requestNonce) diagnostics += "business_wallet_key_binding_nonce_mismatch"
        if (requestClientId == null || requestClientId !in audience) diagnostics += "business_wallet_key_binding_audience_mismatch"
        if (keyBinding["sd_hash"] == null) diagnostics += "business_wallet_key_binding_sd_hash_missing"
        val binding =
            if (diagnostics.isEmpty()) {
                diagnostics += "business_wallet_signatures_not_evaluated"
                WalletRelyingPartyCheckStatus.NOT_EVALUATED
            } else {
                WalletRelyingPartyCheckStatus.FAILED
            }
        return WalletBusinessWalletElementEvidence(
            format = element.format,
            binding = binding,
            organizationIdentifier = if (element.format == FORMAT_EBWOID) claims.string("id") else null,
            organizationName = if (element.format == FORMAT_EBWOID) claims.string("name") else null,
            diagnostics = diagnostics,
        )
    }

    private fun failed(
        format: String,
        diagnostic: String,
    ): WalletBusinessWalletElementEvidence =
        WalletBusinessWalletElementEvidence(format = format, binding = WalletRelyingPartyCheckStatus.FAILED, diagnostics = listOf(diagnostic))

    private fun jwtPayload(jwt: String): JsonObject? =
        runCatching {
            val segments = jwt.split('.')
            if (segments.size != 3) return null
            json.parseToJsonElement(segments[1].decodeFrom(Encoding.BASE64URL).decodeToString()) as? JsonObject
        }.getOrNull()

    /** The plain payload claims plus the claims of the object-property disclosures `[salt, name, value]`. */
    private fun disclosedClaims(
        payload: JsonObject,
        disclosures: List<String>,
    ): JsonObject {
        val disclosed =
            disclosures.mapNotNull { disclosure ->
                runCatching {
                    val array = json.parseToJsonElement(disclosure.decodeFrom(Encoding.BASE64URL).decodeToString()) as? JsonArray
                    val name = (array?.getOrNull(1) as? JsonPrimitive)?.takeIf { array.size == 3 && it.isString }?.content
                    name?.let { it to array[2] }
                }.getOrNull()
            }
        return JsonObject(payload + disclosed.toMap<String, JsonElement>())
    }

    private fun JsonObject.string(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
}

/** True only when every check of the element passed; NOT_EVALUATED never counts as passed. */
val WalletBusinessWalletElementEvidence.passed: Boolean
    get() = listOf(binding, issuerTrust, signature, content, validity, status).all { it == WalletRelyingPartyCheckStatus.PASSED }
