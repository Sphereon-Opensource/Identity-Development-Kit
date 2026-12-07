/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.credentialDisclosurePathOptions
import com.sphereon.sdjwt.SdJwt
import com.sphereon.sdjwt.SdJwtCodec
import com.sphereon.sdjwt.SdJwtPayload
import com.sphereon.sdjwt.SdJwtPresentation
import com.sphereon.sdjwt.vc.SdJwtVcClaims
import com.sphereon.wallet.credential.CredentialFormat
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The application data the credential will disclose for the verifier's first satisfiable option.
 * Paths identify the original stored claims, including their array positions.
 */
internal suspend fun OpenedOid4vpInstance.disclosedClaimPaths(
    request: ResolvedOid4vpRequest,
    queryId: String,
    claims: WalletCredentialClaimValuesResolver?,
): List<List<JsonElement>>? {
    val options = request.credentialDisclosurePathOptions(queryId)
    if (instance.format.isMdoc) {
        return options.firstOrNull { option ->
            option.all { path -> claims?.containsDisclosurePath(record, instance.id, path) == true }
        }?.distinct()
    }

    val raw = instance.raw ?: return null
    val presentation = try {
        val selected = SdJwtPresentation.firstSatisfiableDisclosurePaths(raw, options)
        SdJwtPresentation.select(compact = raw, disclosurePaths = selected)
    } catch (_: IllegalArgumentException) {
        // The candidate projection reports this as unavailable for approval.
        return null
    }
    return SdJwtCodec.parse(presentation.presentationWithoutKeyBinding)
        .getOrElse { throw IllegalStateException("Prepared SD-JWT disclosure for query '$queryId' could not be decoded", it.exception) }
        .payload
        .applicationClaimPaths()
}

internal fun CredentialFormat.hasOid4vpDisclosurePreview(): Boolean = this == CredentialFormat.SD_JWT_VC || isMdoc

/**
 * The selected credential would not release what the holder approved: its claims changed after the
 * preview, or a format that needs a preview was never previewed. Retrying cannot repair either, so the
 * executors map it to a terminal failure instead of the retryable resolution failure.
 */
internal class Oid4vpDisclosurePreviewMismatchException(message: String) : IllegalStateException(message)

// These fields are part of the credential envelope. A plain subject identifier is still application data.
private val sdJwtEnvelopeFields =
    setOf("iss", "iat", "nbf", "exp", "jti", "cnf", "status", SdJwt.SD_ALG_CLAIM, SdJwtVcClaims.VCT, SdJwtVcClaims.VCT_INTEGRITY)

private fun SdJwtPayload.applicationClaimPaths(): List<List<JsonElement>> = buildList {
    fun visit(value: JsonElement, path: List<JsonElement>) {
        when (value) {
            is JsonObject -> {
                if (value.isEmpty() && path.isNotEmpty()) add(path)
                for ((name, child) in value) {
                    if (path.isEmpty() && name in sdJwtEnvelopeFields) continue
                    if (name == SdJwt.SD_CLAIM) {
                        for (digest in (child as? JsonArray).orEmpty().filterIsInstance<JsonPrimitive>()) {
                            val disclosure = digestedDisclosures[digest.content] ?: continue
                            val key = disclosure.key ?: continue
                            visit(disclosure.value, path + JsonPrimitive(key))
                        }
                    } else {
                        visit(child, path + JsonPrimitive(name))
                    }
                }
            }

            is JsonArray -> {
                if (value.isEmpty()) add(path)
                value.forEachIndexed { index, child ->
                    val digest = (child as? JsonObject)
                        ?.takeIf { it.size == 1 }
                        ?.get(SdJwt.SD_ARRAY_ELEMENT_CLAIM) as? JsonPrimitive
                    val visible = if (digest == null) child else digestedDisclosures[digest.content]?.value
                    if (visible != null) visit(visible, path + JsonPrimitive(index))
                }
            }

            else -> add(path)
        }
    }
    visit(undisclosedPayload, emptyList())
}
