/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.jsonld.loader.BuiltInContextLinkedDataDocumentLoader
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.jsonld.processor.JsonLdTypeExpander
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.anyAlternativeSatisfiedBy
import com.sphereon.openid.oid4vp.dcql.typeValueAlternatives
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject

/**
 * Holder-side OpenID4VP 1.0 Appendix B.1.1 `type_values` matching. The query carries fully expanded type IRIs, so
 * each held W3C credential's root types are expanded through its own `@context` with the same [JsonLdTypeExpander]
 * the verifier uses, and the query matches when every entry of at least one alternative is among the expanded types.
 *
 * Matching fails closed: a malformed `type_values`, an instance without a readable W3C credential document, or a
 * context the loader cannot serve leaves the credential out.
 */
internal class W3cTypeValuesMatcher(
    documentLoader: LinkedDataDocumentLoader,
) {
    private val expander = JsonLdTypeExpander(documentLoader)

    /** Whether [query] constrains W3C credential types at all. */
    fun constrains(query: DcqlCredentialQuery): Boolean = query.meta.containsKey(TYPE_VALUES)

    suspend fun matches(
        query: DcqlCredentialQuery,
        instance: CredentialInstance?,
    ): Boolean {
        if (!constrains(query)) return true
        val alternatives = query.typeValueAlternatives() ?: return false
        val document = instance?.w3cCredentialDocument() ?: return false
        val type = document["type"] ?: return false
        val expanded = expander.expandedRootTypes(document["@context"], type)
        if (expanded.isErr) return false
        return alternatives.anyAlternativeSatisfiedBy(expanded.value)
    }

    companion object {
        private const val TYPE_VALUES = "type_values"

        /** A loader that serves only the contexts bundled with the IDK and never fetches. */
        fun bundledContextLoader(): LinkedDataDocumentLoader = BuiltInContextLinkedDataDocumentLoader(DefaultBuiltInContextRegistry())
    }
}

private val w3cDocumentCoseSign1CborCodec: CoseSign1CborCodec = CoseSign1CborCodecImpl()

/**
 * The W3C credential document of a held instance: the `ldp_vc` or `vc` JSON, the `vc` claim of a VCDM 1.1 JWT
 * (`jwt_vc_json`, `jwt_vc_json-ld`), the payload of a VCDM 2.0 `vc+jwt`, or the COSE_Sign1 payload of a VCDM 2.0
 * `vc+cose`. Null for other formats and for bodies that cannot be read.
 */
internal fun CredentialInstance.w3cCredentialDocument(): JsonObject? {
    val body = raw ?: return null
    return when (format) {
        CredentialFormat.LDP_VC, CredentialFormat.VC -> runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull()
        CredentialFormat.VC_COSE -> VcCose.documentOf(body, w3cDocumentCoseSign1CborCodec)
        CredentialFormat.JWT_VC_JSON, CredentialFormat.JWT_VC_JSON_LD, CredentialFormat.VC_JWT -> {
            val segments = body.split('.')
            if (segments.size != 3) return null
            val payload =
                runCatching { Json.parseToJsonElement(segments[1].decodeFromBase64Url().decodeToString()) as? JsonObject }.getOrNull()
                    ?: return null
            // VCDM 1.1 carries the credential in the `vc` claim, VCDM 2.0 (vc+jwt) at the payload root
            if (format == CredentialFormat.VC_JWT) payload else payload["vc"] as? JsonObject
        }
        else -> null
    }
}
