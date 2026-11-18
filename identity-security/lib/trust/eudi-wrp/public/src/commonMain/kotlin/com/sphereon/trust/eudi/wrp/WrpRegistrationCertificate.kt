/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

@file:OptIn(ExperimentalSerializationApi::class)

package com.sphereon.trust.eudi.wrp

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonNames
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/** JSON configuration for registration certificates and TS5 documents: lenient on input, no nulls on output. */
val WrpJson: Json =
    Json {
        ignoreUnknownKeys = true
        explicitNulls = false
        encodeDefaults = false
        isLenient = false
    }

/** A localized string `{lang, value}` (TS 119 475 Table 7 `srv_description`, Table 9 `purpose`). */
@Serializable
data class WrpLocalizedValue(
    /** BCP 47 language tag (RFC 5646). */
    val lang: String,
    val value: String,
)

/** `supervisory_authority`, TS 119 475 Table 7. */
@Serializable
data class WrpSupervisoryAuthority(
    val email: String? = null,
    val phone: String? = null,
    val uri: String? = null,
)

/** `status_list` reference of the Token Status List (TS 119 475 GEN-6.2.6.1-04). */
@Serializable
data class WrpStatusListReference(
    /** Index in the status list; the spec text says numeric string, the Annex C example uses a number. Both decode. */
    @Serializable(with = LenientLongSerializer::class)
    val idx: Long,
    val uri: String,
)

/** `status` claim, TS 119 475 Table 7 and clause 6.2.6.1. */
@Serializable
data class WrpStatusReference(
    @SerialName("status_list")
    val statusList: WrpStatusListReference? = null,
)

/** `intermediary`, TS 119 475 Table 10. The spec table calls the name subfield `sname`, Annex C uses `name`. */
@Serializable
data class WrpIntermediary(
    val sub: String,
    @JsonNames("sname")
    val name: String? = null,
)

/** `act`, TS 119 475 GEN-5.2.4-09: the intermediary acting for the WRP. */
@Serializable
data class WrpActor(
    val sub: String,
)

/**
 * Credential `meta` (TS 119 475 Annex B.2.9, OpenID4VP DCQL): `vct_values` for SD-JWT VC, `doctype_value` for mdoc.
 * A catalogued attestation may carry its schema URI as a plain string instead (Table 8 NOTE 2), kept in [schemaUri].
 */
@Serializable(with = WrpCredentialMetaSerializer::class)
data class WrpCredentialMeta(
    val vctValues: List<String>? = null,
    val doctypeValue: String? = null,
    val schemaUri: String? = null,
    /** Any other members, kept so a round trip does not lose them. */
    val other: JsonObject? = null,
)

/** A claim path pointer (OpenID4VP section 7): strings, non-negative integers and null as wildcard. */
@Serializable
data class WrpClaim(
    val path: List<JsonElement>,
    val values: List<JsonElement>? = null,
)

/** `credentials[]` and `provides_attestations[]` entry, TS 119 475 Tables 8 and 9. */
@Serializable
data class WrpCredential(
    val format: String,
    val meta: WrpCredentialMeta? = null,
    /** Requestable claims; absent means the WRPRC declares no specific attributes (Table 9). TS5 spells it `claims`. */
    @JsonNames("claims")
    val claim: List<WrpClaim>? = null,
)

/** Protected header of a registration certificate, TS 119 475 Tables 5 and 6. */
@Serializable
data class WrpRegistrationCertificateHeader(
    val typ: String? = null,
    val alg: String? = null,
    /** Standard base64 DER certificates, leaf first (`x5c` for JWT, `x5chain` for CWT). */
    val x5c: List<String> = emptyList(),
)

/**
 * Registration certificate payload, ETSI TS 119 475 clause 5.2.4 Tables 7 to 10 with the CIR 2026/1731 adaptations.
 *
 * All members are optional when decoding so that a non-conforming certificate can still be inspected; the verifier
 * reports missing mandatory members. Unknown members are ignored. [serviceId] and [serviceName] carry the TS5
 * Service concept under provisional names until ETSI assigns claim names.
 */
@Serializable
data class WrpRegistrationCertificate(
    /** Trade name (Table 7 `name`). */
    val name: String? = null,
    @SerialName("sub_ln")
    val subLegalName: String? = null,
    @SerialName("sub_gn")
    val subGivenName: String? = null,
    @SerialName("sub_fn")
    val subFamilyName: String? = null,
    /** WRP identifier matching the access certificate (GEN-5.2.4-02). */
    val sub: String? = null,
    val country: String? = null,
    @SerialName("registry_uri")
    val registryUri: String? = null,
    /** Service descriptions. Annex C nests them in an extra array; both shapes decode, a flat list is written. */
    @SerialName("srv_description")
    @Serializable(with = SrvDescriptionSerializer::class)
    val srvDescription: List<WrpLocalizedValue>? = null,
    val entitlements: List<String>? = null,
    @SerialName("privacy_policy")
    val privacyPolicy: String? = null,
    @SerialName("info_uri")
    val infoUri: String? = null,
    @SerialName("support_uri")
    val supportUri: String? = null,
    @SerialName("supervisory_authority")
    val supervisoryAuthority: WrpSupervisoryAuthority? = null,
    /** Must contain [WrpOids.REGISTRATION_CERTIFICATE_POLICY] (OVR-6.1.3-01). */
    @SerialName("policy_id")
    val policyId: List<String>? = null,
    @SerialName("certificate_policy")
    val certificatePolicy: String? = null,
    /** Issued at, seconds since the epoch. */
    val iat: Long? = null,
    /** Expiry, seconds since the epoch, at most 12 months after [iat] (GEN-5.2.4-08). */
    val exp: Long? = null,
    val status: WrpStatusReference? = null,
    @SerialName("public_body")
    val publicBody: Boolean? = null,
    val intermediary: WrpIntermediary? = null,
    val act: WrpActor? = null,
    val credentials: List<WrpCredential>? = null,
    val purpose: List<WrpLocalizedValue>? = null,
    @SerialName("intended_use_id")
    val intendedUseId: String? = null,
    @SerialName("provides_attestations")
    val providesAttestations: List<WrpCredential>? = null,
    /** Provisional: TS5 `serviceIdentifier`. */
    @SerialName("service_id")
    val serviceId: String? = null,
    /** Provisional: TS5 `serviceTradeName`. */
    @SerialName("service_name")
    val serviceName: String? = null,
) {
    /** The JSON object form (as carried in the JWT payload). */
    fun toJsonObject(): JsonObject = WrpJson.encodeToJsonElement(serializer(), this) as JsonObject

    companion object {
        fun fromJsonObject(json: JsonObject): WrpRegistrationCertificate = WrpJson.decodeFromJsonElement(serializer(), json)
    }
}

/** Decodes a JSON number or a numeric string into a Long; always encodes a number. */
object LenientLongSerializer : KSerializer<Long> {
    override val descriptor: SerialDescriptor = Long.serializer().descriptor

    override fun deserialize(decoder: Decoder): Long {
        val json = decoder as? JsonDecoder ?: return decoder.decodeLong()
        val element = json.decodeJsonElement()
        val primitive = element as? JsonPrimitive ?: throw SerializationException("Expected a number, got $element")
        return primitive.longOrNull ?: primitive.contentOrNull?.trim()?.toLongOrNull()
            ?: throw SerializationException("Expected a numeric value, got $element")
    }

    override fun serialize(
        encoder: Encoder,
        value: Long,
    ) = encoder.encodeLong(value)
}

/** Accepts `[{lang,value}]` and the Annex C form `[[{lang,value}], ...]`; writes the flat form. */
object SrvDescriptionSerializer : KSerializer<List<WrpLocalizedValue>> {
    private val delegate = ListSerializer(WrpLocalizedValue.serializer())
    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun deserialize(decoder: Decoder): List<WrpLocalizedValue> {
        val json = decoder as? JsonDecoder ?: return delegate.deserialize(decoder)
        val element = json.decodeJsonElement()
        val array = element as? JsonArray ?: throw SerializationException("srv_description must be an array")
        return array.flatMap { item ->
            when (item) {
                is JsonArray -> item.map { json.json.decodeFromJsonElement(WrpLocalizedValue.serializer(), it) }
                else -> listOf(json.json.decodeFromJsonElement(WrpLocalizedValue.serializer(), item))
            }
        }
    }

    override fun serialize(
        encoder: Encoder,
        value: List<WrpLocalizedValue>,
    ) = delegate.serialize(encoder, value)
}

/** (De)serializes [WrpCredentialMeta] from an object or a schema URI string. */
object WrpCredentialMetaSerializer : KSerializer<WrpCredentialMeta> {
    override val descriptor: SerialDescriptor = JsonElement.serializer().descriptor

    override fun deserialize(decoder: Decoder): WrpCredentialMeta {
        val json = decoder as? JsonDecoder ?: throw SerializationException("WrpCredentialMeta supports JSON only")
        return when (val element = json.decodeJsonElement()) {
            is JsonPrimitive -> WrpCredentialMeta(schemaUri = element.contentOrNull)
            is JsonObject -> {
                val vct =
                    element["vct_values"]?.let { v ->
                        (v as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                            ?: (v as? JsonPrimitive)?.contentOrNull?.let { listOf(it) }
                    }
                val doctype = (element["doctype_value"] as? JsonPrimitive)?.contentOrNull
                val rest = element.filterKeys { it != "vct_values" && it != "doctype_value" }
                WrpCredentialMeta(vctValues = vct, doctypeValue = doctype, other = if (rest.isEmpty()) null else JsonObject(rest))
            }
            else -> throw SerializationException("credential meta must be an object or a string")
        }
    }

    override fun serialize(
        encoder: Encoder,
        value: WrpCredentialMeta,
    ) {
        val json = encoder as? JsonEncoder ?: throw SerializationException("WrpCredentialMeta supports JSON only")
        if (value.schemaUri != null && value.vctValues == null && value.doctypeValue == null && value.other == null) {
            json.encodeJsonElement(JsonPrimitive(value.schemaUri))
            return
        }
        json.encodeJsonElement(
            buildJsonObject {
                value.other?.forEach { (k, v) -> put(k, v) }
                value.vctValues?.let { put("vct_values", JsonArray(it.map(::JsonPrimitive))) }
                value.doctypeValue?.let { put("doctype_value", it) }
            },
        )
    }
}

/** Helpers to read claim path elements. */
object WrpClaimPaths {
    /** Converts a path element to its string form, or null for the wildcard. */
    fun elementText(element: JsonElement): String? =
        when (element) {
            is JsonNull -> null
            is JsonPrimitive -> element.content
            else -> element.toString()
        }

    /** Builds a path from plain values: String, Int/Long (array index) or null (wildcard). */
    fun of(vararg elements: Any?): List<JsonElement> =
        elements.map {
            when (it) {
                null -> JsonNull
                is Number -> JsonPrimitive(it)
                is Boolean -> JsonPrimitive(it)
                else -> JsonPrimitive(it.toString())
            }
        }

    /** Parses a JSON array path. */
    fun parse(json: String): List<JsonElement> = WrpJson.parseToJsonElement(json).jsonArray.toList()
}
