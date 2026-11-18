/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.cbor.Cbor
import com.sphereon.cbor.CborArray
import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.CborItem
import com.sphereon.cbor.CborMap
import com.sphereon.cbor.CborNInt
import com.sphereon.cbor.CborNull
import com.sphereon.cbor.CborString
import com.sphereon.cbor.CborTagged
import com.sphereon.cbor.CborUInt
import com.sphereon.cbor.json.toRfc8949Json
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.core.x509.certificateFromDer
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpDecodedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpJson
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateHeader
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateSigningInput
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpUris
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/**
 * JWT (compact JWS, RFC 7515) and CWT (COSE_Sign1, RFC 9052 / RFC 8392 with `x5chain` per RFC 9360) encoding of
 * registration certificates, ETSI TS 119 475 clauses 5.2.1 to 5.2.3.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpRegistrationCertificateCodec>())
class DefaultWrpRegistrationCertificateCodec : WrpRegistrationCertificateCodec {
    override fun prepare(
        payload: WrpRegistrationCertificate,
        alg: String,
        chain: List<Certificate>,
        format: WrpRegistrationCertificateFormat,
    ): IdkResult<WrpRegistrationCertificateSigningInput, IdkError> {
        // TS 119 475 Table 5 / Table 6: typ, alg and the whole certificate chain are mandatory header members.
        if (chain.isEmpty()) return Err(error("wrprc_chain_missing", "A registration certificate needs the signer certificate chain"))
        val x5c = chain.map { it.der.encodeToBase64() }
        return when (format) {
            WrpRegistrationCertificateFormat.JWT -> {
                val header = WrpRegistrationCertificateHeader(typ = WrpUris.TYP_JWT, alg = alg, x5c = x5c)
                val headerJson =
                    buildJsonObject {
                        put("typ", WrpUris.TYP_JWT)
                        put("alg", alg)
                        put("x5c", JsonArray(x5c.map(::JsonPrimitive)))
                    }
                val headerBytes = WrpJson.encodeToString(JsonObject.serializer(), headerJson).encodeToByteArray()
                val payloadBytes = WrpJson.encodeToString(WrpRegistrationCertificate.serializer(), payload).encodeToByteArray()
                val signingInput = headerBytes.encodeToBase64Url() + "." + payloadBytes.encodeToBase64Url()
                Ok(WrpRegistrationCertificateSigningInput(format, header, payload, signingInput.encodeToByteArray(), headerBytes, payloadBytes))
            }
            WrpRegistrationCertificateFormat.CWT -> {
                val coseAlg = COSE_ALGORITHMS[alg] ?: return Err(error("wrprc_alg_unsupported", "No COSE algorithm for '$alg'"))
                val header = WrpRegistrationCertificateHeader(typ = WrpUris.TYP_CWT, alg = alg, x5c = x5c)
                val x5chain: CborItem<*> =
                    if (chain.size == 1) {
                        CborByteString(chain[0].der)
                    } else {
                        CborArray(chain.map { CborByteString(it.der) }.toMutableList<CborItem<*>>())
                    }
                val protectedMap =
                    CborMap<CborItem<*>, CborItem<*>>(
                        linkedMapOf<CborItem<*>, CborItem<*>>(
                            CborUInt(COSE_HEADER_ALG) to cborInt(coseAlg),
                            CborUInt(COSE_HEADER_TYP) to CborString(WrpUris.TYP_CWT),
                            CborUInt(COSE_HEADER_X5CHAIN) to x5chain,
                        ),
                    )
                val protectedBytes = Cbor.encode(protectedMap)
                val payloadBytes =
                    try {
                        Cbor.encode(claimsToCbor(payload.toJsonObject()))
                    } catch (e: Exception) {
                        return Err(error("wrprc_cwt_encode", "Cannot encode the CWT claims: ${e.message}", e))
                    }
                Ok(WrpRegistrationCertificateSigningInput(format, header, payload, sigStructure(protectedBytes, payloadBytes), protectedBytes, payloadBytes))
            }
        }
    }

    override fun assemble(
        input: WrpRegistrationCertificateSigningInput,
        signature: ByteArray,
    ): IdkResult<WrpSerializedRegistrationCertificate, IdkError> =
        when (input.format) {
            WrpRegistrationCertificateFormat.JWT ->
                Ok(WrpSerializedRegistrationCertificate.jwt(input.toBeSigned.decodeToString() + "." + signature.encodeToBase64Url()))
            WrpRegistrationCertificateFormat.CWT -> {
                val coseSign1 =
                    CborArray(
                        mutableListOf<CborItem<*>>(
                            CborByteString(input.protectedHeaderBytes),
                            CborMap<CborItem<*>, CborItem<*>>(mutableMapOf()),
                            CborByteString(input.payloadBytes),
                            CborByteString(signature),
                        ),
                    )
                Ok(WrpSerializedRegistrationCertificate.cwt(Cbor.encode(CborTagged(COSE_SIGN1_TAG, coseSign1))))
            }
        }

    override fun decode(serialized: WrpSerializedRegistrationCertificate): IdkResult<WrpDecodedRegistrationCertificate, IdkError> =
        try {
            when (serialized.format) {
                WrpRegistrationCertificateFormat.JWT -> decodeJwt(serialized)
                WrpRegistrationCertificateFormat.CWT -> decodeCwt(serialized)
            }
        } catch (e: Exception) {
            Err(error("wrprc_decode", "The registration certificate cannot be decoded: ${e.message}", e))
        }

    override fun fromInfoData(data: String): IdkResult<WrpSerializedRegistrationCertificate, IdkError> {
        val trimmed = data.trim()
        if (trimmed.isEmpty()) return Err(error("wrprc_info_empty", "The registration_cert data is empty"))
        if (looksLikeCompactJwt(trimmed)) return Ok(WrpSerializedRegistrationCertificate.jwt(trimmed))
        val bytes =
            try {
                trimmed.decodeFromBase64Url()
            } catch (e: Exception) {
                return Err(error("wrprc_info_encoding", "The registration_cert data is not base64url: ${e.message}", e))
            }
        return fromBytes(bytes)
    }

    override fun toInfoData(serialized: WrpSerializedRegistrationCertificate): String = serialized.value.encodeToBase64Url()

    override fun fromMdocRequestInfo(bytes: ByteArray): IdkResult<WrpSerializedRegistrationCertificate, IdkError> = fromBytes(bytes)

    private fun fromBytes(bytes: ByteArray): IdkResult<WrpSerializedRegistrationCertificate, IdkError> {
        if (bytes.isEmpty()) return Err(error("wrprc_info_empty", "The registration certificate is empty"))
        val text = if (bytes.all { it.toInt() in 0x21..0x7E }) bytes.decodeToString() else null
        if (text != null && looksLikeCompactJwt(text)) return Ok(WrpSerializedRegistrationCertificate.jwt(text))
        return Ok(WrpSerializedRegistrationCertificate.cwt(bytes))
    }

    private fun looksLikeCompactJwt(value: String): Boolean = value.count { it == '.' } == 2 && JWT_CHARS.matches(value)

    private fun decodeJwt(serialized: WrpSerializedRegistrationCertificate): IdkResult<WrpDecodedRegistrationCertificate, IdkError> {
        val compact = serialized.value.decodeToString()
        val parts = compact.split('.')
        if (parts.size != 3 || parts.any { it.isEmpty() }) return Err(error("wrprc_decode", "A compact JWS has three non-empty segments"))
        val headerJson = WrpJson.parseToJsonElement(parts[0].decodeFromBase64Url().decodeToString()).jsonObject
        val payloadJson = WrpJson.parseToJsonElement(parts[1].decodeFromBase64Url().decodeToString()).jsonObject
        val x5c = (headerJson["x5c"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
        val header =
            WrpRegistrationCertificateHeader(
                typ = (headerJson["typ"] as? JsonPrimitive)?.contentOrNull,
                alg = (headerJson["alg"] as? JsonPrimitive)?.contentOrNull,
                x5c = x5c,
            )
        val chain = x5c.map { certificateFromDer(it.decodeFromBase64()) }
        return Ok(
            WrpDecodedRegistrationCertificate(
                format = WrpRegistrationCertificateFormat.JWT,
                header = header,
                payload = WrpRegistrationCertificate.fromJsonObject(payloadJson),
                chain = chain,
                signedBytes = (parts[0] + "." + parts[1]).encodeToByteArray(),
                signature = parts[2].decodeFromBase64Url(),
                serialized = serialized,
            ),
        )
    }

    private fun decodeCwt(serialized: WrpSerializedRegistrationCertificate): IdkResult<WrpDecodedRegistrationCertificate, IdkError> {
        var item: CborItem<*> = Cbor.tryDecode(serialized.value).getOrElse { return Err(it) }
        while (item is CborTagged<*>) item = item.taggedItem
        val array = item as? CborArray<*> ?: return Err(error("wrprc_decode", "COSE_Sign1 must be an array"))
        if (array.value.size != 4) return Err(error("wrprc_decode", "COSE_Sign1 must have four elements"))
        val protectedBytes = (array.value[0] as? CborByteString)?.value ?: return Err(error("wrprc_decode", "COSE_Sign1 protected header must be a byte string"))
        val payloadBytes = (array.value[2] as? CborByteString)?.value ?: return Err(error("wrprc_decode", "A detached CWT payload is not supported"))
        val signature = (array.value[3] as? CborByteString)?.value ?: return Err(error("wrprc_decode", "COSE_Sign1 signature must be a byte string"))
        val protectedMap = Cbor.tryDecode(protectedBytes).getOrElse { return Err(it) } as? CborMap<*, *>
            ?: return Err(error("wrprc_decode", "COSE protected header must be a map"))
        val unprotectedMap = array.value[1] as? CborMap<*, *>

        fun headerValue(label: Long): CborItem<*>? = protectedMap.lookup(label) ?: unprotectedMap?.lookup(label)

        val algValue = (protectedMap.lookup(COSE_HEADER_ALG))?.asLong()
        val alg = algValue?.let { value -> COSE_ALGORITHMS.entries.firstOrNull { it.value == value }?.key ?: value.toString() }
        val typ =
            when (val t = protectedMap.lookup(COSE_HEADER_TYP)) {
                is CborString -> t.value
                null -> null
                else -> t.asLong()?.toString()
            }
        val chainBytes =
            when (val x = headerValue(COSE_HEADER_X5CHAIN)) {
                is CborByteString -> listOf(x.value)
                is CborArray<*> -> x.value.mapNotNull { (it as? CborByteString)?.value }
                else -> emptyList()
            }
        val claims = Cbor.tryDecode(payloadBytes).getOrElse { return Err(it) } as? CborMap<*, *>
            ?: return Err(error("wrprc_decode", "CWT claims must be a map"))
        val payloadJson = cborClaimsToJson(claims).getOrElse { return Err(it) }
        return Ok(
            WrpDecodedRegistrationCertificate(
                format = WrpRegistrationCertificateFormat.CWT,
                header = WrpRegistrationCertificateHeader(typ = typ, alg = alg, x5c = chainBytes.map { it.encodeToBase64() }),
                payload = WrpRegistrationCertificate.fromJsonObject(payloadJson),
                chain = chainBytes.map { certificateFromDer(it) },
                signedBytes = sigStructure(protectedBytes, payloadBytes),
                signature = signature,
                serialized = serialized,
            ),
        )
    }

    private fun cborClaimsToJson(claims: CborMap<*, *>): IdkResult<JsonObject, IdkError> {
        val entries = LinkedHashMap<String, JsonElement>()
        for ((key, value) in claims.value) {
            val name =
                when (key) {
                    is CborString -> key.value
                    else -> key?.asLong()?.let { CWT_CLAIM_NAMES[it] ?: it.toString() }
                } ?: continue
            val json = (value as? CborItem<*>)?.toRfc8949Json()?.getOrElse { return Err(it) } ?: JsonNull
            entries[name] = json
        }
        return Ok(JsonObject(entries))
    }

    private fun claimsToCbor(json: JsonObject): CborMap<CborItem<*>, CborItem<*>> {
        val map = LinkedHashMap<CborItem<*>, CborItem<*>>()
        json.forEach { (name, value) ->
            val key: CborItem<*> = CWT_CLAIM_KEYS[name]?.let { CborUInt(it) } ?: CborString(name)
            map[key] = jsonToCbor(value)
        }
        return CborMap(map)
    }

    private fun jsonToCbor(element: JsonElement): CborItem<*> =
        when (element) {
            is JsonNull -> CborNull()
            is JsonObject -> CborMap<CborItem<*>, CborItem<*>>(element.entries.associateTo(LinkedHashMap<CborItem<*>, CborItem<*>>()) { (k, v) -> CborString(k) to jsonToCbor(v) })
            is JsonArray -> CborArray(element.map { jsonToCbor(it) }.toMutableList())
            is JsonPrimitive ->
                when {
                    element.isString -> CborString(element.content)
                    element.booleanOrNull != null -> if (element.booleanOrNull == true) com.sphereon.cbor.CborTrue() else com.sphereon.cbor.CborFalse()
                    element.longOrNull != null -> cborInt(element.longOrNull!!)
                    element.doubleOrNull != null -> com.sphereon.cbor.CborDouble(element.doubleOrNull!!)
                    else -> CborString(element.content)
                }
        }

    private fun sigStructure(
        protectedBytes: ByteArray,
        payloadBytes: ByteArray,
    ): ByteArray =
        Cbor.encode(
            CborArray(
                mutableListOf<CborItem<*>>(
                    CborString("Signature1"),
                    CborByteString(protectedBytes),
                    CborByteString(ByteArray(0)),
                    CborByteString(payloadBytes),
                ),
            ),
        )

    private fun error(
        code: String,
        message: String,
        exception: Exception? = null,
    ): IdkError = IdkError.fromString(code = code, message = message, category = ErrorCategory.VALIDATION, exception = exception)

    companion object {
        private val JWT_CHARS = Regex("^[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+\\.[A-Za-z0-9_\\-]+$")

        const val COSE_SIGN1_TAG = 18
        const val COSE_HEADER_ALG = 1L
        const val COSE_HEADER_TYP = 16L
        const val COSE_HEADER_X5CHAIN = 33L

        /** Registered CWT claim keys (RFC 8392, Token Status List `status` 65535). */
        val CWT_CLAIM_KEYS: Map<String, Long> = mapOf("sub" to 2L, "exp" to 4L, "iat" to 6L, "status" to 65535L)
        val CWT_CLAIM_NAMES: Map<Long, String> = CWT_CLAIM_KEYS.entries.associate { it.value to it.key } + mapOf(1L to "iss", 5L to "nbf", 7L to "cti")

        /** JOSE algorithm names to COSE algorithm values (RFC 9053, RFC 8812). */
        val COSE_ALGORITHMS: Map<String, Long> =
            mapOf(
                "ES256" to -7L,
                "ES384" to -35L,
                "ES512" to -36L,
                "EdDSA" to -8L,
                "PS256" to -37L,
                "PS384" to -38L,
                "PS512" to -39L,
                "RS256" to -257L,
                "RS384" to -258L,
                "RS512" to -259L,
            )

        internal fun cborInt(value: Long): CborItem<*> = if (value >= 0) CborUInt(value) else CborNInt(-value)

        internal fun CborItem<*>.asLong(): Long? =
            when (this) {
                is CborUInt -> value
                is CborNInt -> -value
                is com.sphereon.cbor.CborInt -> if (cddl == com.sphereon.cbor.CDDL.nint) -value else value
                is com.sphereon.cbor.NumberLabel -> if (cddl == com.sphereon.cbor.CDDL.nint) -value else value
                else -> null
            }

        internal fun CborMap<*, *>.lookup(label: Long): CborItem<*>? =
            value.entries.firstOrNull { (k, _) -> (k as? CborItem<*>)?.asLong() == label }?.value as? CborItem<*>
    }
}
