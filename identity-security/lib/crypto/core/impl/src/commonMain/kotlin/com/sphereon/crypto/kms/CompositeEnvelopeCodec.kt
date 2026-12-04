/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms

import com.sphereon.cbor.Cbor
import com.sphereon.cbor.CborArray
import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.CborItem
import com.sphereon.cbor.CborMap
import com.sphereon.cbor.CborNInt
import com.sphereon.cbor.CborString
import com.sphereon.cbor.CborTagged
import com.sphereon.cbor.CborUInt
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/**
 * Explicit opt-in policy for draft composite envelopes (`draft-ietf-jose-pq-composite-sigs-07`).
 *
 * Defaults to `allowDraftCompositeAlgorithms = false` so classical and IANA-registered defaults
 * are never silently bypassed until callers explicitly opt in to draft composite algorithms.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("CompositeEnvelopeOptions", exact = true)
@JsExportCompat
data class CompositeEnvelopeOptions(
    val allowDraftCompositeAlgorithms: Boolean = false,
)

/** Decoded & verified JWS Compact composite envelope. */
@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifiedCompositeJws", exact = true)
@JsExportCompat
data class VerifiedCompositeJws(
    val algorithm: CompositeSignatureAlgorithm,
    val protectedHeaderJson: String,
    val payload: ByteArray,
    val valid: Boolean,
) {
    override fun equals(other: Any?): Boolean =
        other is VerifiedCompositeJws &&
            algorithm == other.algorithm &&
            protectedHeaderJson == other.protectedHeaderJson &&
            payload.contentEquals(other.payload) &&
            valid == other.valid

    override fun hashCode(): Int {
        var r = algorithm.hashCode()
        r = 31 * r + protectedHeaderJson.hashCode()
        r = 31 * r + payload.contentHashCode()
        r = 31 * r + valid.hashCode()
        return r
    }
}

/** Decoded & verified COSE_Sign1 composite envelope. */
@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifiedCompositeCoseSign1", exact = true)
@JsExportCompat
data class VerifiedCompositeCoseSign1(
    val algorithm: CompositeSignatureAlgorithm,
    val payload: ByteArray,
    val valid: Boolean,
) {
    override fun equals(other: Any?): Boolean =
        other is VerifiedCompositeCoseSign1 &&
            algorithm == other.algorithm &&
            payload.contentEquals(other.payload) &&
            valid == other.valid

    override fun hashCode(): Int {
        var r = algorithm.hashCode()
        r = 31 * r + payload.contentHashCode()
        r = 31 * r + valid.hashCode()
        return r
    }
}

/**
 * Explicit opt-in JWS Compact and COSE_Sign1 envelope codec for PQ/T composite signatures
 * (`draft-ietf-jose-pq-composite-sigs-07`, COSE draft `-54`..`-58`, JOSE draft `ML-DSA-*-ES*` /
 * `ML-DSA-44-Ed25519`).
 *
 * Every operation requires [CompositeEnvelopeOptions.allowDraftCompositeAlgorithms] `== true` so
 * draft identifiers are never emitted or accepted implicitly.
 */
object CompositeEnvelopeCodec {
    private const val COSE_SIGN1_TAG = 18
    private val json = Json { ignoreUnknownKeys = true }

    private fun requireOptIn(options: CompositeEnvelopeOptions) {
        require(options.allowDraftCompositeAlgorithms) {
            "Composite JWS/COSE envelopes use draft-ietf-jose-pq-composite-sigs-07 identifiers and require " +
                "CompositeEnvelopeOptions(allowDraftCompositeAlgorithms = true)"
        }
    }

    /**
     * Signs [payload] into a JWS Compact Serialization (`protected.payload.signature`) using
     * [CompositeSignatureEngine] with protected header `alg = algorithm.draftJoseAlg`.
     */
    fun signJwsCompact(
        algorithm: CompositeSignatureAlgorithm,
        privateKeyBytes: ByteArray,
        payload: ByteArray,
        kid: String? = null,
        typ: String? = null,
        extraHeaderParams: Map<String, String> = emptyMap(),
        options: CompositeEnvelopeOptions = CompositeEnvelopeOptions(),
    ): String {
        requireOptIn(options)
        val headerObj =
            buildJsonObject {
                put("alg", JsonPrimitive(algorithm.draftJoseAlg))
                if (typ != null) put("typ", JsonPrimitive(typ))
                if (kid != null) put("kid", JsonPrimitive(kid))
                for ((k, v) in extraHeaderParams) {
                    require(k !in setOf("alg", "typ", "kid", "crit")) {
                        "Cannot override reserved header parameter '$k' via extraHeaderParams"
                    }
                    put(k, JsonPrimitive(v))
                }
            }
        val protectedB64 = headerObj.toString().encodeToByteArray().encodeToBase64Url()
        val payloadB64 = payload.encodeToBase64Url()
        val signingInput = "$protectedB64.$payloadB64".encodeToByteArray()
        val signature = CompositeSignatureEngine.sign(algorithm, privateKeyBytes, signingInput)
        val sigB64 = signature.encodeToBase64Url()
        return "$protectedB64.$payloadB64.$sigB64"
    }

    /**
     * Verifies a JWS Compact Serialization signed with a `draft-ietf-jose-pq-composite-sigs-07`
     * composite algorithm. Both ML-DSA and classical components MUST verify strictly.
     */
    fun verifyJwsCompact(
        jwsCompact: String,
        publicKeyBytes: ByteArray,
        expectedAlgorithm: CompositeSignatureAlgorithm? = null,
        options: CompositeEnvelopeOptions = CompositeEnvelopeOptions(),
    ): VerifiedCompositeJws {
        requireOptIn(options)
        val parts = jwsCompact.split('.')
        require(parts.size == 3) { "Invalid compact JWS: expected 3 segments, got ${parts.size}" }
        val protectedJson = parts[0].decodeFrom(Encoding.BASE64URL).decodeToString()
        val header: JsonObject = json.parseToJsonElement(protectedJson).jsonObject
        // RFC 7515 §4.1.11: reject any JWS with unsupported 'crit' header parameters
        require("crit" !in header) { "Compact JWS contains unsupported critical ('crit') header parameters" }
        val algPrimitive = header["alg"]?.jsonPrimitive
        require(algPrimitive != null && algPrimitive.isString) {
            "Compact JWS protected header is missing string 'alg'"
        }
        val algStr = algPrimitive.content
        val resolvedAlg =
            CompositeSignatureAlgorithm.entries.firstOrNull { it.draftJoseAlg == algStr }
                ?: throw IllegalArgumentException("Unrecognized draft composite JWS alg '$algStr'")
        if (expectedAlgorithm != null) {
            require(resolvedAlg == expectedAlgorithm) {
                "Expected composite JWS alg ${expectedAlgorithm.draftJoseAlg}, got ${resolvedAlg.draftJoseAlg}"
            }
        }
        val payload = parts[1].decodeFrom(Encoding.BASE64URL)
        val signature = parts[2].decodeFrom(Encoding.BASE64URL)
        val signingInput = "${parts[0]}.${parts[1]}".encodeToByteArray()
        val valid = CompositeSignatureEngine.verify(resolvedAlg, publicKeyBytes, signingInput, signature)
        return VerifiedCompositeJws(
            algorithm = resolvedAlg,
            protectedHeaderJson = protectedJson,
            payload = payload,
            valid = valid,
        )
    }

    /**
     * Signs [payload] into an RFC 9052 `COSE_Sign1` (CBOR tag 18 when [tagged] is true) using
     * protected header `{1: algorithm.draftCoseAlg}` (`-54`..`-58`) and `Sig_structure`
     * `["Signature1", body_protected, external_aad, payload]`.
     */
    fun signCoseSign1(
        algorithm: CompositeSignatureAlgorithm,
        privateKeyBytes: ByteArray,
        payload: ByteArray,
        kid: ByteArray? = null,
        externalAad: ByteArray = ByteArray(0),
        tagged: Boolean = true,
        options: CompositeEnvelopeOptions = CompositeEnvelopeOptions(),
    ): ByteArray {
        requireOptIn(options)
        val protectedMap =
            CborMap<CborItem<*>, CborItem<*>>(
                mutableMapOf(
                    // com.sphereon.cbor.CborNInt stores the positive magnitude of a negative CBOR integer
                    CborUInt(1L) to CborNInt((-algorithm.draftCoseAlg).toLong()),
                ),
            )
        val protectedBytes = Cbor.encode(protectedMap)
        val unprotectedMap =
            CborMap<CborItem<*>, CborItem<*>>(
                mutableMapOf<CborItem<*>, CborItem<*>>().apply {
                    if (kid != null) put(CborUInt(4L), CborByteString(kid))
                },
            )
        val sigStructure =
            Cbor.encode(
                CborArray(
                    mutableListOf<CborItem<*>>(
                        CborString("Signature1"),
                        CborByteString(protectedBytes),
                        CborByteString(externalAad),
                        CborByteString(payload),
                    ),
                ),
            )
        val signature = CompositeSignatureEngine.sign(algorithm, privateKeyBytes, sigStructure)
        val coseArray =
            CborArray(
                mutableListOf<CborItem<*>>(
                    CborByteString(protectedBytes),
                    unprotectedMap,
                    CborByteString(payload),
                    CborByteString(signature),
                ),
            )
        return if (tagged) Cbor.encode(CborTagged(COSE_SIGN1_TAG, coseArray)) else Cbor.encode(coseArray)
    }

    /**
     * Verifies an RFC 9052 `COSE_Sign1` (tagged 18 or untagged 4-element CBOR array) signed with
     * a `draft-ietf-jose-pq-composite-sigs-07` composite algorithm.
     */
    fun verifyCoseSign1(
        coseSign1Bytes: ByteArray,
        publicKeyBytes: ByteArray,
        externalAad: ByteArray = ByteArray(0),
        expectedAlgorithm: CompositeSignatureAlgorithm? = null,
        options: CompositeEnvelopeOptions = CompositeEnvelopeOptions(),
    ): VerifiedCompositeCoseSign1 {
        requireOptIn(options)
        val decoded = Cbor.tryDecode(coseSign1Bytes).getOrThrow()
        val array =
            when (decoded) {
                is CborTagged<*> -> {
                    require(decoded.tagNumber == COSE_SIGN1_TAG) { "Expected COSE_Sign1 CBOR tag 18, got ${decoded.tagNumber}" }
                    decoded.taggedItem as? CborArray<*> ?: throw IllegalArgumentException("COSE_Sign1 tagged value must be CBOR array")
                }
                is CborArray<*> -> decoded
                else -> throw IllegalArgumentException("Expected COSE_Sign1 CBOR array or tag 18")
            }
        require(array.value.size == 4) { "COSE_Sign1 must have 4 elements, got ${array.value.size}" }
        val protectedBytes = (array.value[0] as? CborByteString)?.value
            ?: throw IllegalArgumentException("COSE_Sign1 protected header must be a byte string")
        val unprotectedMap = array.value[1] as? CborMap<*, *>
            ?: throw IllegalArgumentException("COSE_Sign1 unprotected header must be a CBOR map")
        val payload = (array.value[2] as? CborByteString)?.value
            ?: throw IllegalArgumentException("COSE_Sign1 payload must be a byte string")
        val signature = (array.value[3] as? CborByteString)?.value
            ?: throw IllegalArgumentException("COSE_Sign1 signature must be a byte string")

        val protectedMap = Cbor.tryDecode(protectedBytes).getOrThrow() as? CborMap<*, *>
            ?: throw IllegalArgumentException("COSE_Sign1 protected header must decode to a CBOR map")
        // RFC 9052 §3.1: reject unknown critical headers (label 2) and duplicate labels across protected/unprotected buckets
        require(protectedMap.value.keys.none { it is CborUInt && it.value == 2L }) {
            "COSE_Sign1 protected header contains unsupported 'crit' (label 2)"
        }
        val protectedLabels = protectedMap.value.keys
        require(unprotectedMap.value.keys.none { it in protectedLabels }) {
            "COSE_Sign1 unprotected header duplicates a label already present in protected header (RFC 9052 §3.1)"
        }
        val algItem =
            protectedMap.value.entries.firstOrNull { (k, _) ->
                k is CborUInt && k.value == 1L
            }?.value as? CborNInt
                ?: throw IllegalArgumentException("COSE_Sign1 protected header is missing negative integer alg (label 1)")
        // CborNInt stores the positive magnitude; check 32-bit bounds before negating to prevent 64->32 truncation aliasing
        require(algItem.value in 1L..Int.MAX_VALUE.toLong()) {
            "COSE_Sign1 alg value -${algItem.value} is out of valid 32-bit range"
        }
        val coseAlg = -algItem.value.toInt()
        val resolvedAlg =
            CompositeSignatureAlgorithm.entries.firstOrNull { it.draftCoseAlg == coseAlg }
                ?: throw IllegalArgumentException("Unrecognized draft composite COSE alg $coseAlg")
        if (expectedAlgorithm != null) {
            require(resolvedAlg == expectedAlgorithm) {
                "Expected composite COSE alg ${expectedAlgorithm.draftCoseAlg}, got ${resolvedAlg.draftCoseAlg}"
            }
        }
        val sigStructure =
            Cbor.encode(
                CborArray(
                    mutableListOf<CborItem<*>>(
                        CborString("Signature1"),
                        CborByteString(protectedBytes),
                        CborByteString(externalAad),
                        CborByteString(payload),
                    ),
                ),
            )
        val valid = CompositeSignatureEngine.verify(resolvedAlg, publicKeyBytes, sigStructure, signature)
        return VerifiedCompositeCoseSign1(
            algorithm = resolvedAlg,
            payload = payload,
            valid = valid,
        )
    }
}
