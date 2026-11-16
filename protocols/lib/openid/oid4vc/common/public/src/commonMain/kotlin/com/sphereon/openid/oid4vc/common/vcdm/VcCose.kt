/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vc.common.vcdm

import com.sphereon.cbor.encodeToBase64Array
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.cose.CoseSign1
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.openid.oid4vc.common.CredentialFormat
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * A `vc+cose` credential (W3C VC-JOSE-COSE section 3.3, `application/vc+cose`) whose structure has
 * been checked. The signature is NOT verified: call [VcCose.verifySignature] with a key the caller
 * resolved from its own trust source.
 */
data class VcCoseCredential(
    /** The COSE_Sign1 exactly as decoded; signature verification re-encodes its protected header. */
    val coseSign1: CoseSign1<Any>,
    /** The VCDM 2.0 credential, the COSE_Sign1 payload. */
    val document: JsonObject,
    val classification: VcdmClassification,
    val algorithm: CoseAlgorithm,
    /** The protected `kid` (label 4) as UTF-8, for a DID-signed credential the absolute verification method URL. */
    val kid: String?,
    /** The protected `x5chain` (label 33) as base64 DER certificates, leaf first. */
    val x5c: List<String>?,
)

/**
 * The `vc+cose` securing format: a VCDM 2.0 credential as the attached payload of a COSE_Sign1.
 *
 * - The protected header carries `alg`, `typ` `application/vc+cose`, content type `application/vc`
 *   and the issuer key identifier: `kid` (a DID URL) or `x5chain`. The unprotected header is empty,
 *   so no key material can be substituted outside the signature.
 * - The payload is the credential JSON itself. There are no CWT claims: holder binding is the
 *   credential subject `id` naming the holder DID (VCDM 2.0 section 4.8).
 * - On the OID4VCI wire the credential is the base64url (no padding) of the COSE_Sign1 bytes, as for
 *   `mso_mdoc`. Inside a VCDM 2.0 presentation it is an `EnvelopedVerifiableCredential` whose id is
 *   `data:application/vc+cose;base64,<base64 of the COSE_Sign1 bytes>` (VCDM 2.0 section 4.13).
 */
object VcCose {
    const val MEDIA_TYPE = "application/vc+cose"
    const val CONTENT_TYPE = "application/vc"
    const val ENVELOPED_CREDENTIAL_DATA_URI_PREFIX = "data:application/vc+cose;base64,"
    const val SECURING_MECHANISM = "cose-sign1"

    private val json = Json { ignoreUnknownKeys = false }

    /** The OID4VCI credential value for [coseSign1Bytes]. */
    fun wireValue(coseSign1Bytes: ByteArray): String = coseSign1Bytes.encodeToBase64Url()

    /** The COSE_Sign1 bytes of an OID4VCI credential value; null when it is not strict unpadded base64url. */
    fun bytesFromWireValue(value: String): ByteArray? {
        if (value.isEmpty() || value.any { !(it.isLetterOrDigit() && it.code < 128) && it != '-' && it != '_' }) return null
        return runCatching { value.decodeFromBase64Url() }.getOrNull()?.takeIf { it.isNotEmpty() }
    }

    /** The `EnvelopedVerifiableCredential` id for [coseSign1Bytes]. */
    fun envelopedCredentialId(coseSign1Bytes: ByteArray): String = ENVELOPED_CREDENTIAL_DATA_URI_PREFIX + coseSign1Bytes.encodeToBase64()

    /** The COSE_Sign1 bytes of an `EnvelopedVerifiableCredential` id; null for another media type or bad base64. */
    fun bytesFromEnvelopedCredentialId(id: String): ByteArray? {
        if (!id.startsWith(ENVELOPED_CREDENTIAL_DATA_URI_PREFIX)) return null
        val encoded = id.removePrefix(ENVELOPED_CREDENTIAL_DATA_URI_PREFIX)
        if (encoded.isEmpty() || encoded.any { !(it.isLetterOrDigit() && it.code < 128) && it != '+' && it != '/' && it != '=' }) return null
        return runCatching { encoded.decodeFromBase64() }.getOrNull()?.takeIf { it.isNotEmpty() }
    }

    /** Decodes and checks an OID4VCI `vc+cose` credential value. */
    fun decodeWireValue(value: String, codec: CoseSign1CborCodec): IdkResult<VcCoseCredential, IdkError> {
        val bytes = bytesFromWireValue(value) ?: return invalid("vc+cose credential must be unpadded base64url COSE_Sign1 bytes")
        return decode(bytes, codec)
    }

    /**
     * Decodes [coseSign1Bytes] and checks the `vc+cose` structure: an attached payload that is a
     * VCDM 2.0 credential without an embedded proof, a protected `alg`, `typ` and content type that
     * identify a verifiable credential when present, at most one protected key identifier, and an
     * empty unprotected header.
     */
    fun decode(coseSign1Bytes: ByteArray, codec: CoseSign1CborCodec): IdkResult<VcCoseCredential, IdkError> {
        val decoded = codec.decode(coseSign1Bytes)
        if (decoded.isErr) return invalid("vc+cose credential is not a COSE_Sign1: ${decoded.error.message.defaultMessage}")
        val cose = decoded.value.value
        val protected = cose.protectedHeader
        val algorithm = protected.alg ?: return invalid("vc+cose protected header must carry alg")
        val typ = protected.typ?.value
        if (typ != null && typ != MEDIA_TYPE) return invalid("vc+cose typ must be $MEDIA_TYPE")
        val contentType = protected.contentType?.value
        if (contentType != null && contentType != CONTENT_TYPE) return invalid("vc+cose content type must be $CONTENT_TYPE")
        if (protected.crit != null) return invalid("vc+cose credentials with critical header parameters are not supported")
        if (cose.unprotectedHeader?.isEmpty() == false) {
            return invalid("vc+cose unprotected header must be empty; key identification belongs in the protected header")
        }
        val kid = protected.kid?.value?.decodeToString()?.takeIf { it.isNotBlank() }
        if (protected.kid != null && kid == null) return invalid("vc+cose kid must be a non-empty UTF-8 identifier")
        val x5c = protected.x5chain?.takeIf { it.value.isNotEmpty() }?.encodeToBase64Array()?.toList()
        if (protected.x5chain != null && x5c == null) return invalid("vc+cose x5chain must not be empty")
        if (kid != null && x5c != null) return invalid("vc+cose kid cannot be combined with x5chain")
        val payloadBytes = cose.payload?.value ?: return invalid("vc+cose payload must be attached")
        val document =
            runCatching { json.parseToJsonElement(payloadBytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject }
                .getOrNull()
                ?: return invalid("vc+cose payload must be a JSON object")
        if (document.containsKey("proof")) return invalid("vc+cose credentials must not carry an embedded proof")
        val vcdm = VcdmClassifier.classifyDocument(document).getOrElse { return Err(it) }
        if (vcdm.version != VcdmVersion.V2_0) return invalid("vc+cose carries a VCDM 2.0 credential")
        if (vcdm.kind != VcdmDocumentKind.CREDENTIAL) return invalid("vc+cose payload must be a VCDM credential")
        val profile = VcdmProfiles.v2_0.validateCredential(vcdm.json)
        if (!profile.valid) {
            return profile.errors.firstOrNull()?.let { Err(IdkError.fromDTO(it)) } ?: invalid("VCDM 2.0 credential profile rejected the document")
        }
        val joseAlgorithm = runCatching { SignatureAlgorithm.fromCose(algorithm).jose?.value }.getOrNull()
        val header =
            buildJsonObject {
                joseAlgorithm?.let { put("alg", it) }
                typ?.let { put("typ", it) }
                contentType?.let { put("cty", it) }
                kid?.let { put("kid", it) }
                x5c?.let { chain -> put("x5c", JsonArray(chain.map(::JsonPrimitive))) }
            }
        return Ok(
            VcCoseCredential(
                coseSign1 = cose,
                document = vcdm.json,
                classification =
                    VcdmClassification(
                        document = vcdm,
                        rawPayload = document,
                        securingMechanism = SECURING_MECHANISM,
                        credentialFormat = CredentialFormat.VC_COSE,
                        protectedHeader = header,
                    ),
                algorithm = algorithm,
                kid = kid,
                x5c = x5c,
            ),
        )
    }

    /** The VCDM 2.0 credential document of a stored `vc+cose` wire value, without verifying its signature. */
    fun documentOf(value: String, codec: CoseSign1CborCodec): JsonObject? = decodeWireValue(value, codec).getOrNull()?.document

    /** The issuer identifier (`issuer` or `issuer.id`) of [credential]. */
    fun issuerOf(credential: VcCoseCredential): String? =
        when (val issuer = credential.document["issuer"]) {
            is JsonPrimitive -> issuer.takeIf { it.isString }?.content
            is JsonObject -> (issuer["id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            else -> null
        }?.takeIf { it.isNotBlank() }

    /**
     * Verifies the COSE_Sign1 signature of [credential] with [publicKey], a public JWK the caller took
     * from its own trust source (an admitted JWKS, a resolved DID verification method or a validated
     * certificate chain), never from the credential itself. The algorithm must fit the key.
     */
    suspend fun verifySignature(
        credential: VcCoseCredential,
        publicKey: Jwk,
        coseCryptoService: CoseCryptoService,
    ): IdkResult<Unit, IdkError> {
        if (publicKey.d != null) return invalid("vc+cose verification requires public key material")
        val keyInfo = KeyInfo(key = publicKey, kid = credential.kid, keyVisibility = KeyVisibility.PUBLIC)
        val signatureAlgorithm =
            SignatureAlgorithm.tryFromCoseForKey(credential.algorithm, keyInfo)
                .getOrElse { return invalid("vc+cose alg is not supported: ${it.message.defaultMessage}") }
        val keyAlgorithm = publicKey.alg?.value
        if (keyAlgorithm != null && signatureAlgorithm.jose?.value != null && keyAlgorithm != signatureAlgorithm.jose?.value) {
            return invalid("vc+cose alg does not match the issuer key algorithm")
        }
        val result =
            try {
                coseCryptoService.verify1(
                    input = credential.coseSign1,
                    keyInfo = keyInfo.copy(signatureAlgorithm = signatureAlgorithm),
                    requireX5Chain = false,
                )
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (expected: Exception) {
                return invalid("vc+cose signature verification failed: ${expected.message ?: "unexpected verifier error"}")
            }
        if (result.error || result.critical) return invalid("vc+cose signature is invalid${result.message?.let { ": $it" } ?: ""}")
        return Ok(Unit)
    }

    private fun invalid(message: String): IdkResult<Nothing, IdkError> =
        Err(IdkError.fromString(code = "invalid_vc_cose_credential", message = message))
}
