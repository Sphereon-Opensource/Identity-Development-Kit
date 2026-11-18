/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.x509.Certificate

/** Serialization of a registration certificate, TS 119 475 GEN-5.2.1-01. */
enum class WrpRegistrationCertificateFormat {
    /** Compact JWS with `typ` `rc-wrp+jwt` and `x5c`. */
    JWT,

    /** COSE_Sign1 CWT with `typ` `rc-wrp+cwt` and `x5chain`. */
    CWT,
}

/**
 * A serialized registration certificate: the compact JWT as UTF-8 bytes, or the COSE_Sign1 bytes of a CWT.
 * [toInfoData] gives the base64url `data` of a `verifier_info` / `issuer_info` element (TS 119 472-2
 * OIDFVP-HAIP-COMMON-REQ-RO-16) and the bytes of the mdoc `euWrprc` member are [value].
 */
class WrpSerializedRegistrationCertificate(
    val format: WrpRegistrationCertificateFormat,
    val value: ByteArray,
) {
    /** The compact JWT, or null for a CWT. */
    val compactJwt: String? get() = if (format == WrpRegistrationCertificateFormat.JWT) value.decodeToString() else null

    override fun equals(other: Any?): Boolean =
        other is WrpSerializedRegistrationCertificate && format == other.format && value.contentEquals(other.value)

    override fun hashCode(): Int = 31 * format.hashCode() + value.contentHashCode()

    override fun toString(): String = "WrpSerializedRegistrationCertificate(format=$format, bytes=${value.size})"

    companion object {
        fun jwt(compact: String): WrpSerializedRegistrationCertificate =
            WrpSerializedRegistrationCertificate(WrpRegistrationCertificateFormat.JWT, compact.trim().encodeToByteArray())

        fun cwt(coseSign1: ByteArray): WrpSerializedRegistrationCertificate = WrpSerializedRegistrationCertificate(WrpRegistrationCertificateFormat.CWT, coseSign1)
    }
}

/** The bytes to sign for a registration certificate and the material needed to assemble the result. */
class WrpRegistrationCertificateSigningInput(
    val format: WrpRegistrationCertificateFormat,
    val header: WrpRegistrationCertificateHeader,
    val payload: WrpRegistrationCertificate,
    /** JWS signing input (`b64(header).b64(payload)`) or the COSE `Sig_structure` bytes. */
    val toBeSigned: ByteArray,
    /** Encoded protected header (JSON for JWT, CBOR map for CWT). */
    val protectedHeaderBytes: ByteArray,
    /** Encoded payload (JSON for JWT, CBOR claims map for CWT). */
    val payloadBytes: ByteArray,
)

/** A decoded, not yet verified registration certificate. */
class WrpDecodedRegistrationCertificate(
    val format: WrpRegistrationCertificateFormat,
    val header: WrpRegistrationCertificateHeader,
    val payload: WrpRegistrationCertificate,
    /** Certificates from `x5c` / `x5chain`, leaf first. Empty when the header has none. */
    val chain: List<Certificate>,
    /** Exact bytes the signature covers. */
    val signedBytes: ByteArray,
    /** Raw signature (`r||s` for ECDSA). */
    val signature: ByteArray,
    val serialized: WrpSerializedRegistrationCertificate,
)

/**
 * Encodes and decodes registration certificates as compact JWS (`rc-wrp+jwt`, `x5c`) and as COSE_Sign1 CWT
 * (`rc-wrp+cwt`, `x5chain`, RFC 9052 / RFC 9360). Signing itself is done by [WrpRegistrationCertificateSigner].
 *
 * CWT claims: `sub` (2), `exp` (4), `iat` (6) and `status` (65535) use their registered CWT keys; every other claim uses
 * its JSON name as a text key. Decoding accepts either key form.
 */
interface WrpRegistrationCertificateCodec {
    /** Builds the signing input with `typ`, `alg` and the full certificate chain (leaf first) in the header. */
    fun prepare(
        payload: WrpRegistrationCertificate,
        alg: String,
        chain: List<Certificate>,
        format: WrpRegistrationCertificateFormat,
    ): IdkResult<WrpRegistrationCertificateSigningInput, IdkError>

    /** Assembles the token from [input] and a raw signature over [WrpRegistrationCertificateSigningInput.toBeSigned]. */
    fun assemble(
        input: WrpRegistrationCertificateSigningInput,
        signature: ByteArray,
    ): IdkResult<WrpSerializedRegistrationCertificate, IdkError>

    /** Decodes a serialized registration certificate without verifying it. */
    fun decode(serialized: WrpSerializedRegistrationCertificate): IdkResult<WrpDecodedRegistrationCertificate, IdkError>

    /**
     * Reads the `data` member of a `verifier_info` / `issuer_info` `registration_cert` element: base64url of the
     * serialization. A compact JWT given directly is accepted as well.
     */
    fun fromInfoData(data: String): IdkResult<WrpSerializedRegistrationCertificate, IdkError>

    /** The `data` member for a `registration_cert` element: base64url of the serialized certificate. */
    fun toInfoData(serialized: WrpSerializedRegistrationCertificate): String

    /** Reads the mdoc `euWrprc` byte string (TS 119 472-2 ISO/IEC 18013-REQ-08): a CWT, or JWT bytes. */
    fun fromMdocRequestInfo(bytes: ByteArray): IdkResult<WrpSerializedRegistrationCertificate, IdkError>
}
