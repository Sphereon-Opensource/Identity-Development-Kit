/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.mdoc.data.device

import com.sphereon.cbor.Cbor
import com.sphereon.cbor.CborArray
import com.sphereon.cbor.CborEncodedItem
import com.sphereon.cbor.CborItem
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.cose.CoseKey
import com.sphereon.crypto.core.cose.CoseKeyCborCodec
import com.sphereon.crypto.core.cose.CoseKeyCborCodecImpl
import com.sphereon.crypto.core.hpke.HpkeProvider
import com.sphereon.crypto.core.hpke.HpkeSuite
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.cborToJwk
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.mdoc.SessionTranscriptCborCodec
import com.sphereon.mdoc.SessionTranscriptCborCodecImpl
import com.sphereon.mdoc.transfer.reader.SessionTranscript
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.coroutines.CancellationException

/**
 * RFC 9180 HPKE Base-mode provider for ISO/IEC 18013-5 / TS 18013-7 document-response encryption.
 *
 * Defaults strictly to the mandatory ballot-resolution profile: DHKEM(P-256, HKDF-SHA256),
 * HKDF-SHA256, and AES-128-GCM. When [allowPqSuites] is explicitly enabled by callers (for
 * post-quantum / hybrid Annex C profiles), an AKP recipient key resolves deterministically to
 * its corresponding `draft-ietf-hpke-pq-05` suite (`MLKEM768-P256`, `MLKEM1024-P384`,
 * `MLKEM768-X25519`, `ML-KEM-768`, or `ML-KEM-1024`); classical keys always remain pinned to
 * the P-256 baseline and mismatched curves are rejected.
 */
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<DocumentResponseEncryptionProvider>())
class HpkeDocumentResponseEncryptionProvider private constructor(
    private val plaintextCodec: EncryptedDocumentsPlaintextCborCodec,
    private val sessionTranscriptCodec: SessionTranscriptCborCodec,
    private val coseKeyCodec: CoseKeyCborCodec,
    private val hpkeProvider: HpkeProvider,
    private val allowPqSuites: Boolean,
) : DocumentResponseEncryptionProvider {
    @Inject
    constructor(
        plaintextCodec: EncryptedDocumentsPlaintextCborCodec = EncryptedDocumentsPlaintextCborCodecImpl(),
        sessionTranscriptCodec: SessionTranscriptCborCodec = SessionTranscriptCborCodecImpl(),
        coseKeyCodec: CoseKeyCborCodec = CoseKeyCborCodecImpl(),
        hpkeProvider: HpkeProvider,
    ) : this(
        plaintextCodec = plaintextCodec,
        sessionTranscriptCodec = sessionTranscriptCodec,
        coseKeyCodec = coseKeyCodec,
        hpkeProvider = hpkeProvider,
        allowPqSuites = false,
    )

    companion object {
        /** Creates an instance that explicitly opts into `draft-ietf-hpke-pq-05` suites for AKP recipient keys. */
        fun withPqSuitesEnabled(
            hpkeProvider: HpkeProvider,
            plaintextCodec: EncryptedDocumentsPlaintextCborCodec = EncryptedDocumentsPlaintextCborCodecImpl(),
            sessionTranscriptCodec: SessionTranscriptCborCodec = SessionTranscriptCborCodecImpl(),
            coseKeyCodec: CoseKeyCborCodec = CoseKeyCborCodecImpl(),
        ): HpkeDocumentResponseEncryptionProvider =
            HpkeDocumentResponseEncryptionProvider(
                plaintextCodec = plaintextCodec,
                sessionTranscriptCodec = sessionTranscriptCodec,
                coseKeyCodec = coseKeyCodec,
                hpkeProvider = hpkeProvider,
                allowPqSuites = true,
            )
    }
    private fun resolveSuite(recipientPublicKey: CoseKey): HpkeSuite {
        if (!allowPqSuites) {
            return HpkeSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM
        }
        val jwk = runCatching { recipientPublicKey.cborToJwk() }.getOrNull()
        if (jwk?.kty == JwaKeyType.AKP) {
            val pubLen = jwk.pub?.let { pubStr -> runCatching { pubStr.decodeFrom(Encoding.BASE64URL).size }.getOrNull() }
            return when (pubLen?.let { KemAlgorithm.fromPublicKeyBytes(it) }) {
                KemAlgorithm.MLKEM768_P256 -> HpkeSuite.MLKEM768_P256_HKDF_SHA256_AES_128_GCM
                KemAlgorithm.MLKEM1024_P384 -> HpkeSuite.MLKEM1024_P384_HKDF_SHA384_AES_256_GCM
                KemAlgorithm.MLKEM768_X25519 -> HpkeSuite.MLKEM768_X25519_HKDF_SHA256_CHACHA20_POLY1305
                KemAlgorithm.ML_KEM_768 -> HpkeSuite.ML_KEM_768_HKDF_SHA256_AES_256_GCM
                KemAlgorithm.ML_KEM_1024 -> HpkeSuite.ML_KEM_1024_HKDF_SHA384_AES_256_GCM
                else -> HpkeSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM
            }
        }
        return HpkeSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM
    }

    override fun supports(parameters: EncryptionParameters): Boolean =
        hpkeProvider.supports(resolveSuite(parameters.recipientPublicKey), parameters.recipientPublicKey)

    override suspend fun encrypt(
        plaintext: EncryptedDocumentsPlaintext,
        parameters: EncryptionParameters,
        sessionTranscript: SessionTranscript,
        docRequestID: UInt,
    ): IdkResult<EncryptedDocuments, IdkError> =
        try {
            require(!plaintext.documents.isNullOrEmpty() || !plaintext.zkDocuments.isNullOrEmpty()) {
                "EncryptedDocumentsPlaintext must contain at least one document"
            }
            val plainBytes = plaintextCodec.encode(plaintext).getOrThrow()
            hpkeProvider.seal(
                plaintext = plainBytes,
                recipientPublicKey = parameters.recipientPublicKey,
                suite = resolveSuite(parameters.recipientPublicKey),
                info = sessionTranscriptBytes(sessionTranscript, parameters),
            ).map { encrypted ->
                EncryptedDocuments(enc = encrypted.enc, cipherText = encrypted.cipherText, docRequestID = docRequestID)
            }
        } catch (e: IllegalArgumentException) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Failed to encrypt mdoc response: ${e.message}", throwable = e))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            Err(IdkError.UNKNOWN_ERROR(message = "Failed to encrypt mdoc response: ${e.message}", exception = e))
        }

    override suspend fun decrypt(
        encrypted: EncryptedDocuments,
        recipientPrivateKey: CoseKey,
        sessionTranscript: SessionTranscript,
        parameters: EncryptionParameters,
    ): IdkResult<EncryptedDocumentsPlaintext, IdkError> =
        try {
            hpkeProvider.open(
                ciphertext = com.sphereon.crypto.core.hpke.HpkeCiphertext(
                    enc = encrypted.enc,
                    cipherText = encrypted.cipherText,
                ),
                recipientPrivateKey = recipientPrivateKey,
                suite = resolveSuite(parameters.recipientPublicKey),
                info = sessionTranscriptBytes(sessionTranscript, parameters),
                recipientPublicKey = parameters.recipientPublicKey,
            ).map { plaintextCodec.decode(it).getOrThrow() }
        } catch (e: IllegalArgumentException) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Failed to decrypt mdoc response: ${e.message}", throwable = e))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            Err(IdkError.UNKNOWN_ERROR(message = "Failed to decrypt mdoc response: ${e.message}", exception = e))
        }

    /**
     * 12.6.4 replaces the reader-key/null slot with EncryptionParametersBytes for this
     * mechanism.  Build that replacement from the already encoded transcript so the device
     * engagement and handover retain their exact wire representation.
     */
    private fun sessionTranscriptBytes(value: SessionTranscript, parameters: EncryptionParameters): ByteArray {
        val encoded = sessionTranscriptCodec.encode(value).getOrThrow()
        val structure = Cbor.tryDecode(encoded).getOrThrow() as? CborArray<*>
            ?: error("SessionTranscript must be a CBOR array")
        require(structure.value.size == 3) { "SessionTranscript must contain three elements" }
        val encryptionParametersBytes =
            CborEncodedItem(
                Cbor.encode(encodeEncryptionParameters(parameters, coseKeyCodec)),
                parameters,
            )
        @Suppress("UNCHECKED_CAST")
        return Cbor.encode(
            CborArray(
                mutableListOf(
                    structure.value[0] as CborItem<*>,
                    encryptionParametersBytes,
                    structure.value[2] as CborItem<*>,
                ),
            ),
        )
    }

}
