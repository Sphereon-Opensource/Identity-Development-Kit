/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.command.CreateRawSignatureArgs
import com.sphereon.crypto.core.kms.command.CreateRawSignatureCommand
import com.sphereon.crypto.core.kms.command.SignatureEncoding
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateSigner
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpSigningKeyReference
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding

/**
 * Signs registration certificates with a KMS key (TS 119 475 GEN-5.2.1-03). The algorithm follows the key (ES256 for
 * P-256, ES384, ES512, PS256 for RSA); the leaf of the chain must hold the signing key's public key. The signature
 * goes through the signature command, so it is made by the KMS that holds the key, also when that KMS runs in
 * another process.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpRegistrationCertificateSigner>())
class KmsWrpRegistrationCertificateSigner(
    private val kms: KeyManagerService,
    private val createRawSignature: CreateRawSignatureCommand,
    private val codec: WrpRegistrationCertificateCodec,
) : WrpRegistrationCertificateSigner {
    override suspend fun sign(
        payload: WrpRegistrationCertificate,
        keyRef: WrpSigningKeyReference,
        chain: List<Certificate>,
        format: WrpRegistrationCertificateFormat,
    ): IdkResult<WrpSerializedRegistrationCertificate, IdkError> {
        if (chain.isEmpty()) return Err(error("wrprc_chain_missing", "The signer certificate chain is required (x5c / x5chain)"))
        val lookup = KeyInfo<KeyType>(alias = keyRef.alias, providerId = keyRef.providerId, kid = keyRef.kid)
        val managed =
            kms.getKeyResult(lookup).getOrElse { return Err(it) }.key
                ?: return Err(error("wrprc_signing_key_missing", "No KMS key for alias '${keyRef.alias}'", ErrorCategory.NOT_FOUND))
        val publicJwk =
            try {
                CoseJoseKeyMappingService.toJoseJwk(managed.key)
            } catch (e: Exception) {
                return Err(error("wrprc_signing_key_unsupported", "The signing key has no JWK form: ${e.message}"))
            }
        val alg = WrpSignatures.algorithmFor(publicJwk) ?: return Err(error("wrprc_alg_unsupported", "Unsupported signing key type ${publicJwk.kty}"))
        val signatureAlgorithm = WrpSignatures.signatureAlgorithm(alg) ?: return Err(error("wrprc_alg_unsupported", "Unsupported algorithm $alg"))

        // The leaf certificate must certify exactly the signing key, or verifiers cannot check the signature.
        val leafMatches =
            try {
                generateJwkThumbprint(chain.first().getPublicKeyJwk()) == generateJwkThumbprint(publicJwk)
            } catch (_: Exception) {
                false
            }
        if (!leafMatches) return Err(error("wrprc_chain_key_mismatch", "The leaf certificate does not hold the signing key '${keyRef.alias}'"))

        val input = codec.prepare(payload, alg, chain, format).getOrElse { return Err(it) }
        val signingKey =
            KeyInfo<KeyType>(
                alias = managed.alias ?: keyRef.alias,
                providerId = managed.providerId ?: keyRef.providerId,
                kid = managed.kid ?: keyRef.kid,
                signatureAlgorithm = signatureAlgorithm,
            )
        val signed =
            createRawSignature.execute(CreateRawSignatureArgs(keyInfo = signingKey, input = input.toBeSigned, requireX5Chain = false))
                .getOrElse { return Err(it) }
        val signature =
            if (alg.startsWith("ES") && (signed.signatureEncoding == SignatureEncoding.DER || signed.signature.size != 2 * WrpSignatures.coordinateSize(alg))) {
                try {
                    WrpSignatures.derToRaw(signed.signature, WrpSignatures.coordinateSize(alg))
                } catch (e: Exception) {
                    return Err(error("wrprc_signature_encoding", "Unexpected ECDSA signature encoding: ${e.message}"))
                }
            } else {
                signed.signature
            }
        return codec.assemble(input, signature)
    }

    private fun error(
        code: String,
        message: String,
        category: ErrorCategory = ErrorCategory.VALIDATION,
    ): IdkError = IdkError.fromString(code = code, message = message, category = category)
}
