/*
 * Copyright (c) 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */

package com.sphereon.crypto.dataintegrity.resolution

import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.sign.SimpleSignatureService
import com.sphereon.crypto.jose.jws.command.hasResolvedPublicJwkVerificationMaterial
import com.sphereon.crypto.jose.jws.command.verifyResolvedPublicJwkSignature

/**
 * Verifies a cryptosuite signature over [input] with the key this resolution resolved.
 *
 * External public material (see [VerificationMethodResolution.externalPublicMaterial]) is verified in process, after the
 * same algorithm and key compatibility check the JWS verifier applies for [joseAlgorithm]. It never needs the
 * managed-key KMS signature command, which would otherwise answer as an oracle for any key the caller can name. A
 * managed key, or a resolution that does not state external material, keeps [signatureService] and its authorization.
 *
 * The caller has already checked the reference, controller, proof purpose and cryptosuite key requirements.
 */
suspend fun VerificationMethodResolution.isValidSignature(
    signatureService: SimpleSignatureService,
    kid: String,
    joseAlgorithm: String,
    input: ByteArray,
    signature: ByteArray,
): Boolean {
    val keyInfo = KeyInfo<KeyType>(key = key, kid = kid)
    return if (externalPublicMaterial && keyInfo.hasResolvedPublicJwkVerificationMaterial()) {
        verifyResolvedPublicJwkSignature(keyInfo = keyInfo, headerAlg = joseAlgorithm, input = input, signature = signature)
    } else {
        signatureService.isValidRawSignature(keyInfo, input, signature)
    }
}
