/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.crypto.kms.rest.api.generated.infrastructure.Base64ByteArray
import com.sphereon.crypto.kms.rest.api.generated.models.KeyInfo
import kotlinx.serialization.Serializable

@Serializable
data class GenerateKemKeyRestRequest(
    val algorithm: String,
    val providerId: String? = null,
    val alias: String? = null,
)

@Serializable
data class GenerateKemKeyRestResponse(
    val alias: String,
    val kid: String? = null,
    val providerId: String,
    val algorithm: String,
    val publicKeyBase64: String? = null,
)

@Serializable
data class KemEncapsulateRestRequest(
    val publicKeyInfo: KeyInfo,
    val algorithm: String,
    val providerId: String? = null,
)

@Serializable
data class KemEncapsulateRestResponse(
    val ciphertext: Base64ByteArray,
    val sharedSecret: Base64ByteArray,
)

@Serializable
data class KemDecapsulateRestRequest(
    val privateKeyInfo: KeyInfo,
    val ciphertext: Base64ByteArray,
    val algorithm: String,
    val providerId: String? = null,
)

@Serializable
data class KemDecapsulateRestResponse(
    val sharedSecret: Base64ByteArray,
)

@Serializable
data class HpkeSealRestRequest(
    val recipientKeyInfo: KeyInfo,
    val kem: String,
    val kdf: String = "HKDF-SHA256",
    val aead: String = "AES-256-GCM",
    val plaintext: Base64ByteArray,
    val info: Base64ByteArray? = null,
    val aad: Base64ByteArray? = null,
    val providerId: String? = null,
)

@Serializable
data class HpkeSealRestResponse(
    val encapsulatedKey: Base64ByteArray,
    val ciphertext: Base64ByteArray,
)

@Serializable
data class HpkeOpenRestRequest(
    val recipientKeyInfo: KeyInfo,
    val kem: String,
    val kdf: String = "HKDF-SHA256",
    val aead: String = "AES-256-GCM",
    val encapsulatedKey: Base64ByteArray,
    val ciphertext: Base64ByteArray,
    val info: Base64ByteArray? = null,
    val aad: Base64ByteArray? = null,
    val providerId: String? = null,
)

@Serializable
data class HpkeOpenRestResponse(
    val plaintext: Base64ByteArray,
)

@Serializable
data class CompositeGenerateKeyPairRestRequest(
    val algorithm: String,
    val providerId: String? = null,
    val alias: String? = null,
)

@Serializable
data class CompositeGenerateKeyPairRestResponse(
    val alias: String,
    val kid: String,
    val providerId: String,
    val algorithm: String,
    val publicKey: Base64ByteArray,
)

@Serializable
data class CompositeSignRestRequest(
    val keyInfo: KeyInfo,
    val algorithm: String,
    val input: Base64ByteArray,
    val providerId: String? = null,
)

@Serializable
data class CompositeSignRestResponse(
    val algorithm: String,
    val signature: Base64ByteArray,
)

@Serializable
data class CompositeVerifyRestRequest(
    val algorithm: String,
    val publicKey: Base64ByteArray? = null,
    val keyInfo: KeyInfo? = null,
    val input: Base64ByteArray,
    val signature: Base64ByteArray,
    val providerId: String? = null,
)

@Serializable
data class CompositeVerifyRestResponse(
    val isValid: Boolean,
)

internal class KmsRestErrorException(
    val statusCode: Int,
    val errorCode: String,
    override val message: String,
) : RuntimeException(message)

internal fun httpStatusForIdkError(error: com.sphereon.core.api.error.IdkError): Int =
    when (error.code) {
        "CRYPTO_ALGORITHM_FORBIDDEN",
        "CRYPTO_VERIFICATION_ALGORITHM_NOT_ACCEPTED",
        "CRYPTO_KEY_SIZE_BELOW_MINIMUM",
        "FORBIDDEN",
        -> 403
        "UNAUTHORIZED" -> 401
        "NOT_FOUND", "KEY_NOT_FOUND" -> 404
        "UNSUPPORTED_OPERATION_ERROR", "UNSUPPORTED_OPERATION" -> 501
        "ILLEGAL_ARGUMENT", "ILLEGAL_ARGUMENT_ERROR", "CRYPTO_ALGORITHM_POLICY_INVALID" -> 400
        else -> 500
    }
