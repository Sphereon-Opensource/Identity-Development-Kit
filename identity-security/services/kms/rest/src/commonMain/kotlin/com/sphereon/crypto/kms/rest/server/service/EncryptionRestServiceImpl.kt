/*
 * Copyright (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.service

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64
import com.sphereon.crypto.core.kms.ContentEncryptionAlgorithm
import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKdf
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.KeyAgreementAlgorithm
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.KeyWrapAlgorithm
import com.sphereon.crypto.core.kms.command.GenerateKemKeyArgs
import com.sphereon.crypto.core.kms.command.GenerateKemKeyCommand
import com.sphereon.crypto.core.kms.command.HpkeOpenArgs
import com.sphereon.crypto.core.kms.command.HpkeOpenCommand
import com.sphereon.crypto.core.kms.command.HpkeSealArgs
import com.sphereon.crypto.core.kms.command.HpkeSealCommand
import com.sphereon.crypto.core.kms.command.KemDecapsulateArgs
import com.sphereon.crypto.core.kms.command.KemDecapsulateCommand
import com.sphereon.crypto.core.kms.command.KemEncapsulateArgs
import com.sphereon.crypto.core.kms.command.KemEncapsulateCommand
import com.sphereon.crypto.kms.rest.api.generated.infrastructure.Base64ByteArray
import com.sphereon.crypto.kms.rest.api.generated.models.DecryptRequest
import com.sphereon.crypto.kms.rest.api.generated.models.DecryptResponse
import com.sphereon.crypto.kms.rest.api.generated.models.EncryptRequest
import com.sphereon.crypto.kms.rest.api.generated.models.EncryptResponse
import com.sphereon.crypto.kms.rest.api.generated.models.KeyAgreementRequest
import com.sphereon.crypto.kms.rest.api.generated.models.KeyAgreementResponse
import com.sphereon.crypto.kms.rest.api.generated.models.UnwrapKeyRequest
import com.sphereon.crypto.kms.rest.api.generated.models.UnwrapKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.WrapKeyRequest
import com.sphereon.crypto.kms.rest.api.generated.models.WrapKeyResponse
import com.sphereon.crypto.kms.rest.api.mapper.toSdk
import com.sphereon.crypto.kms.rest.server.adapter.GenerateKemKeyRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.GenerateKemKeyRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.HpkeOpenRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.HpkeOpenRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.HpkeSealRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.HpkeSealRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.KemDecapsulateRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.KemDecapsulateRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.KemEncapsulateRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.KemEncapsulateRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.KmsRestErrorException
import com.sphereon.crypto.kms.rest.server.adapter.httpStatusForIdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<EncryptionRestService>())
@OptIn(ExperimentalObjCName::class)
@ObjCName("EncryptionRestServiceImpl", exact = true)
class EncryptionRestServiceImpl(
    private val kms: KeyManagerService,
    private val generateKemKeyCommand: GenerateKemKeyCommand,
    private val kemEncapsulateCommand: KemEncapsulateCommand,
    private val kemDecapsulateCommand: KemDecapsulateCommand,
    private val hpkeSealCommand: HpkeSealCommand,
    private val hpkeOpenCommand: HpkeOpenCommand,
) : EncryptionRestService {
    override suspend fun encrypt(request: EncryptRequest): EncryptResponse {
        val result =
            kms.encryptResult(
                keyInfo = request.keyInfo.toSdk(),
                plaintext = request.plaintext.value,
                algorithm = ContentEncryptionAlgorithm.valueOf(request.algorithm.name),
                additionalAuthenticatedData = request.additionalAuthenticatedData?.value,
            )
        val encrypted = result.getOrElse { throw IllegalArgumentException(it.message.defaultMessage ?: "Encryption failed") }
        return EncryptResponse(
            ciphertext = Base64ByteArray(encrypted.ciphertext),
            iv = Base64ByteArray(encrypted.iv),
            authTag = Base64ByteArray(encrypted.authTag),
        )
    }

    override suspend fun decrypt(request: DecryptRequest): DecryptResponse {
        val result =
            kms.decryptResult(
                keyInfo = request.keyInfo.toSdk(),
                ciphertext = request.ciphertext.value,
                algorithm = ContentEncryptionAlgorithm.valueOf(request.algorithm.name),
                iv = request.iv.value,
                authTag = request.authTag.value,
                additionalAuthenticatedData = request.additionalAuthenticatedData?.value,
            )
        val decrypted = result.getOrElse { throw IllegalArgumentException(it.message.defaultMessage ?: "Decryption failed") }
        return DecryptResponse(plaintext = Base64ByteArray(decrypted.plaintext))
    }

    override suspend fun wrapKey(request: WrapKeyRequest): WrapKeyResponse {
        val result =
            kms.wrapKeyResult(
                wrappingKeyInfo = request.wrappingKeyInfo.toSdk(),
                keyToWrap = request.keyToWrap.value,
                algorithm = KeyWrapAlgorithm.valueOf(request.algorithm.name),
            )
        val wrapped = result.getOrElse { throw IllegalArgumentException(it.message.defaultMessage ?: "Key wrap failed") }
        return WrapKeyResponse(wrappedKey = Base64ByteArray(wrapped.wrappedKey))
    }

    override suspend fun unwrapKey(request: UnwrapKeyRequest): UnwrapKeyResponse {
        val result =
            kms.unwrapKeyResult(
                unwrappingKeyInfo = request.unwrappingKeyInfo.toSdk(),
                wrappedKey = request.wrappedKey.value,
                algorithm = KeyWrapAlgorithm.valueOf(request.algorithm.name),
            )
        val unwrapped = result.getOrElse { throw IllegalArgumentException(it.message.defaultMessage ?: "Key unwrap failed") }
        return UnwrapKeyResponse(unwrappedKey = Base64ByteArray(unwrapped.unwrappedKey))
    }

    override suspend fun performKeyAgreement(request: KeyAgreementRequest): KeyAgreementResponse {
        val result =
            kms.performKeyAgreementResult(
                privateKeyInfo = request.privateKeyInfo.toSdk(),
                publicKeyInfo = request.publicKeyInfo.toSdk(),
                algorithm = KeyAgreementAlgorithm.valueOf(request.algorithm.name),
                keyDataLen = request.keyDataLen,
            )
        val agreed = result.getOrElse { throw IllegalArgumentException(it.message.defaultMessage ?: "Key agreement failed") }
        return KeyAgreementResponse(sharedSecret = Base64ByteArray(agreed.sharedSecret))
    }

    override suspend fun generateKemKey(request: GenerateKemKeyRestRequest): GenerateKemKeyRestResponse {
        val kemAlg = parseKemAlgorithm(request.algorithm)
        val result =
            generateKemKeyCommand.execute(
                GenerateKemKeyArgs(
                    algorithm = kemAlg,
                    providerId = request.providerId,
                    alias = request.alias,
                ),
            )
        val generated =
            result.getOrElse {
                throw KmsRestErrorException(httpStatusForIdkError(it), it.code, it.message.defaultMessage ?: "KEM key generation failed")
            }
        val pair = generated.managedKeyPair
        val pubB64 =
            pair.jose.publicJwk.pub?.let { pubUrl ->
                pubUrl.decodeFrom(Encoding.BASE64URL).encodeToBase64()
            }
        return GenerateKemKeyRestResponse(
            alias = pair.alias,
            kid = pair.kid,
            providerId = pair.providerId,
            algorithm = kemAlg.identifier,
            publicKeyBase64 = pubB64,
        )
    }

    override suspend fun kemEncapsulate(request: KemEncapsulateRestRequest): KemEncapsulateRestResponse {
        val kemAlg = parseKemAlgorithm(request.algorithm)
        val result =
            kemEncapsulateCommand.execute(
                KemEncapsulateArgs(
                    publicKeyInfo = request.publicKeyInfo.toSdk(),
                    algorithm = kemAlg,
                    providerId = request.providerId,
                ),
            )
        val encap =
            result.getOrElse {
                throw KmsRestErrorException(httpStatusForIdkError(it), it.code, it.message.defaultMessage ?: "KEM encapsulation failed")
            }
        return KemEncapsulateRestResponse(
            ciphertext = Base64ByteArray(encap.ciphertext),
            sharedSecret = Base64ByteArray(encap.sharedSecret),
        )
    }

    override suspend fun kemDecapsulate(request: KemDecapsulateRestRequest): KemDecapsulateRestResponse {
        val kemAlg = parseKemAlgorithm(request.algorithm)
        require(request.privateKeyInfo.key == null) {
            "KEM decapsulation over HTTP requires a managed KMS key selector (alias or kid); inline key material is not accepted"
        }
        val result =
            kemDecapsulateCommand.execute(
                KemDecapsulateArgs(
                    privateKeyInfo = request.privateKeyInfo.toSdk(),
                    ciphertext = request.ciphertext.value,
                    algorithm = kemAlg,
                    providerId = request.providerId,
                ),
            )
        val decap =
            result.getOrElse {
                throw KmsRestErrorException(httpStatusForIdkError(it), it.code, it.message.defaultMessage ?: "KEM decapsulation failed")
            }
        return KemDecapsulateRestResponse(sharedSecret = Base64ByteArray(decap.sharedSecret))
    }

    override suspend fun hpkeSeal(request: HpkeSealRestRequest): HpkeSealRestResponse {
        val suite = parseHpkeSuite(request.kem, request.kdf, request.aead)
        val result =
            hpkeSealCommand.execute(
                HpkeSealArgs(
                    recipientKeyInfo = request.recipientKeyInfo.toSdk(),
                    plaintext = request.plaintext.value,
                    suite = suite,
                    info = request.info?.value ?: ByteArray(0),
                    aad = request.aad?.value ?: ByteArray(0),
                    providerId = request.providerId,
                ),
            )
        val sealed =
            result.getOrElse {
                throw KmsRestErrorException(httpStatusForIdkError(it), it.code, it.message.defaultMessage ?: "HPKE seal failed")
            }
        return HpkeSealRestResponse(
            encapsulatedKey = Base64ByteArray(sealed.encapsulatedKey),
            ciphertext = Base64ByteArray(sealed.ciphertext),
        )
    }

    override suspend fun hpkeOpen(request: HpkeOpenRestRequest): HpkeOpenRestResponse {
        val suite = parseHpkeSuite(request.kem, request.kdf, request.aead)
        require(request.recipientKeyInfo.key == null) {
            "HPKE open over HTTP requires a managed KMS key selector (alias or kid); inline private key material is not accepted"
        }
        val result =
            hpkeOpenCommand.execute(
                HpkeOpenArgs(
                    recipientKeyInfo = request.recipientKeyInfo.toSdk(),
                    encapsulatedKey = request.encapsulatedKey.value,
                    ciphertext = request.ciphertext.value,
                    suite = suite,
                    info = request.info?.value ?: ByteArray(0),
                    aad = request.aad?.value ?: ByteArray(0),
                    providerId = request.providerId,
                ),
            )
        val opened =
            result.getOrElse {
                throw KmsRestErrorException(httpStatusForIdkError(it), it.code, it.message.defaultMessage ?: "HPKE open failed")
            }
        return HpkeOpenRestResponse(plaintext = Base64ByteArray(opened.plaintext))
    }

    private fun parseKemAlgorithm(raw: String): KemAlgorithm =
        KemAlgorithm.fromIdentifier(raw.trim())
            ?: throw IllegalArgumentException("Unsupported KEM algorithm: '$raw'")

    private fun parseHpkeSuite(
        kemRaw: String,
        kdfRaw: String,
        aeadRaw: String,
    ): HpkeCipherSuite {
        val kem =
            HpkeKem.entries.firstOrNull {
                it.identifier.equals(kemRaw.trim(), ignoreCase = true) ||
                    it.name.equals(kemRaw.trim(), ignoreCase = true) ||
                    it.kemAlgorithm?.identifier.equals(kemRaw.trim(), ignoreCase = true)
            } ?: throw IllegalArgumentException("Unsupported HPKE KEM: '$kemRaw'")
        val kdf =
            HpkeKdf.fromIdentifier(kdfRaw.trim())
                ?: throw IllegalArgumentException("Unsupported HPKE KDF: '$kdfRaw'")
        val aead =
            HpkeAead.fromIdentifier(aeadRaw.trim())
                ?: throw IllegalArgumentException("Unsupported HPKE AEAD: '$aeadRaw'")
        return HpkeCipherSuite(hpkeKem = kem, kdf = kdf, aead = aead)
    }

    @ContributesTo(SessionScope::class)
    interface Graph {
        val encryptionRestService: EncryptionRestService
    }
}
