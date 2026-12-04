/*
 * Copyright (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package com.sphereon.crypto.core.kms.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.kms.ContentEncryptionAlgorithm
import com.sphereon.crypto.core.kms.KeyAgreementAlgorithm
import com.sphereon.crypto.core.kms.KeyWrapAlgorithm
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.jvm.JvmField
import kotlin.jvm.JvmOverloads
import kotlin.native.ObjCName
// ============================================================================
// Encrypt Command
// ============================================================================

/**
 * Arguments for encrypting plaintext using authenticated encryption (AEAD).
 *
 * @property keyInfo The key info containing the encryption key (typically a symmetric key)
 * @property plaintext The data to encrypt
 * @property algorithm The content encryption algorithm to use (e.g., A256GCM)
 * @property additionalAuthenticatedData Optional AAD that will be authenticated but not encrypted
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("EncryptArgs", exact = true)
@JsExportCompat
@Serializable
data class
EncryptArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val keyInfo: KeyInfoType<*>? = null,
        val plaintext: ByteArray = byteArrayOf(),
        val algorithm: ContentEncryptionAlgorithm = ContentEncryptionAlgorithm.A256GCM,
        val additionalAuthenticatedData: ByteArray? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as EncryptArgs

            if (keyInfo != other.keyInfo) {
                return false
            }
            if (!plaintext.contentEquals(other.plaintext)) {
                return false
            }
            if (algorithm != other.algorithm) {
                return false
            }
            if (additionalAuthenticatedData != null) {
                if (other.additionalAuthenticatedData == null) {
                    return false
                }
                if (!additionalAuthenticatedData.contentEquals(other.additionalAuthenticatedData)) {
                    return false
                }
            } else if (other.additionalAuthenticatedData != null) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = keyInfo?.hashCode() ?: 0
            result = 31 * result + plaintext.contentHashCode()
            result = 31 * result + algorithm.hashCode()
            result = 31 * result + (additionalAuthenticatedData?.contentHashCode() ?: 0)
            return result
        }
    }

/**
 * Result of an encryption operation.
 *
 * @property ciphertext The encrypted data
 * @property iv The initialization vector used for encryption
 * @property authTag The authentication tag for verifying data integrity
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("EncryptResult", exact = true)
@JsExportCompat
@Serializable
data class EncryptResult(
    val ciphertext: ByteArray,
    val iv: ByteArray,
    val authTag: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other == null || this::class != other::class) {
            return false
        }

        other as EncryptResult

        if (!ciphertext.contentEquals(other.ciphertext)) {
            return false
        }
        if (!iv.contentEquals(other.iv)) {
            return false
        }
        if (!authTag.contentEquals(other.authTag)) {
            return false
        }

        return true
    }

    override fun hashCode(): Int {
        var result = ciphertext.contentHashCode()
        result = 31 * result + iv.contentHashCode()
        result = 31 * result + authTag.contentHashCode()
        return result
    }
}

/**
 * Command interface for encrypting plaintext using authenticated encryption.
 *
 * This command wraps the KeyManagerService.encrypt operation,
 * providing uniform logging, auditing, authorization, and plugin capabilities.
 */
@JsExportCompat
interface EncryptCommand : ServiceCommand<EncryptArgs, EncryptResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.encryption.encrypt"
    }
}

// ============================================================================
// Decrypt Command
// ============================================================================

/**
 * Arguments for decrypting ciphertext encrypted with authenticated encryption.
 *
 * @property keyInfo The key info containing the decryption key
 * @property ciphertext The encrypted data
 * @property algorithm The content encryption algorithm used during encryption
 * @property iv The initialization vector used during encryption
 * @property authTag The authentication tag generated during encryption
 * @property additionalAuthenticatedData Optional AAD that was authenticated during encryption
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("DecryptArgs", exact = true)
@JsExportCompat
@Serializable
data class
DecryptArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val keyInfo: KeyInfoType<*>? = null,
        val ciphertext: ByteArray = byteArrayOf(),
        val algorithm: ContentEncryptionAlgorithm = ContentEncryptionAlgorithm.A256GCM,
        val iv: ByteArray = byteArrayOf(),
        val authTag: ByteArray = byteArrayOf(),
        val additionalAuthenticatedData: ByteArray? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as DecryptArgs

            if (keyInfo != other.keyInfo) {
                return false
            }
            if (!ciphertext.contentEquals(other.ciphertext)) {
                return false
            }
            if (algorithm != other.algorithm) {
                return false
            }
            if (!iv.contentEquals(other.iv)) {
                return false
            }
            if (!authTag.contentEquals(other.authTag)) {
                return false
            }
            if (additionalAuthenticatedData != null) {
                if (other.additionalAuthenticatedData == null) {
                    return false
                }
                if (!additionalAuthenticatedData.contentEquals(other.additionalAuthenticatedData)) {
                    return false
                }
            } else if (other.additionalAuthenticatedData != null) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = keyInfo?.hashCode() ?: 0
            result = 31 * result + ciphertext.contentHashCode()
            result = 31 * result + algorithm.hashCode()
            result = 31 * result + iv.contentHashCode()
            result = 31 * result + authTag.contentHashCode()
            result = 31 * result + (additionalAuthenticatedData?.contentHashCode() ?: 0)
            return result
        }
    }

/**
 * Result of a decryption operation.
 *
 * @property plaintext The decrypted data
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("DecryptResult", exact = true)
@JsExportCompat
@Serializable
data class DecryptResult(
    val plaintext: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other == null || this::class != other::class) {
            return false
        }

        other as DecryptResult

        return plaintext.contentEquals(other.plaintext)
    }

    override fun hashCode(): Int = plaintext.contentHashCode()
}

/**
 * Command interface for decrypting ciphertext.
 *
 * This command wraps the KeyManagerService.decrypt operation,
 * providing uniform logging, auditing, authorization, and plugin capabilities.
 */
@JsExportCompat
interface DecryptCommand : ServiceCommand<DecryptArgs, DecryptResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.encryption.decrypt"
    }
}

// ============================================================================
// WrapKey Command
// ============================================================================

/**
 * Arguments for wrapping (encrypting) a symmetric key.
 *
 * @property wrappingKeyInfo The key info containing the key-encryption key (KEK)
 * @property keyToWrap The raw bytes of the key to be wrapped (typically the CEK)
 * @property algorithm The key wrapping algorithm to use
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("WrapKeyArgs", exact = true)
@JsExportCompat
@Serializable
data class
WrapKeyArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val wrappingKeyInfo: KeyInfoType<*>? = null,
        val keyToWrap: ByteArray = byteArrayOf(),
        val algorithm: KeyWrapAlgorithm = KeyWrapAlgorithm.A256KW,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as WrapKeyArgs

            if (wrappingKeyInfo != other.wrappingKeyInfo) {
                return false
            }
            if (!keyToWrap.contentEquals(other.keyToWrap)) {
                return false
            }
            if (algorithm != other.algorithm) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = wrappingKeyInfo?.hashCode() ?: 0
            result = 31 * result + keyToWrap.contentHashCode()
            result = 31 * result + algorithm.hashCode()
            return result
        }
    }

/**
 * Result of a key wrapping operation.
 *
 * @property wrappedKey The wrapped key as a byte array
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("WrapKeyResult", exact = true)
@JsExportCompat
@Serializable
data class WrapKeyResult(
    val wrappedKey: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other == null || this::class != other::class) {
            return false
        }

        other as WrapKeyResult

        return wrappedKey.contentEquals(other.wrappedKey)
    }

    override fun hashCode(): Int = wrappedKey.contentHashCode()
}

/**
 * Command interface for wrapping a symmetric key.
 *
 * This command wraps the KeyManagerService.wrapKey operation,
 * providing uniform logging, auditing, authorization, and plugin capabilities.
 */
@JsExportCompat
interface WrapKeyCommand : ServiceCommand<WrapKeyArgs, WrapKeyResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.encryption.wrap"
    }
}

// ============================================================================
// UnwrapKey Command
// ============================================================================

/**
 * Arguments for unwrapping (decrypting) a wrapped symmetric key.
 *
 * @property unwrappingKeyInfo The key info containing the key-decryption key
 * @property wrappedKey The wrapped key bytes (encrypted key material)
 * @property algorithm The key wrapping algorithm that was used
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("UnwrapKeyArgs", exact = true)
@JsExportCompat
@Serializable
data class
UnwrapKeyArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val unwrappingKeyInfo: KeyInfoType<*>? = null,
        val wrappedKey: ByteArray = byteArrayOf(),
        val algorithm: KeyWrapAlgorithm = KeyWrapAlgorithm.A256KW,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as UnwrapKeyArgs

            if (unwrappingKeyInfo != other.unwrappingKeyInfo) {
                return false
            }
            if (!wrappedKey.contentEquals(other.wrappedKey)) {
                return false
            }
            if (algorithm != other.algorithm) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = unwrappingKeyInfo?.hashCode() ?: 0
            result = 31 * result + wrappedKey.contentHashCode()
            result = 31 * result + algorithm.hashCode()
            return result
        }
    }

/**
 * Result of a key unwrapping operation.
 *
 * @property unwrappedKey The unwrapped key as a byte array
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("UnwrapKeyResult", exact = true)
@JsExportCompat
@Serializable
data class UnwrapKeyResult(
    val unwrappedKey: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other == null || this::class != other::class) {
            return false
        }

        other as UnwrapKeyResult

        return unwrappedKey.contentEquals(other.unwrappedKey)
    }

    override fun hashCode(): Int = unwrappedKey.contentHashCode()
}

/**
 * Command interface for unwrapping a symmetric key.
 *
 * This command wraps the KeyManagerService.unwrapKey operation,
 * providing uniform logging, auditing, authorization, and plugin capabilities.
 */
@JsExportCompat
interface UnwrapKeyCommand : ServiceCommand<UnwrapKeyArgs, UnwrapKeyResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.encryption.unwrap"
    }
}

// ============================================================================
// PerformKeyAgreement Command
// ============================================================================

/**
 * Arguments for performing ECDH key agreement.
 *
 * @property privateKeyInfo The local party's private key info
 * @property publicKeyInfo The remote party's public key info (ephemeral key in JWE)
 * @property algorithm The key agreement algorithm (ECDH-ES variants)
 * @property keyDataLen The desired length of derived key material in bits (required for some algorithms)
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("PerformKeyAgreementArgs", exact = true)
@JsExportCompat
@Serializable
data class
PerformKeyAgreementArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val privateKeyInfo: KeyInfoType<*>? = null,
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val publicKeyInfo: KeyInfoType<*>? = null,
        val algorithm: KeyAgreementAlgorithm = KeyAgreementAlgorithm.ECDH_ES,
        val keyDataLen: Int? = null,
    )

/**
 * Result of a key agreement operation.
 *
 * @property sharedSecret The derived shared secret
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("PerformKeyAgreementResult", exact = true)
@JsExportCompat
@Serializable
data class PerformKeyAgreementResult(
    val sharedSecret: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other == null || this::class != other::class) {
            return false
        }

        other as PerformKeyAgreementResult

        return sharedSecret.contentEquals(other.sharedSecret)
    }

    override fun hashCode(): Int = sharedSecret.contentHashCode()
}

/**
 * Command interface for performing ECDH key agreement.
 *
 * This command wraps the KeyManagerService.performKeyAgreement operation,
 * providing uniform logging, auditing, authorization, and plugin capabilities.
 */
@JsExportCompat
interface PerformKeyAgreementCommand : ServiceCommand<PerformKeyAgreementArgs, PerformKeyAgreementResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.encryption.agree"
    }
}

// ============================================================================
// Provider-backed ECDH Derive Command
// ============================================================================

@JsExportCompat
@Serializable
enum class EcdhDeriveMode {
    RAW_X,
    CONCAT_KDF,
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("EcdhDeriveArgs", exact = true)
@JsExportCompat
@Serializable
data class
EcdhDeriveArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val privateKeyInfo: KeyInfoType<*>? = null,
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val publicKeyInfo: KeyInfoType<*>? = null,
        val algorithm: KeyAgreementAlgorithm = KeyAgreementAlgorithm.ECDH_ES,
        val mode: EcdhDeriveMode = EcdhDeriveMode.RAW_X,
        val keyDataLen: Int? = null,
        val algorithmId: String? = null,
        val partyUInfo: ByteArray? = null,
        val partyVInfo: ByteArray? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as EcdhDeriveArgs

            if (privateKeyInfo != other.privateKeyInfo) {
                return false
            }
            if (publicKeyInfo != other.publicKeyInfo) {
                return false
            }
            if (algorithm != other.algorithm) {
                return false
            }
            if (mode != other.mode) {
                return false
            }
            if (keyDataLen != other.keyDataLen) {
                return false
            }
            if (algorithmId != other.algorithmId) {
                return false
            }
            if (!nullableByteArrayContentEquals(partyUInfo, other.partyUInfo)) {
                return false
            }
            if (!nullableByteArrayContentEquals(partyVInfo, other.partyVInfo)) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = privateKeyInfo?.hashCode() ?: 0
            result = 31 * result + (publicKeyInfo?.hashCode() ?: 0)
            result = 31 * result + algorithm.hashCode()
            result = 31 * result + mode.hashCode()
            result = 31 * result + (keyDataLen ?: 0)
            result = 31 * result + (algorithmId?.hashCode() ?: 0)
            result = 31 * result + nullableByteArrayContentHashCode(partyUInfo)
            result = 31 * result + nullableByteArrayContentHashCode(partyVInfo)
            return result
        }
    }

@OptIn(ExperimentalObjCName::class)
@ObjCName("EcdhDeriveResult", exact = true)
@JsExportCompat
@Serializable
data class
EcdhDeriveResult
    @JvmOverloads
    constructor(
        val derivedSecret: ByteArray,
        val rawSharedSecret: ByteArray? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as EcdhDeriveResult

            if (!derivedSecret.contentEquals(other.derivedSecret)) {
                return false
            }
            if (!nullableByteArrayContentEquals(rawSharedSecret, other.rawSharedSecret)) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = derivedSecret.contentHashCode()
            result = 31 * result + nullableByteArrayContentHashCode(rawSharedSecret)
            return result
        }
    }

@JsExportCompat
interface EcdhDeriveCommand : ServiceCommand<EcdhDeriveArgs, EcdhDeriveResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.ecdh.derive"
    }
}

// ============================================================================
// Provider-backed EC Point Multiplication Command
// ============================================================================

@JsExportCompat
@Serializable
enum class EcPointMultiplyOutput {
    RAW_X,
    FULL_POINT,
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("EcPointMultiplyArgs", exact = true)
@JsExportCompat
@Serializable
data class
EcPointMultiplyArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val privateKeyInfo: KeyInfoType<*>? = null,
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val publicKeyInfo: KeyInfoType<*>? = null,
        val output: EcPointMultiplyOutput = EcPointMultiplyOutput.RAW_X,
    )

@OptIn(ExperimentalObjCName::class)
@ObjCName("EcPointMultiplyResult", exact = true)
@JsExportCompat
@Serializable
data class
EcPointMultiplyResult
    @JvmOverloads
    constructor(
        val rawX: ByteArray,
        val pointX: ByteArray? = null,
        val pointY: ByteArray? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as EcPointMultiplyResult

            if (!rawX.contentEquals(other.rawX)) {
                return false
            }
            if (!nullableByteArrayContentEquals(pointX, other.pointX)) {
                return false
            }
            if (!nullableByteArrayContentEquals(pointY, other.pointY)) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = rawX.contentHashCode()
            result = 31 * result + nullableByteArrayContentHashCode(pointX)
            result = 31 * result + nullableByteArrayContentHashCode(pointY)
            return result
        }
    }

@JsExportCompat
interface EcPointMultiplyCommand : ServiceCommand<EcPointMultiplyArgs, EcPointMultiplyResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.ecpoint.multiply"
    }
}

// ============================================================================
// Post-Quantum KEM Commands (FIPS 203 ML-KEM)
// ============================================================================

@OptIn(ExperimentalObjCName::class)
@ObjCName("GenerateKemKeyArgs", exact = true)
@JsExportCompat
@Serializable
data class GenerateKemKeyArgs
    @JvmOverloads
    constructor(
        val algorithm: com.sphereon.crypto.core.kms.KemAlgorithm,
        val providerId: String? = null,
        val alias: String? = null,
        val keyVisibility: com.sphereon.crypto.core.KeyVisibility = com.sphereon.crypto.core.KeyVisibility.PUBLIC,
        val purpose: String? = null,
    )

@OptIn(ExperimentalObjCName::class)
@ObjCName("GenerateKemKeyResult", exact = true)
@JsExportCompat
data class GenerateKemKeyResult(
    val managedKeyPair: com.sphereon.crypto.core.generic.ManagedKeyPair,
)

@JsExportCompat
interface GenerateKemKeyCommand : ServiceCommand<GenerateKemKeyArgs, GenerateKemKeyResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.kem.generate"
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("KemEncapsulateArgs", exact = true)
@JsExportCompat
@Serializable
data class KemEncapsulateArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val publicKeyInfo: KeyInfoType<*>? = null,
        val algorithm: com.sphereon.crypto.core.kms.KemAlgorithm,
        val providerId: String? = null,
        val purpose: String? = null,
    )

@OptIn(ExperimentalObjCName::class)
@ObjCName("KemEncapsulateResult", exact = true)
@JsExportCompat
@Serializable
data class KemEncapsulateResult(
    val ciphertext: ByteArray,
    val sharedSecret: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as KemEncapsulateResult
        return ciphertext.contentEquals(other.ciphertext) && sharedSecret.contentEquals(other.sharedSecret)
    }

    override fun hashCode(): Int = 31 * ciphertext.contentHashCode() + sharedSecret.contentHashCode()

    override fun toString(): String =
        "KemEncapsulateResult(ciphertextBytes=${ciphertext.size}, sharedSecret=[REDACTED, ${sharedSecret.size} bytes])"
}

@JsExportCompat
interface KemEncapsulateCommand : ServiceCommand<KemEncapsulateArgs, KemEncapsulateResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.kem.encapsulate"
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("KemDecapsulateArgs", exact = true)
@JsExportCompat
@Serializable
data class KemDecapsulateArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val privateKeyInfo: KeyInfoType<*>? = null,
        val ciphertext: ByteArray,
        val algorithm: com.sphereon.crypto.core.kms.KemAlgorithm,
        val providerId: String? = null,
        val purpose: String? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false
            other as KemDecapsulateArgs
            return privateKeyInfo == other.privateKeyInfo &&
                ciphertext.contentEquals(other.ciphertext) &&
                algorithm == other.algorithm &&
                providerId == other.providerId &&
                purpose == other.purpose
        }

        override fun hashCode(): Int {
            var result = privateKeyInfo?.hashCode() ?: 0
            result = 31 * result + ciphertext.contentHashCode()
            result = 31 * result + algorithm.hashCode()
            result = 31 * result + (providerId?.hashCode() ?: 0)
            result = 31 * result + (purpose?.hashCode() ?: 0)
            return result
        }
    }

@OptIn(ExperimentalObjCName::class)
@ObjCName("KemDecapsulateResult", exact = true)
@JsExportCompat
@Serializable
data class KemDecapsulateResult(
    val sharedSecret: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as KemDecapsulateResult
        return sharedSecret.contentEquals(other.sharedSecret)
    }

    override fun hashCode(): Int = sharedSecret.contentHashCode()

    override fun toString(): String = "KemDecapsulateResult(sharedSecret=[REDACTED, ${sharedSecret.size} bytes])"
}

@JsExportCompat
interface KemDecapsulateCommand : ServiceCommand<KemDecapsulateArgs, KemDecapsulateResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.kem.decapsulate"
    }
}

// ============================================================================
// RFC 9180 HPKE Mode Base Commands
// ============================================================================

@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeSealArgs", exact = true)
@JsExportCompat
@Serializable
data class HpkeSealArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val recipientKeyInfo: KeyInfoType<*>? = null,
        val plaintext: ByteArray,
        val suite: com.sphereon.crypto.core.kms.HpkeCipherSuite,
        val info: ByteArray = ByteArray(0),
        val aad: ByteArray = ByteArray(0),
        val providerId: String? = null,
        val purpose: String? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false
            other as HpkeSealArgs
            return recipientKeyInfo == other.recipientKeyInfo &&
                plaintext.contentEquals(other.plaintext) &&
                suite == other.suite &&
                info.contentEquals(other.info) &&
                aad.contentEquals(other.aad) &&
                providerId == other.providerId &&
                purpose == other.purpose
        }

        override fun hashCode(): Int {
            var result = recipientKeyInfo?.hashCode() ?: 0
            result = 31 * result + plaintext.contentHashCode()
            result = 31 * result + suite.hashCode()
            result = 31 * result + info.contentHashCode()
            result = 31 * result + aad.contentHashCode()
            result = 31 * result + (providerId?.hashCode() ?: 0)
            result = 31 * result + (purpose?.hashCode() ?: 0)
            return result
        }

        override fun toString(): String =
            "HpkeSealArgs(suite=$suite, plaintext=[REDACTED, ${plaintext.size} bytes], providerId=$providerId, purpose=$purpose)"
    }

@JsExportCompat
interface HpkeSealCommand : ServiceCommand<HpkeSealArgs, com.sphereon.crypto.core.kms.HpkeSealResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.hpke.seal"
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeOpenArgs", exact = true)
@JsExportCompat
@Serializable
data class HpkeOpenArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val recipientKeyInfo: KeyInfoType<*>? = null,
        val encapsulatedKey: ByteArray,
        val ciphertext: ByteArray,
        val suite: com.sphereon.crypto.core.kms.HpkeCipherSuite,
        val info: ByteArray = ByteArray(0),
        val aad: ByteArray = ByteArray(0),
        val providerId: String? = null,
        val purpose: String? = null,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false
            other as HpkeOpenArgs
            return recipientKeyInfo == other.recipientKeyInfo &&
                encapsulatedKey.contentEquals(other.encapsulatedKey) &&
                ciphertext.contentEquals(other.ciphertext) &&
                suite == other.suite &&
                info.contentEquals(other.info) &&
                aad.contentEquals(other.aad) &&
                providerId == other.providerId &&
                purpose == other.purpose
        }

        override fun hashCode(): Int {
            var result = recipientKeyInfo?.hashCode() ?: 0
            result = 31 * result + encapsulatedKey.contentHashCode()
            result = 31 * result + ciphertext.contentHashCode()
            result = 31 * result + suite.hashCode()
            result = 31 * result + info.contentHashCode()
            result = 31 * result + aad.contentHashCode()
            result = 31 * result + (providerId?.hashCode() ?: 0)
            result = 31 * result + (purpose?.hashCode() ?: 0)
            return result
        }
    }

@OptIn(ExperimentalObjCName::class)
@ObjCName("HpkeOpenResult", exact = true)
@JsExportCompat
@Serializable
data class HpkeOpenResult(
    val plaintext: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false
        other as HpkeOpenResult
        return plaintext.contentEquals(other.plaintext)
    }

    override fun hashCode(): Int = plaintext.contentHashCode()

    override fun toString(): String = "HpkeOpenResult(plaintext=[REDACTED, ${plaintext.size} bytes])"
}

@JsExportCompat
interface HpkeOpenCommand : ServiceCommand<HpkeOpenArgs, HpkeOpenResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.hpke.open"
    }
}

private fun nullableByteArrayContentEquals(
    left: ByteArray?,
    right: ByteArray?,
): Boolean =
    when {
        left === right -> true
        left == null || right == null -> false
        else -> left.contentEquals(right)
    }

private fun nullableByteArrayContentHashCode(value: ByteArray?): Int = value?.contentHashCode() ?: 0
