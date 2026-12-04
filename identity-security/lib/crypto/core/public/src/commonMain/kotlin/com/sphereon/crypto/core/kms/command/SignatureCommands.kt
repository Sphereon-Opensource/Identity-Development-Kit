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
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.jvm.JvmOverloads
import kotlin.native.ObjCName
// ============================================================================
// CreateRawSignature Command
// ============================================================================

/**
 * Arguments for creating a raw digital signature.
 *
 * @property keyInfo The key info containing the signing key (must include private key)
 * @property input The data to be signed
 * @property requireX5Chain Whether the X.509 certificate chain should be included/required
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("CreateRawSignatureArgs", exact = true)
@JsExportCompat
@Serializable
data class
CreateRawSignatureArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val keyInfo: KeyInfoType<*>? = null,
        val input: ByteArray = byteArrayOf(),
        val requireX5Chain: Boolean = false,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as CreateRawSignatureArgs

            if (keyInfo != other.keyInfo) {
                return false
            }
            if (!input.contentEquals(other.input)) {
                return false
            }
            if (requireX5Chain != other.requireX5Chain) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = keyInfo?.hashCode() ?: 0
            result = 31 * result + input.contentHashCode()
            result = 31 * result + requireX5Chain.hashCode()
            return result
        }
    }

/**
 * Result of a signature creation operation.
 *
 * @property signature The generated raw digital signature
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("CreateRawSignatureResult", exact = true)
@JsExportCompat
@Serializable
data class CreateRawSignatureResult @JvmOverloads constructor(
    val signature: ByteArray,
    val signatureEncoding: SignatureEncoding? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other == null || this::class != other::class) {
            return false
        }

        other as CreateRawSignatureResult

        return signature.contentEquals(other.signature) && signatureEncoding == other.signatureEncoding
    }

    override fun hashCode(): Int = signature.contentHashCode() * 31 + (signatureEncoding?.hashCode() ?: 0)
}

/**
 * Command interface for creating a raw digital signature.
 *
 * This command wraps the KeyManagerService.createRawSignature operation,
 * providing uniform logging, auditing, authorization, and plugin capabilities.
 *
 * Example usage:
 * ```kotlin
 * val args = CreateRawSignatureArgs(
 *     keyInfo = myPrivateKeyInfo,
 *     input = dataToSign,
 *     requireX5Chain = false
 * )
 * val result = createRawSignatureCommand.execute(args)
 * if (result.isOk) {
 *     val signature = result.value.signature
 *     // Use signature...
 * }
 * ```
 */
@JsExportCompat
interface CreateRawSignatureCommand : ServiceCommand<CreateRawSignatureArgs, CreateRawSignatureResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.signature.create"
    }
}

// ============================================================================
// VerifyRawSignature Command
// ============================================================================

/**
 * Arguments for verifying a raw digital signature.
 *
 * @property keyInfo The key info containing the verification key (public key)
 * @property input The original data that was signed
 * @property signature The signature to verify
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyRawSignatureArgs", exact = true)
@JsExportCompat
@Serializable
data class
VerifyRawSignatureArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val keyInfo: KeyInfoType<*>? = null,
        val input: ByteArray = byteArrayOf(),
        val signature: ByteArray = byteArrayOf(),
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as VerifyRawSignatureArgs

            if (keyInfo != other.keyInfo) {
                return false
            }
            if (!input.contentEquals(other.input)) {
                return false
            }
            if (!signature.contentEquals(other.signature)) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = keyInfo?.hashCode() ?: 0
            result = 31 * result + input.contentHashCode()
            result = 31 * result + signature.contentHashCode()
            return result
        }
    }

/**
 * Result of a signature verification operation.
 *
 * @property isValid Whether the signature is valid
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyRawSignatureResult", exact = true)
@JsExportCompat
@Serializable
data class VerifyRawSignatureResult(
    val isValid: Boolean,
)

/**
 * Command interface for verifying a raw digital signature.
 *
 * This command wraps the KeyManagerService.isValidRawSignature operation,
 * providing uniform logging, auditing, authorization, and plugin capabilities.
 *
 * Example usage:
 * ```kotlin
 * val args = VerifyRawSignatureArgs(
 *     keyInfo = publicKeyInfo,
 *     input = originalData,
 *     signature = signatureToVerify
 * )
 * val result = verifyRawSignatureCommand.execute(args)
 * if (result.isOk) {
 *     if (result.value.isValid) {
 *         println("Signature is valid")
 *     } else {
 *         println("Signature is invalid")
 *     }
 * }
 * ```
 */
@JsExportCompat
interface VerifyRawSignatureCommand : ServiceCommand<VerifyRawSignatureArgs, VerifyRawSignatureResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.signature.verify"
    }
}

// ============================================================================
// Digest Signature Commands
// ============================================================================

@JsExportCompat
@Serializable
enum class SignatureEncoding {
    RAW,
    DER,
}

/**
 * Arguments for signing a precomputed digest or scalar.
 *
 * The provider must sign [digest] directly and must not hash it again.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("SignDigestArgs", exact = true)
@JsExportCompat
@Serializable
data class
SignDigestArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val keyInfo: KeyInfoType<*>? = null,
        val digest: ByteArray = byteArrayOf(),
        val signatureAlgorithm: SignatureAlgorithm? = null,
        val signatureEncoding: SignatureEncoding = SignatureEncoding.RAW,
        val requireX5Chain: Boolean = false,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as SignDigestArgs

            if (keyInfo != other.keyInfo) {
                return false
            }
            if (!digest.contentEquals(other.digest)) {
                return false
            }
            if (signatureAlgorithm != other.signatureAlgorithm) {
                return false
            }
            if (signatureEncoding != other.signatureEncoding) {
                return false
            }
            if (requireX5Chain != other.requireX5Chain) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = keyInfo?.hashCode() ?: 0
            result = 31 * result + digest.contentHashCode()
            result = 31 * result + (signatureAlgorithm?.hashCode() ?: 0)
            result = 31 * result + signatureEncoding.hashCode()
            result = 31 * result + requireX5Chain.hashCode()
            return result
        }
    }

@OptIn(ExperimentalObjCName::class)
@ObjCName("SignDigestResult", exact = true)
@JsExportCompat
@Serializable
data class SignDigestResult(
    val signature: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) {
            return true
        }
        if (other == null || this::class != other::class) {
            return false
        }

        other as SignDigestResult

        return signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int = signature.contentHashCode()
}

@JsExportCompat
interface SignDigestCommand : ServiceCommand<SignDigestArgs, SignDigestResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.signature.sign-digest"
    }
}

/**
 * Arguments for verifying a signature over a precomputed digest or scalar.
 *
 * The provider must verify [digest] directly and must not hash it again.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyDigestArgs", exact = true)
@JsExportCompat
@Serializable
data class
VerifyDigestArgs
    @JvmOverloads
    constructor(
        @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
        val keyInfo: KeyInfoType<*>? = null,
        val digest: ByteArray = byteArrayOf(),
        val signature: ByteArray = byteArrayOf(),
        val signatureAlgorithm: SignatureAlgorithm? = null,
        val signatureEncoding: SignatureEncoding = SignatureEncoding.RAW,
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) {
                return true
            }
            if (other == null || this::class != other::class) {
                return false
            }

            other as VerifyDigestArgs

            if (keyInfo != other.keyInfo) {
                return false
            }
            if (!digest.contentEquals(other.digest)) {
                return false
            }
            if (!signature.contentEquals(other.signature)) {
                return false
            }
            if (signatureAlgorithm != other.signatureAlgorithm) {
                return false
            }
            if (signatureEncoding != other.signatureEncoding) {
                return false
            }

            return true
        }

        override fun hashCode(): Int {
            var result = keyInfo?.hashCode() ?: 0
            result = 31 * result + digest.contentHashCode()
            result = 31 * result + signature.contentHashCode()
            result = 31 * result + (signatureAlgorithm?.hashCode() ?: 0)
            result = 31 * result + signatureEncoding.hashCode()
            return result
        }
    }

@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyDigestResult", exact = true)
@JsExportCompat
@Serializable
data class VerifyDigestResult(
    val isValid: Boolean,
)

@JsExportCompat
interface VerifyDigestCommand : ServiceCommand<VerifyDigestArgs, VerifyDigestResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.signature.verify-digest"
    }
}

// ============================================================================
// PQ/T Composite Signature Commands (managed-key backed, no raw private keys over HTTP)
// ============================================================================

@OptIn(ExperimentalObjCName::class)
@ObjCName("GenerateCompositeKeyArgs", exact = true)
@JsExportCompat
@Serializable
data class GenerateCompositeKeyArgs(
    val algorithm: CompositeSignatureAlgorithm,
    val alias: String? = null,
    val providerId: String? = null,
    val purpose: String? = null,
    val keyVisibility: com.sphereon.crypto.core.KeyVisibility = com.sphereon.crypto.core.KeyVisibility.PUBLIC,
)

@OptIn(ExperimentalObjCName::class)
@ObjCName("GenerateCompositeKeyResult", exact = true)
@JsExportCompat
@Serializable
data class GenerateCompositeKeyResult(
    val alias: String,
    val kid: String,
    val providerId: String,
    val algorithm: CompositeSignatureAlgorithm,
    val publicKeyBytes: ByteArray,
    val privateKeyBytes: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GenerateCompositeKeyResult) return false
        val privMatch =
            when {
                privateKeyBytes == null && other.privateKeyBytes == null -> true
                privateKeyBytes != null && other.privateKeyBytes != null -> privateKeyBytes.contentEquals(other.privateKeyBytes)
                else -> false
            }
        return alias == other.alias &&
            kid == other.kid &&
            providerId == other.providerId &&
            algorithm == other.algorithm &&
            publicKeyBytes.contentEquals(other.publicKeyBytes) &&
            privMatch
    }

    override fun hashCode(): Int {
        var result = alias.hashCode()
        result = 31 * result + kid.hashCode()
        result = 31 * result + providerId.hashCode()
        result = 31 * result + algorithm.hashCode()
        result = 31 * result + publicKeyBytes.contentHashCode()
        result = 31 * result + (privateKeyBytes?.contentHashCode() ?: 0)
        return result
    }
}

@JsExportCompat
interface GenerateCompositeKeyCommand : ServiceCommand<GenerateCompositeKeyArgs, GenerateCompositeKeyResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.signature.composite-generate"
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("CreateCompositeSignatureArgs", exact = true)
@JsExportCompat
@Serializable
data class CreateCompositeSignatureArgs(
    @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
    val keyInfo: KeyInfoType<*>? = null,
    val algorithm: CompositeSignatureAlgorithm,
    val input: ByteArray,
    val providerId: String? = null,
    val purpose: String? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CreateCompositeSignatureArgs) return false
        return keyInfo == other.keyInfo &&
            algorithm == other.algorithm &&
            input.contentEquals(other.input) &&
            providerId == other.providerId &&
            purpose == other.purpose
    }

    override fun hashCode(): Int {
        var result = keyInfo?.hashCode() ?: 0
        result = 31 * result + algorithm.hashCode()
        result = 31 * result + input.contentHashCode()
        result = 31 * result + (providerId?.hashCode() ?: 0)
        result = 31 * result + (purpose?.hashCode() ?: 0)
        return result
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("CreateCompositeSignatureResult", exact = true)
@JsExportCompat
@Serializable
data class CreateCompositeSignatureResult(
    val algorithm: CompositeSignatureAlgorithm,
    val signature: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CreateCompositeSignatureResult) return false
        return algorithm == other.algorithm && signature.contentEquals(other.signature)
    }

    override fun hashCode(): Int = 31 * algorithm.hashCode() + signature.contentHashCode()
}

@JsExportCompat
interface CreateCompositeSignatureCommand : ServiceCommand<CreateCompositeSignatureArgs, CreateCompositeSignatureResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.signature.composite-sign"
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyCompositeSignatureArgs", exact = true)
@JsExportCompat
@Serializable
data class VerifyCompositeSignatureArgs(
    val algorithm: CompositeSignatureAlgorithm,
    val publicKeyBytes: ByteArray? = null,
    @Serializable(with = com.sphereon.crypto.core.KeyInfoTypeSerializer::class)
    val keyInfo: KeyInfoType<*>? = null,
    val input: ByteArray,
    val signature: ByteArray,
    val providerId: String? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VerifyCompositeSignatureArgs) return false
        if (algorithm != other.algorithm) return false
        if (publicKeyBytes != null) {
            if (other.publicKeyBytes == null || !publicKeyBytes.contentEquals(other.publicKeyBytes)) return false
        } else if (other.publicKeyBytes != null) {
            return false
        }
        return keyInfo == other.keyInfo &&
            input.contentEquals(other.input) &&
            signature.contentEquals(other.signature) &&
            providerId == other.providerId
    }

    override fun hashCode(): Int {
        var result = algorithm.hashCode()
        result = 31 * result + (publicKeyBytes?.contentHashCode() ?: 0)
        result = 31 * result + (keyInfo?.hashCode() ?: 0)
        result = 31 * result + input.contentHashCode()
        result = 31 * result + signature.contentHashCode()
        result = 31 * result + (providerId?.hashCode() ?: 0)
        return result
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("VerifyCompositeSignatureResult", exact = true)
@JsExportCompat
@Serializable
data class VerifyCompositeSignatureResult(
    val isValid: Boolean,
)

@JsExportCompat
interface VerifyCompositeSignatureCommand : ServiceCommand<VerifyCompositeSignatureArgs, VerifyCompositeSignatureResult, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "kms.signature.composite-verify"
    }
}
