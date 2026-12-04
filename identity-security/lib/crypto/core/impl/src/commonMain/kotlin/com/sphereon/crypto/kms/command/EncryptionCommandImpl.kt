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

@file:Suppress("TooGenericExceptionCaught")

package com.sphereon.crypto.kms.command

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.asErrorResult
import com.sphereon.core.api.asOkResult
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFrom
import kotlinx.coroutines.CancellationException
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.KeyReferenceStore
import com.sphereon.crypto.key.persistence.NoOpKeyReferenceStore
import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.KmsProviderOperation
import com.sphereon.crypto.core.kms.KmsProviderRegistry
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluationRequest
import com.sphereon.crypto.core.agility.AlgorithmPolicyService
import com.sphereon.crypto.core.agility.AlgorithmPurposes
import com.sphereon.crypto.core.agility.CryptoAssetInspector
import com.sphereon.crypto.core.agility.PermissiveAlgorithmPolicyService
import com.sphereon.crypto.core.kms.command.DecryptArgs
import com.sphereon.crypto.core.kms.command.DecryptCommand
import com.sphereon.crypto.core.kms.command.DecryptResult
import com.sphereon.crypto.core.kms.command.EcPointMultiplyArgs
import com.sphereon.crypto.core.kms.command.EcPointMultiplyCommand
import com.sphereon.crypto.core.kms.command.EcPointMultiplyResult
import com.sphereon.crypto.core.kms.command.EcdhDeriveArgs
import com.sphereon.crypto.core.kms.command.EcdhDeriveCommand
import com.sphereon.crypto.core.kms.command.EcdhDeriveMode
import com.sphereon.crypto.core.kms.command.EcdhDeriveResult
import com.sphereon.crypto.core.kms.command.EncryptArgs
import com.sphereon.crypto.core.kms.command.EncryptCommand
import com.sphereon.crypto.core.kms.command.EncryptResult
import com.sphereon.crypto.core.kms.command.GenerateKemKeyArgs
import com.sphereon.crypto.core.kms.command.GenerateKemKeyCommand
import com.sphereon.crypto.core.kms.command.GenerateKemKeyResult
import com.sphereon.crypto.core.kms.HpkeSealResult
import com.sphereon.crypto.core.kms.command.HpkeOpenArgs
import com.sphereon.crypto.core.kms.command.HpkeOpenCommand
import com.sphereon.crypto.core.kms.command.HpkeOpenResult
import com.sphereon.crypto.core.kms.command.HpkeSealArgs
import com.sphereon.crypto.core.kms.command.HpkeSealCommand
import com.sphereon.crypto.kms.HpkeModeBase
import com.sphereon.crypto.core.kms.command.KemDecapsulateArgs
import com.sphereon.crypto.core.kms.command.KemDecapsulateCommand
import com.sphereon.crypto.core.kms.command.KemDecapsulateResult
import com.sphereon.crypto.core.kms.command.KemEncapsulateArgs
import com.sphereon.crypto.core.kms.command.KemEncapsulateCommand
import com.sphereon.crypto.core.kms.command.KemEncapsulateResult
import com.sphereon.crypto.core.kms.command.PerformKeyAgreementArgs
import com.sphereon.crypto.core.kms.command.PerformKeyAgreementCommand
import com.sphereon.crypto.core.kms.command.PerformKeyAgreementResult
import com.sphereon.crypto.core.kms.command.UnwrapKeyArgs
import com.sphereon.crypto.core.kms.command.UnwrapKeyCommand
import com.sphereon.crypto.core.kms.command.UnwrapKeyResult
import com.sphereon.crypto.core.kms.command.WrapKeyArgs
import com.sphereon.crypto.core.kms.command.WrapKeyCommand
import com.sphereon.crypto.core.kms.command.WrapKeyResult
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Implementation of EncryptCommand.
 * Encrypts plaintext using authenticated encryption (AEAD).
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class EncryptCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<EncryptArgs, EncryptResult, IdkError>(
        commandId = EncryptCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<EncryptArgs>(),
        outputTypeToken = typeToken<EncryptResult>(),
    ),
    EncryptCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = EncryptCommand.COMMAND_ID

    override suspend fun doExecute(
        args: EncryptArgs,
        applyDuring: (EncryptArgs) -> EncryptArgs,
    ): IdkResult<EncryptResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()

        log.debug("Encrypting data with algorithm: ${appliedArgs.algorithm}")

        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    purpose = AlgorithmPurposes.ENCRYPT,
                    algorithmId = appliedArgs.algorithm.descriptor?.id ?: appliedArgs.algorithm.identifier,
                    keySizeBits = appliedArgs.algorithm.descriptor?.keySizeBits ?: appliedArgs.algorithm.keySize,
                    operation = EncryptCommand.COMMAND_ID,
                    providerId = keyInfo.providerId,
                    keyAlias = keyInfo.alias ?: keyInfo.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            val provider = providerRegistry.getProvider(keyInfo.providerId, keyInfo.signatureAlgorithm)
            val result =
                provider.encrypt(
                    keyInfo,
                    appliedArgs.plaintext,
                    appliedArgs.algorithm,
                    appliedArgs.additionalAuthenticatedData,
                )
            log.debug("Encryption successful, ciphertext length: ${result.ciphertext.size} bytes")
            EncryptResult(
                ciphertext = result.ciphertext,
                iv = result.iv,
                authTag = result.authTag,
            ).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            log.warn("Encryption failed stage=provider-encrypt")
            IdkError.fromString(message = "Encryption failed").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is EncryptArgs && args.keyInfo != null
}

/**
 * Implementation of DecryptCommand.
 * Decrypts ciphertext encrypted with authenticated encryption.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class DecryptCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
) : TypedServiceCommandAdapter<DecryptArgs, DecryptResult, IdkError>(
        commandId = DecryptCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<DecryptArgs>(),
        outputTypeToken = typeToken<DecryptResult>(),
    ),
    DecryptCommand {
    override val commandId: String get() = DecryptCommand.COMMAND_ID

    override suspend fun doExecute(
        args: DecryptArgs,
        applyDuring: (DecryptArgs) -> DecryptArgs,
    ): IdkResult<DecryptResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()

        log.debug("Decrypting data with algorithm: ${appliedArgs.algorithm}")

        return try {
            val provider = providerRegistry.getProvider(keyInfo.providerId, keyInfo.signatureAlgorithm)
            val plaintext =
                provider.decrypt(
                    keyInfo,
                    appliedArgs.ciphertext,
                    appliedArgs.algorithm,
                    appliedArgs.iv,
                    appliedArgs.authTag,
                    appliedArgs.additionalAuthenticatedData,
                )
            log.debug("Decryption successful, plaintext length: ${plaintext.size} bytes")
            DecryptResult(plaintext).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            log.warn("Decryption failed stage=provider-decrypt")
            IdkError.fromString(message = "Decryption failed").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is DecryptArgs && args.keyInfo != null
}

/**
 * Implementation of WrapKeyCommand.
 * Wraps (encrypts) a symmetric key using the specified algorithm.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class WrapKeyCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<WrapKeyArgs, WrapKeyResult, IdkError>(
        commandId = WrapKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<WrapKeyArgs>(),
        outputTypeToken = typeToken<WrapKeyResult>(),
    ),
    WrapKeyCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = WrapKeyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: WrapKeyArgs,
        applyDuring: (WrapKeyArgs) -> WrapKeyArgs,
    ): IdkResult<WrapKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val wrappingKeyInfo =
            appliedArgs.wrappingKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "wrappingKeyInfo is required").asErrorResult()

        log.debug("Wrapping key with algorithm: ${appliedArgs.algorithm}")

        val inspected = CryptoAssetInspector.inspectKeyInfo(wrappingKeyInfo)
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    purpose = AlgorithmPurposes.ENCRYPT,
                    algorithmId = appliedArgs.algorithm.descriptor?.id ?: appliedArgs.algorithm.identifier,
                    keySizeBits = inspected.keySizeBits ?: appliedArgs.algorithm.descriptor?.keySizeBits,
                    operation = WrapKeyCommand.COMMAND_ID,
                    providerId = wrappingKeyInfo.providerId,
                    keyAlias = wrappingKeyInfo.alias ?: wrappingKeyInfo.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            val provider = providerRegistry.getProvider(wrappingKeyInfo.providerId, wrappingKeyInfo.signatureAlgorithm)
            val wrappedKey =
                provider.wrapKey(
                    wrappingKeyInfo,
                    appliedArgs.keyToWrap,
                    appliedArgs.algorithm,
                )
            log.debug("Key wrap successful, wrapped key length: ${wrappedKey.size} bytes")
            WrapKeyResult(wrappedKey).asOkResult()
        } catch (expected: Exception) {
            log.warn("Key wrap failed: ${expected.message}")
            IdkError.fromString(message = "Key wrap failed: ${expected.message}").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is WrapKeyArgs && args.wrappingKeyInfo != null
}

/**
 * Implementation of UnwrapKeyCommand.
 * Unwraps (decrypts) a wrapped symmetric key.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class UnwrapKeyCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
) : TypedServiceCommandAdapter<UnwrapKeyArgs, UnwrapKeyResult, IdkError>(
        commandId = UnwrapKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<UnwrapKeyArgs>(),
        outputTypeToken = typeToken<UnwrapKeyResult>(),
    ),
    UnwrapKeyCommand {
    override val commandId: String get() = UnwrapKeyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: UnwrapKeyArgs,
        applyDuring: (UnwrapKeyArgs) -> UnwrapKeyArgs,
    ): IdkResult<UnwrapKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val unwrappingKeyInfo =
            appliedArgs.unwrappingKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "unwrappingKeyInfo is required").asErrorResult()

        log.debug("Unwrapping key with algorithm: ${appliedArgs.algorithm}")

        return try {
            val provider = providerRegistry.getProvider(unwrappingKeyInfo.providerId, unwrappingKeyInfo.signatureAlgorithm)
            val unwrappedKey =
                provider.unwrapKey(
                    unwrappingKeyInfo,
                    appliedArgs.wrappedKey,
                    appliedArgs.algorithm,
                )
            log.debug("Key unwrap successful, unwrapped key length: ${unwrappedKey.size} bytes")
            UnwrapKeyResult(unwrappedKey).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            log.warn("Key unwrap failed stage=provider-key-unwrap")
            IdkError.fromString(message = "Key unwrap failed").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is UnwrapKeyArgs && args.unwrappingKeyInfo != null
}

/**
 * Implementation of PerformKeyAgreementCommand.
 * Performs ECDH key agreement to derive a shared secret.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class PerformKeyAgreementCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<PerformKeyAgreementArgs, PerformKeyAgreementResult, IdkError>(
        commandId = PerformKeyAgreementCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<PerformKeyAgreementArgs>(),
        outputTypeToken = typeToken<PerformKeyAgreementResult>(),
    ),
    PerformKeyAgreementCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = PerformKeyAgreementCommand.COMMAND_ID

    override suspend fun doExecute(
        args: PerformKeyAgreementArgs,
        applyDuring: (PerformKeyAgreementArgs) -> PerformKeyAgreementArgs,
    ): IdkResult<PerformKeyAgreementResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val privateKeyInfo =
            appliedArgs.privateKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "privateKeyInfo is required").asErrorResult()
        val publicKeyInfo =
            appliedArgs.publicKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "publicKeyInfo is required").asErrorResult()

        log.debug("Performing key agreement with algorithm: ${appliedArgs.algorithm}")

        val inspected = CryptoAssetInspector.inspectKeyInfo(privateKeyInfo)
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    purpose = AlgorithmPurposes.KEY_AGREEMENT,
                    algorithmId = appliedArgs.algorithm.descriptor?.id ?: appliedArgs.algorithm.identifier,
                    keySizeBits = inspected.keySizeBits ?: appliedArgs.algorithm.descriptor?.keySizeBits,
                    operation = PerformKeyAgreementCommand.COMMAND_ID,
                    providerId = privateKeyInfo.providerId,
                    keyAlias = privateKeyInfo.alias ?: privateKeyInfo.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            val provider = providerRegistry.getProvider(privateKeyInfo.providerId, privateKeyInfo.signatureAlgorithm)
            val sharedSecret =
                provider.performKeyAgreement(
                    privateKeyInfo = privateKeyInfo,
                    publicKeyInfo = publicKeyInfo,
                    algorithm = appliedArgs.algorithm,
                    keyDataLen = appliedArgs.keyDataLen,
                )
            log.debug("Key agreement successful, shared secret length: ${sharedSecret.size} bytes")
            PerformKeyAgreementResult(sharedSecret).asOkResult()
        } catch (expected: Exception) {
            log.warn("Key agreement failed: ${expected.message}")
            IdkError.fromString(message = "Key agreement failed: ${expected.message}").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean =
        args is PerformKeyAgreementArgs &&
            args.privateKeyInfo != null &&
            args.publicKeyInfo != null
}

/**
 * Implementation of EcdhDeriveCommand.
 * Dispatches provider-backed ECDH derivation so the private key is not exported to the caller.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class EcdhDeriveCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<EcdhDeriveArgs, EcdhDeriveResult, IdkError>(
        commandId = EcdhDeriveCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<EcdhDeriveArgs>(),
        outputTypeToken = typeToken<EcdhDeriveResult>(),
    ),
    EcdhDeriveCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = EcdhDeriveCommand.COMMAND_ID

    override suspend fun doExecute(
        args: EcdhDeriveArgs,
        applyDuring: (EcdhDeriveArgs) -> EcdhDeriveArgs,
    ): IdkResult<EcdhDeriveResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val privateKeyInfo =
            appliedArgs.privateKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "privateKeyInfo is required").asErrorResult()
        val publicKeyInfo =
            appliedArgs.publicKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "publicKeyInfo is required").asErrorResult()

        val inspected = CryptoAssetInspector.inspectKeyInfo(privateKeyInfo)
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    purpose = AlgorithmPurposes.KEY_AGREEMENT,
                    algorithmId = appliedArgs.algorithm.descriptor?.id ?: appliedArgs.algorithm.identifier,
                    keySizeBits = inspected.keySizeBits ?: appliedArgs.algorithm.descriptor?.keySizeBits,
                    operation = EcdhDeriveCommand.COMMAND_ID,
                    providerId = privateKeyInfo.providerId,
                    keyAlias = privateKeyInfo.alias ?: privateKeyInfo.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        if (appliedArgs.mode == EcdhDeriveMode.CONCAT_KDF) {
            if (appliedArgs.keyDataLen == null) {
                return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyDataLen is required when mode is CONCAT_KDF").asErrorResult()
            }
            if (appliedArgs.algorithmId.isNullOrBlank()) {
                return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "algorithmId is required when mode is CONCAT_KDF").asErrorResult()
            }
        }

        return try {
            val provider = providerRegistry.getProvider(privateKeyInfo.providerId, privateKeyInfo.signatureAlgorithm)
            val operation =
                if (appliedArgs.mode == EcdhDeriveMode.RAW_X) {
                    KmsProviderOperation.ECDH_DERIVE_RAW_X
                } else {
                    KmsProviderOperation.ECDH_DERIVE_KDF
                }
            if (!provider.getCapabilities().supportsOperation(operation)) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = operation.name,
                        reason = "Provider ${provider.id} does not advertise $operation",
                    ).asErrorResult()
            }
            provider
                .ecdhDerive(
                    privateKeyInfo = privateKeyInfo,
                    publicKeyInfo = publicKeyInfo,
                    algorithm = appliedArgs.algorithm,
                    mode = appliedArgs.mode,
                    keyDataLen = appliedArgs.keyDataLen,
                    algorithmId = appliedArgs.algorithmId,
                    partyUInfo = appliedArgs.partyUInfo,
                    partyVInfo = appliedArgs.partyVInfo,
                ).asOkResult()
        } catch (expected: Exception) {
            log.warn("ECDH derive failed: ${expected.message}")
            IdkError.fromString(message = "ECDH derive failed: ${expected.message}", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean =
        args is EcdhDeriveArgs &&
            args.privateKeyInfo != null &&
            args.publicKeyInfo != null
}

/**
 * Implementation of EcPointMultiplyCommand.
 * Exposes provider-backed raw-X point multiplication semantics.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class EcPointMultiplyCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
) : TypedServiceCommandAdapter<EcPointMultiplyArgs, EcPointMultiplyResult, IdkError>(
        commandId = EcPointMultiplyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<EcPointMultiplyArgs>(),
        outputTypeToken = typeToken<EcPointMultiplyResult>(),
    ),
    EcPointMultiplyCommand {
    override val commandId: String get() = EcPointMultiplyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: EcPointMultiplyArgs,
        applyDuring: (EcPointMultiplyArgs) -> EcPointMultiplyArgs,
    ): IdkResult<EcPointMultiplyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val privateKeyInfo =
            appliedArgs.privateKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "privateKeyInfo is required").asErrorResult()
        val publicKeyInfo =
            appliedArgs.publicKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "publicKeyInfo is required").asErrorResult()

        return try {
            val provider = providerRegistry.getProvider(privateKeyInfo.providerId, privateKeyInfo.signatureAlgorithm)
            if (!provider.getCapabilities().supportsOperation(KmsProviderOperation.EC_POINT_MULTIPLY)) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.EC_POINT_MULTIPLY.name,
                        reason = "Provider ${provider.id} does not advertise EC point multiplication",
                    ).asErrorResult()
            }
            provider
                .ecPointMultiply(
                    privateKeyInfo = privateKeyInfo,
                    publicKeyInfo = publicKeyInfo,
                    output = appliedArgs.output,
                ).asOkResult()
        } catch (expected: Exception) {
            log.warn("EC point multiplication failed: ${expected.message}")
            IdkError.fromString(message = "EC point multiplication failed: ${expected.message}", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean =
        args is EcPointMultiplyArgs &&
            args.privateKeyInfo != null &&
            args.publicKeyInfo != null
}

/**
 * Generates an ML-KEM key pair with algorithm-policy enforcement.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GenerateKemKeyCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val keyReferenceStore: KeyReferenceStore,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<GenerateKemKeyArgs, GenerateKemKeyResult, IdkError>(
        commandId = GenerateKemKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GenerateKemKeyArgs>(),
        outputTypeToken = typeToken<GenerateKemKeyResult>(),
    ),
    GenerateKemKeyCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
        algorithmPolicyService: AlgorithmPolicyService,
    ) : this(execution, providerRegistry, NoOpKeyReferenceStore(), algorithmPolicyService)

    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, NoOpKeyReferenceStore(), PermissiveAlgorithmPolicyService())

    override val commandId: String get() = GenerateKemKeyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GenerateKemKeyArgs,
        applyDuring: (GenerateKemKeyArgs) -> GenerateKemKeyArgs,
    ): IdkResult<GenerateKemKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val tenantId = execution.sessionContext.context.tenant.tenantId
        val requestedPurpose = appliedArgs.purpose ?: AlgorithmPurposes.KEY_GENERATION
        // Always enforce both KEY_GENERATION and KEM purposes so caller-supplied purpose cannot bypass policy
        for (mandatoryPurpose in listOf(AlgorithmPurposes.KEY_GENERATION, AlgorithmPurposes.KEM)) {
            val policyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = tenantId,
                        purpose = requestedPurpose,
                        secondaryPurpose = if (requestedPurpose != mandatoryPurpose) mandatoryPurpose else null,
                        algorithmId = appliedArgs.algorithm.identifier,
                        keySizeBits = appliedArgs.algorithm.descriptor?.keySizeBits,
                        operation = GenerateKemKeyCommand.COMMAND_ID,
                        providerId = appliedArgs.providerId,
                        keyAlias = appliedArgs.alias,
                    ),
                )
            if (policyCheck.isErr) {
                return policyCheck.error.asErrorResult()
            }
        }

        return try {
            val provider = providerRegistry.getProvider(appliedArgs.providerId, null)
            if (appliedArgs.keyVisibility == KeyVisibility.PRIVATE &&
                provider.kmsProviderType != com.sphereon.crypto.core.kms.PredefinedKmsProviderTypes.SOFTWARE.kmsProviderType
            ) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = "GENERATE_KEM_KEY",
                        reason =
                            "Private key exposure during KEM key generation (keyVisibility=PRIVATE) is only supported by software KMS providers, not '${provider.id}' (${provider.kmsProviderType})",
                    ).asErrorResult()
            }
            if (appliedArgs.algorithm !in provider.getCapabilities().supportedKemAlgorithms) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.KEM_ENCAPSULATE.name,
                        reason = "Provider ${provider.id} does not support ${appliedArgs.algorithm.identifier}",
                    ).asErrorResult()
            }
            val managedKeyPair =
                provider.generateKemKey(
                    algorithm = appliedArgs.algorithm,
                    alias = appliedArgs.alias,
                    keyVisibility = appliedArgs.keyVisibility,
                )
            if (!provider.maintainsKeyReferenceIndex && keyReferenceStore.isAvailable) {
                runCatching {
                    val record =
                        KeyReferenceRecord.fromManagedKey(
                            managedKeyPair.joseToManagedKeyInfo(),
                            tenantId = tenantId,
                        )
                    keyReferenceStore.upsert(record)
                }
            }
            GenerateKemKeyResult(managedKeyPair = managedKeyPair).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "KEM key generation failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is GenerateKemKeyArgs
}

/**
 * Encapsulates a shared secret to a recipient ML-KEM public key with algorithm-policy enforcement.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class KemEncapsulateCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<KemEncapsulateArgs, KemEncapsulateResult, IdkError>(
        commandId = KemEncapsulateCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<KemEncapsulateArgs>(),
        outputTypeToken = typeToken<KemEncapsulateResult>(),
    ),
    KemEncapsulateCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = KemEncapsulateCommand.COMMAND_ID

    override suspend fun doExecute(
        args: KemEncapsulateArgs,
        applyDuring: (KemEncapsulateArgs) -> KemEncapsulateArgs,
    ): IdkResult<KemEncapsulateResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val publicKeyInfo =
            appliedArgs.publicKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "publicKeyInfo is required").asErrorResult()

        val requestedPurpose = appliedArgs.purpose ?: AlgorithmPurposes.KEY_AGREEMENT
        for (mandatoryPurpose in listOf(AlgorithmPurposes.KEY_AGREEMENT, AlgorithmPurposes.KEM)) {
            val policyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = execution.sessionContext.context.tenant.tenantId,
                        purpose = requestedPurpose,
                        secondaryPurpose = if (requestedPurpose != mandatoryPurpose) mandatoryPurpose else null,
                        algorithmId = appliedArgs.algorithm.identifier,
                        keySizeBits = appliedArgs.algorithm.descriptor?.keySizeBits,
                        operation = KemEncapsulateCommand.COMMAND_ID,
                        providerId = appliedArgs.providerId ?: publicKeyInfo.providerId,
                        keyAlias = publicKeyInfo.alias ?: publicKeyInfo.kid,
                    ),
                )
            if (policyCheck.isErr) {
                return policyCheck.error.asErrorResult()
            }
        }

        return try {
            val provider = providerRegistry.getProvider(appliedArgs.providerId ?: publicKeyInfo.providerId, null)
            if (!provider.getCapabilities().supportsOperation(KmsProviderOperation.KEM_ENCAPSULATE) ||
                appliedArgs.algorithm !in provider.getCapabilities().supportedKemAlgorithms
            ) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.KEM_ENCAPSULATE.name,
                        reason = "Provider ${provider.id} does not support ${appliedArgs.algorithm.identifier} encapsulation",
                    ).asErrorResult()
            }
            val result = provider.encapsulate(publicKeyInfo = publicKeyInfo, algorithm = appliedArgs.algorithm)
            KemEncapsulateResult(ciphertext = result.ciphertext, sharedSecret = result.sharedSecret).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "KEM encapsulation failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is KemEncapsulateArgs && args.publicKeyInfo != null
}

/**
 * Decapsulates an ML-KEM ciphertext using the recipient's private key with algorithm-policy enforcement.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class KemDecapsulateCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<KemDecapsulateArgs, KemDecapsulateResult, IdkError>(
        commandId = KemDecapsulateCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<KemDecapsulateArgs>(),
        outputTypeToken = typeToken<KemDecapsulateResult>(),
    ),
    KemDecapsulateCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = KemDecapsulateCommand.COMMAND_ID

    override suspend fun doExecute(
        args: KemDecapsulateArgs,
        applyDuring: (KemDecapsulateArgs) -> KemDecapsulateArgs,
    ): IdkResult<KemDecapsulateResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val privateKeyInfo =
            appliedArgs.privateKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "privateKeyInfo is required").asErrorResult()

        val requestedPurpose = appliedArgs.purpose ?: AlgorithmPurposes.KEY_AGREEMENT
        for (mandatoryPurpose in listOf(AlgorithmPurposes.KEY_AGREEMENT, AlgorithmPurposes.KEM)) {
            val policyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = execution.sessionContext.context.tenant.tenantId,
                        purpose = requestedPurpose,
                        secondaryPurpose = if (requestedPurpose != mandatoryPurpose) mandatoryPurpose else null,
                        algorithmId = appliedArgs.algorithm.identifier,
                        keySizeBits = appliedArgs.algorithm.descriptor?.keySizeBits,
                        operation = KemDecapsulateCommand.COMMAND_ID,
                        providerId = appliedArgs.providerId ?: privateKeyInfo.providerId,
                        keyAlias = privateKeyInfo.alias ?: privateKeyInfo.kid,
                    ),
                )
            if (policyCheck.isErr) {
                return policyCheck.error.asErrorResult()
            }
        }

        return try {
            val provider = providerRegistry.getProvider(appliedArgs.providerId ?: privateKeyInfo.providerId, null)
            if (!provider.getCapabilities().supportsOperation(KmsProviderOperation.KEM_DECAPSULATE) ||
                appliedArgs.algorithm !in provider.getCapabilities().supportedKemAlgorithms
            ) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.KEM_DECAPSULATE.name,
                        reason = "Provider ${provider.id} does not support ${appliedArgs.algorithm.identifier} decapsulation",
                    ).asErrorResult()
            }
            val sharedSecret =
                provider.decapsulate(
                    privateKeyInfo = privateKeyInfo,
                    ciphertext = appliedArgs.ciphertext,
                    algorithm = appliedArgs.algorithm,
                )
            KemDecapsulateResult(sharedSecret = sharedSecret).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "KEM decapsulation failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is KemDecapsulateArgs && args.privateKeyInfo != null
}

/**
 * Single-shot RFC 9180 §6.1 HPKE Mode Base encryption (`SealBase`) backed by KMS KEM encapsulation
 * with algorithm-policy enforcement for both KEM and AEAD components.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class HpkeSealCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<HpkeSealArgs, HpkeSealResult, IdkError>(
        commandId = HpkeSealCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<HpkeSealArgs>(),
        outputTypeToken = typeToken<HpkeSealResult>(),
    ),
    HpkeSealCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = HpkeSealCommand.COMMAND_ID

    override suspend fun doExecute(
        args: HpkeSealArgs,
        applyDuring: (HpkeSealArgs) -> HpkeSealArgs,
    ): IdkResult<HpkeSealResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val recipientKeyInfo =
            appliedArgs.recipientKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "recipientKeyInfo is required").asErrorResult()
        if (appliedArgs.suite.aead == HpkeAead.EXPORT_ONLY) {
            return IdkError
                .ILLEGAL_ARGUMENT_ERROR(message = "HpkeSealCommand cannot use HpkeAead.EXPORT_ONLY (0xFFFF)")
                .asErrorResult()
        }
        val tenantId = execution.sessionContext.context.tenant.tenantId
        val providerId = appliedArgs.providerId ?: recipientKeyInfo.providerId
        val keyAlias = recipientKeyInfo.alias ?: recipientKeyInfo.kid

        val requestedPurpose = appliedArgs.purpose ?: AlgorithmPurposes.KEY_AGREEMENT
        for (mandatoryPurpose in listOf(AlgorithmPurposes.KEY_AGREEMENT, AlgorithmPurposes.KEM)) {
            val kemPolicy =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = tenantId,
                        purpose = requestedPurpose,
                        secondaryPurpose = if (requestedPurpose != mandatoryPurpose) mandatoryPurpose else null,
                        algorithmId = appliedArgs.suite.hpkeKem.catalogAlgorithmId,
                        keySizeBits = appliedArgs.suite.hpkeKem.descriptor?.keySizeBits,
                        operation = HpkeSealCommand.COMMAND_ID,
                        providerId = providerId,
                        keyAlias = keyAlias,
                    ),
                )
            if (kemPolicy.isErr) {
                return kemPolicy.error.asErrorResult()
            }
        }

        val aeadCatalogId = requireNotNull(appliedArgs.suite.aead.catalogAlgorithmId)
        val aeadPolicy =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = tenantId,
                    purpose = AlgorithmPurposes.ENCRYPT,
                    algorithmId = appliedArgs.suite.aead.descriptor?.id ?: aeadCatalogId,
                    keySizeBits = appliedArgs.suite.aead.nk * 8,
                    operation = HpkeSealCommand.COMMAND_ID,
                    providerId = providerId,
                    keyAlias = keyAlias,
                ),
            )
        if (aeadPolicy.isErr) {
            return aeadPolicy.error.asErrorResult()
        }

        return try {
            val kemAlg = appliedArgs.suite.kemAlgorithm
            val sealed =
                if (kemAlg != null) {
                    val provider = providerRegistry.getProvider(providerId, null)
                    if (!provider.getCapabilities().supportsOperation(KmsProviderOperation.KEM_ENCAPSULATE) ||
                        kemAlg !in provider.getCapabilities().supportedKemAlgorithms
                    ) {
                        return IdkError
                            .UNSUPPORTED_OPERATION_ERROR(
                                operation = KmsProviderOperation.KEM_ENCAPSULATE.name,
                                reason = "Provider ${provider.id} does not support ${kemAlg.identifier} HPKE sealing",
                            ).asErrorResult()
                    }
                    HpkeModeBase.sealBase(
                        provider = provider,
                        recipientKeyInfo = recipientKeyInfo,
                        suite = appliedArgs.suite,
                        info = appliedArgs.info,
                        aad = appliedArgs.aad,
                        plaintext = appliedArgs.plaintext,
                    )
                } else {
                    val jwk = resolveDhKemJwk(providerRegistry, providerId, recipientKeyInfo, requirePrivate = false)
                    val recipientPublicBytes = extractDhKemPublicKeyBytes(appliedArgs.suite.hpkeKem, jwk)
                    HpkeModeBase.sealDhKem(
                        suite = appliedArgs.suite,
                        recipientPublicKeyBytes = recipientPublicBytes,
                        info = appliedArgs.info,
                        aad = appliedArgs.aad,
                        plaintext = appliedArgs.plaintext,
                    )
                }
            sealed.asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "HPKE seal failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is HpkeSealArgs && args.recipientKeyInfo != null
}

/**
 * Single-shot RFC 9180 §6.1 HPKE Mode Base decryption (`OpenBase`) backed by KMS KEM decapsulation
 * (for PQC/Hybrid KEMs) or DHKEM private key resolution (for classical DHKEMs), with policy enforcement.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class HpkeOpenCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<HpkeOpenArgs, HpkeOpenResult, IdkError>(
        commandId = HpkeOpenCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<HpkeOpenArgs>(),
        outputTypeToken = typeToken<HpkeOpenResult>(),
    ),
    HpkeOpenCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = HpkeOpenCommand.COMMAND_ID

    override suspend fun doExecute(
        args: HpkeOpenArgs,
        applyDuring: (HpkeOpenArgs) -> HpkeOpenArgs,
    ): IdkResult<HpkeOpenResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val recipientKeyInfo =
            appliedArgs.recipientKeyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "recipientKeyInfo is required").asErrorResult()
        if (appliedArgs.suite.aead == HpkeAead.EXPORT_ONLY) {
            return IdkError
                .ILLEGAL_ARGUMENT_ERROR(message = "HpkeOpenCommand cannot use HpkeAead.EXPORT_ONLY (0xFFFF)")
                .asErrorResult()
        }
        val tenantId = execution.sessionContext.context.tenant.tenantId
        val providerId = appliedArgs.providerId ?: recipientKeyInfo.providerId
        val keyAlias = recipientKeyInfo.alias ?: recipientKeyInfo.kid

        for (mandatoryPurpose in listOf(AlgorithmPurposes.KEY_AGREEMENT, AlgorithmPurposes.KEM)) {
            val kemPolicy =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = tenantId,
                        purpose = mandatoryPurpose,
                        algorithmId = appliedArgs.suite.hpkeKem.catalogAlgorithmId,
                        keySizeBits = appliedArgs.suite.hpkeKem.descriptor?.keySizeBits,
                        operation = HpkeOpenCommand.COMMAND_ID,
                        providerId = providerId,
                        keyAlias = keyAlias,
                    ),
                )
            if (kemPolicy.isErr) {
                return kemPolicy.error.asErrorResult()
            }
        }
        val aeadCatalogId = requireNotNull(appliedArgs.suite.aead.catalogAlgorithmId)
        val aeadPolicy =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = tenantId,
                    purpose = AlgorithmPurposes.ENCRYPT,
                    algorithmId = appliedArgs.suite.aead.descriptor?.id ?: aeadCatalogId,
                    keySizeBits = appliedArgs.suite.aead.nk * 8,
                    operation = HpkeOpenCommand.COMMAND_ID,
                    providerId = providerId,
                    keyAlias = keyAlias,
                ),
            )
        if (aeadPolicy.isErr) {
            return aeadPolicy.error.asErrorResult()
        }

        return try {
            val kemAlg = appliedArgs.suite.kemAlgorithm
            val plaintext =
                if (kemAlg != null) {
                    val provider = providerRegistry.getProvider(providerId, null)
                    if (!provider.getCapabilities().supportsOperation(KmsProviderOperation.KEM_DECAPSULATE) ||
                        kemAlg !in provider.getCapabilities().supportedKemAlgorithms
                    ) {
                        return IdkError
                            .UNSUPPORTED_OPERATION_ERROR(
                                operation = KmsProviderOperation.KEM_DECAPSULATE.name,
                                reason = "Provider ${provider.id} does not support ${kemAlg.identifier} HPKE opening",
                            ).asErrorResult()
                    }
                    HpkeModeBase.openBase(
                        provider = provider,
                        recipientKeyInfo = recipientKeyInfo,
                        encapsulatedKey = appliedArgs.encapsulatedKey,
                        suite = appliedArgs.suite,
                        info = appliedArgs.info,
                        aad = appliedArgs.aad,
                        ciphertext = appliedArgs.ciphertext,
                    )
                } else {
                    val jwk = resolveDhKemJwk(providerRegistry, providerId, recipientKeyInfo, requirePrivate = true)
                    val recipientPrivateBytes = extractDhKemPrivateKeyBytes(appliedArgs.suite.hpkeKem, jwk)
                    HpkeModeBase.openDhKem(
                        suite = appliedArgs.suite,
                        recipientPrivateKeyBytes = recipientPrivateBytes,
                        encapsulatedKey = appliedArgs.encapsulatedKey,
                        info = appliedArgs.info,
                        aad = appliedArgs.aad,
                        ciphertext = appliedArgs.ciphertext,
                    )
                }
            HpkeOpenResult(plaintext = plaintext).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "HPKE open failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is HpkeOpenArgs && args.recipientKeyInfo != null
}

private suspend fun resolveDhKemJwk(
    providerRegistry: KmsProviderRegistry,
    providerId: String?,
    keyInfo: com.sphereon.crypto.core.KeyInfoType<*>,
    requirePrivate: Boolean,
): Jwk {
    // Inline key material is authoritative; never silently fall back to keystore private key if inline material is incomplete.
    if (keyInfo.key != null) {
        val inline = CoseJoseKeyMappingService.toJoseJwk(keyInfo.key!!)
        if (requirePrivate) {
            require(inline.d != null) {
                "Inline DHKEM key does not contain private key material ('d'); omit inline key to use a managed keystore key"
            }
        }
        return inline
    }
    val provider = providerRegistry.getProvider(providerId, null)
    val lookupKeyInfo =
        KeyInfo<Jwk>(
            alias = keyInfo.alias,
            kid = keyInfo.kid,
            providerId = keyInfo.providerId ?: provider.id,
            keyVisibility = if (requirePrivate) KeyVisibility.PRIVATE else KeyVisibility.PUBLIC,
        )
    val managed = provider.getKey(lookupKeyInfo)
    return CoseJoseKeyMappingService.toJoseJwk(managed.key)
}

private fun validateDhKemJwkKeyTypeAndUsage(
    kem: HpkeKem,
    jwk: Jwk,
) {
    require(jwk.use == null || jwk.use == JwkUse.enc.value) {
        "DHKEM key must have use 'enc' (or unspecified), got '${jwk.use}'"
    }
    val keyOps = jwk.key_ops
    if (keyOps != null && keyOps.isNotEmpty()) {
        val signingOnly =
            keyOps.all {
                it == com.sphereon.crypto.core.jose.JoseKeyOperations.SIGN ||
                    it == com.sphereon.crypto.core.jose.JoseKeyOperations.VERIFY
            }
        require(!signingOnly) { "Signing-only key cannot be used for ${kem.identifier}" }
    }
    when (kem) {
        HpkeKem.DHKEM_X25519_HKDF_SHA256 ->
            require(jwk.kty == JwaKeyType.OKP && jwk.crv == JwaCurve.X25519) { "Expected OKP X25519 JWK" }
        HpkeKem.DHKEM_X448_HKDF_SHA512 ->
            require(jwk.kty == JwaKeyType.OKP && jwk.crv == JwaCurve.X448) { "Expected OKP X448 JWK" }
        HpkeKem.DHKEM_P256_HKDF_SHA256 ->
            require(jwk.kty == JwaKeyType.EC && jwk.crv == JwaCurve.P_256) { "Expected EC P-256 JWK" }
        HpkeKem.DHKEM_P384_HKDF_SHA384 ->
            require(jwk.kty == JwaKeyType.EC && jwk.crv == JwaCurve.P_384) { "Expected EC P-384 JWK" }
        HpkeKem.DHKEM_P521_HKDF_SHA512 ->
            require(jwk.kty == JwaKeyType.EC && jwk.crv == JwaCurve.P_521) { "Expected EC P-521 JWK" }
        else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
    }
}

private fun extractDhKemPublicKeyBytes(
    kem: HpkeKem,
    jwk: Jwk,
): ByteArray {
    validateDhKemJwkKeyTypeAndUsage(kem, jwk)
    return when (kem) {
        HpkeKem.DHKEM_X25519_HKDF_SHA256,
        HpkeKem.DHKEM_X448_HKDF_SHA512,
        -> {
            val raw = requireNotNull(jwk.x) { "${kem.identifier} JWK is missing 'x'" }.decodeFrom(Encoding.BASE64URL)
            require(raw.size == kem.nPk) { "Expected ${kem.nPk}-byte ${kem.identifier} public key, got ${raw.size}" }
            raw
        }
        HpkeKem.DHKEM_P256_HKDF_SHA256,
        HpkeKem.DHKEM_P384_HKDF_SHA384,
        HpkeKem.DHKEM_P521_HKDF_SHA512,
        -> {
            val x = leftPadFixed(requireNotNull(jwk.x) { "EC JWK missing 'x'" }.decodeFrom(Encoding.BASE64URL), kem.nSk)
            val y = leftPadFixed(requireNotNull(jwk.y) { "EC JWK missing 'y'" }.decodeFrom(Encoding.BASE64URL), kem.nSk)
            byteArrayOf(0x04) + x + y
        }
        else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
    }
}

private fun extractDhKemPrivateKeyBytes(
    kem: HpkeKem,
    jwk: Jwk,
): ByteArray {
    validateDhKemJwkKeyTypeAndUsage(kem, jwk)
    val rawD = requireNotNull(jwk.d) { "DHKEM private JWK is missing 'd'" }.decodeFrom(Encoding.BASE64URL)
    return if (kem == HpkeKem.DHKEM_X25519_HKDF_SHA256 || kem == HpkeKem.DHKEM_X448_HKDF_SHA512) {
        require(rawD.size == kem.nSk) { "Expected ${kem.nSk}-byte ${kem.identifier} private key, got ${rawD.size}" }
        rawD
    } else {
        require(rawD.size in 1..kem.nSk) { "Invalid ${kem.identifier} EC private scalar length ${rawD.size}" }
        leftPadFixed(rawD, kem.nSk)
    }
}

private fun leftPadFixed(
    bytes: ByteArray,
    size: Int,
): ByteArray =
    when {
        bytes.size == size -> bytes
        bytes.size < size -> ByteArray(size - bytes.size) + bytes
        else -> {
            val extra = bytes.size - size
            require((0 until extra).all { bytes[it] == 0.toByte() }) { "Coordinate/scalar exceeds $size bytes" }
            bytes.copyOfRange(extra, bytes.size)
        }
    }
