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
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.core.api.session.commandStage
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.kms.KmsProviderOperation
import com.sphereon.crypto.core.kms.KmsProviderRegistry
import com.sphereon.crypto.core.kms.command.CreateCompositeSignatureArgs
import com.sphereon.crypto.core.kms.command.CreateCompositeSignatureCommand
import com.sphereon.crypto.core.kms.command.CreateCompositeSignatureResult
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyArgs
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyCommand
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyResult
import com.sphereon.crypto.core.kms.command.VerifyCompositeSignatureArgs
import com.sphereon.crypto.core.kms.command.VerifyCompositeSignatureCommand
import com.sphereon.crypto.core.kms.command.VerifyCompositeSignatureResult
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.KeyReferenceStore
import com.sphereon.crypto.key.persistence.NoOpKeyReferenceStore
import com.sphereon.crypto.kms.CompositeSignatureEngine
import kotlinx.coroutines.CancellationException
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluationRequest
import com.sphereon.crypto.core.agility.AlgorithmPolicyService
import com.sphereon.crypto.core.agility.AlgorithmPurposes
import com.sphereon.crypto.core.agility.CryptoAssetInspector
import com.sphereon.crypto.core.agility.PermissiveAlgorithmPolicyService
import com.sphereon.crypto.core.kms.requireManagedSigningKeySelection
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.kms.command.CreateRawSignatureArgs
import com.sphereon.crypto.core.kms.command.CreateRawSignatureCommand
import com.sphereon.crypto.core.kms.command.CreateRawSignatureResult
import com.sphereon.crypto.core.kms.command.SignDigestArgs
import com.sphereon.crypto.core.kms.command.SignDigestCommand
import com.sphereon.crypto.core.kms.command.SignDigestResult
import com.sphereon.crypto.core.kms.command.VerifyDigestArgs
import com.sphereon.crypto.core.kms.command.VerifyDigestCommand
import com.sphereon.crypto.core.kms.command.VerifyDigestResult
import com.sphereon.crypto.core.kms.command.VerifyRawSignatureArgs
import com.sphereon.crypto.core.kms.command.VerifyRawSignatureCommand
import com.sphereon.crypto.core.kms.command.VerifyRawSignatureResult
import com.sphereon.crypto.core.sign.requireSigningKeyCompatible
import com.sphereon.crypto.jose.jws.command.hasResolvedPublicJwkVerificationMaterial
import com.sphereon.crypto.jose.jws.command.verifyResolvedPublicJwkSignature
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Implementation of CreateRawSignatureCommand.
 * Creates a raw digital signature using the specified key and input data.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class CreateRawSignatureCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<CreateRawSignatureArgs, CreateRawSignatureResult, IdkError>(
        commandId = CreateRawSignatureCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<CreateRawSignatureArgs>(),
        outputTypeToken = typeToken<CreateRawSignatureResult>(),
    ),
    CreateRawSignatureCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = CreateRawSignatureCommand.COMMAND_ID

    override suspend fun doExecute(
        args: CreateRawSignatureArgs,
        applyDuring: (CreateRawSignatureArgs) -> CreateRawSignatureArgs,
    ): IdkResult<CreateRawSignatureResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()

        log.debug("Creating raw signature with key: ${keyInfo.kid ?: keyInfo.alias ?: "unknown"}")

        val inspected = CryptoAssetInspector.inspectKeyInfo(keyInfo)
        if (inspected.algorithmId != null) {
            val policyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = execution.sessionContext.context.tenant.tenantId,
                        purpose = AlgorithmPurposes.SIGN,
                        algorithmId = inspected.algorithmId,
                        keySizeBits = inspected.keySizeBits,
                        operation = CreateRawSignatureCommand.COMMAND_ID,
                        providerId = keyInfo.providerId,
                        keyAlias = keyInfo.alias ?: keyInfo.kid,
                    ),
                )
            if (policyCheck.isErr) {
                return policyCheck.error.asErrorResult()
            }
        }

        return try {
            val requestedAlgorithm = keyInfo.signatureAlgorithm ?: keyInfo.key?.getSignatureAlgorithm()
            // Metadata-only selectors are resolved and policy-checked by the provider after the
            // managed key has been selected. Applying the inline-material guard here would reject
            // valid alias-only/kid-only selectors that intentionally carry no keyType metadata.
            if (keyInfo.key != null) {
                requestedAlgorithm?.let { keyInfo.requireSigningKeyCompatible(it) }
            }
            val provider =
                if (keyInfo.providerId != null || keyInfo.key != null || (keyInfo.alias == null && keyInfo.kid == null)) {
                    // An explicit provider remains authoritative. In particular, do not hide a
                    // bad provider id by searching another tenant provider.
                    providerRegistry.getProvider(keyInfo.providerId, requestedAlgorithm)
                } else {
                    resolveManagedSigningProvider(keyInfo)
                }
            provider.requireManagedSigningKeySelection(keyInfo)
            if (inspected.algorithmId == null && (keyInfo.alias != null || keyInfo.kid != null)) {
                val resolved =
                    runCatching {
                        provider.getKey(
                            KeyInfo<KeyType>(
                                providerId = provider.id,
                                alias = keyInfo.alias,
                                kid = if (keyInfo.alias == null) keyInfo.kid else null,
                                keyVisibility = KeyVisibility.PUBLIC,
                            ),
                        )
                    }.getOrNull()
                val resolvedInspection = resolved?.let { CryptoAssetInspector.inspectKeyInfo(it) }
                if (resolvedInspection?.algorithmId != null) {
                    val policyCheck =
                        algorithmPolicyService.enforce(
                            AlgorithmPolicyEvaluationRequest(
                                tenantId = execution.sessionContext.context.tenant.tenantId,
                                purpose = AlgorithmPurposes.SIGN,
                                algorithmId = resolvedInspection.algorithmId,
                                keySizeBits = resolvedInspection.keySizeBits,
                                operation = CreateRawSignatureCommand.COMMAND_ID,
                                providerId = provider.id,
                                keyAlias = keyInfo.alias ?: keyInfo.kid,
                            ),
                        )
                    if (policyCheck.isErr) {
                        return policyCheck.error.asErrorResult()
                    }
                }
            }
            val signature = provider.createRawSignature(keyInfo, appliedArgs.input, appliedArgs.requireX5Chain)
            log.debug("Signature created successfully, length: ${signature.size} bytes")
            CreateRawSignatureResult(signature).asOkResult()
        } catch (expected: CancellationException) {
            throw expected
        } catch (expected: Exception) {
            log.warn("Failed to create signature: ${expected.message}")
            IdkError.fromString(message = "Failed to create signature: ${expected.message}", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is CreateRawSignatureArgs && args.keyInfo != null

    /**
     * Find the tenant provider that owns a keyless selector. The selector is probed with public
     * visibility only and the returned key material is deliberately discarded; the original
     * alias/kid-only selector is passed to the provider for the actual KMS signing operation.
     */
    private suspend fun resolveManagedSigningProvider(keyInfo: KeyInfoType<*>): com.sphereon.crypto.core.kms.KmsProvider {
        val selector =
            KeyInfo<KeyType>(
                alias = keyInfo.alias,
                kid = if (keyInfo.alias == null) keyInfo.kid else null,
                keyVisibility = KeyVisibility.PUBLIC,
                signatureAlgorithm = keyInfo.signatureAlgorithm,
                keyType = keyInfo.keyType,
            )
        val tried = mutableListOf<String>()
        var lastError: Exception? = null
        for (providerId in providerRegistry.getProviderIds()) {
            tried += providerId
            try {
                val provider = providerRegistry.getProviderById(providerId)
                provider.getKey(selector.copy(providerId = providerId))
                return provider
            } catch (expected: Exception) {
                lastError = expected
            }
        }
        throw IllegalArgumentException(
            "Could not find signing key for alias '${keyInfo.alias}' or kid '${keyInfo.kid}' in registered providers ${tried.joinToString()}",
            lastError,
        )
    }
}

/**
 * Implementation of VerifyRawSignatureCommand.
 * Verifies a raw digital signature against the provided input.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class VerifyRawSignatureCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<VerifyRawSignatureArgs, VerifyRawSignatureResult, IdkError>(
        commandId = VerifyRawSignatureCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<VerifyRawSignatureArgs>(),
        outputTypeToken = typeToken<VerifyRawSignatureResult>(),
    ),
    VerifyRawSignatureCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = VerifyRawSignatureCommand.COMMAND_ID

    override suspend fun doExecute(
        args: VerifyRawSignatureArgs,
        applyDuring: (VerifyRawSignatureArgs) -> VerifyRawSignatureArgs,
    ): IdkResult<VerifyRawSignatureResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()

        log.debug("Verifying raw signature with key: ${keyInfo.kid ?: keyInfo.alias ?: "unknown"}")

        val inspected = CryptoAssetInspector.inspectKeyInfo(keyInfo)
        if (inspected.algorithmId != null) {
            val policyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = execution.sessionContext.context.tenant.tenantId,
                        purpose = AlgorithmPurposes.VERIFY,
                        algorithmId = inspected.algorithmId,
                        keySizeBits = inspected.keySizeBits,
                        operation = VerifyRawSignatureCommand.COMMAND_ID,
                        providerId = keyInfo.providerId,
                        keyAlias = keyInfo.alias ?: keyInfo.kid,
                    ),
                )
            if (policyCheck.isErr) {
                return policyCheck.error.asErrorResult()
            }
        }

        return try {
            val isValid =
                if (keyInfo.hasResolvedPublicJwkVerificationMaterial()) {
                    commandStage("kms.verify.resolved-public-key") {
                        verifyResolvedPublicJwkSignature(
                            keyInfo = keyInfo,
                            headerAlg = null,
                            input = appliedArgs.input,
                            signature = appliedArgs.signature,
                        )
                    }
                } else {
                    val provider = commandStage("kms.verify.provider-lookup") {
                        providerRegistry.getProvider(keyInfo.providerId, keyInfo.signatureAlgorithm)
                    }
                    if (inspected.algorithmId == null && (keyInfo.alias != null || keyInfo.kid != null)) {
                        val resolved =
                            runCatching {
                                provider.getKey(
                                    KeyInfo<KeyType>(
                                        providerId = provider.id,
                                        alias = keyInfo.alias,
                                        kid = if (keyInfo.alias == null) keyInfo.kid else null,
                                        keyVisibility = KeyVisibility.PUBLIC,
                                    ),
                                )
                            }.getOrNull()
                        val resolvedInspection = resolved?.let { CryptoAssetInspector.inspectKeyInfo(it) }
                        if (resolvedInspection?.algorithmId != null) {
                            val policyCheck =
                                algorithmPolicyService.enforce(
                                    AlgorithmPolicyEvaluationRequest(
                                        tenantId = execution.sessionContext.context.tenant.tenantId,
                                        purpose = AlgorithmPurposes.VERIFY,
                                        algorithmId = resolvedInspection.algorithmId,
                                        keySizeBits = resolvedInspection.keySizeBits,
                                        operation = VerifyRawSignatureCommand.COMMAND_ID,
                                        providerId = provider.id,
                                        keyAlias = keyInfo.alias ?: keyInfo.kid,
                                    ),
                                )
                            if (policyCheck.isErr) {
                                return policyCheck.error.asErrorResult()
                            }
                        }
                    }
                    commandStage("kms.verify.provider-verification") {
                        provider.isValidRawSignature(keyInfo, appliedArgs.input, appliedArgs.signature)
                    }
                }
            log.debug("Signature verification result: $isValid")
            VerifyRawSignatureResult(isValid).asOkResult()
        } catch (expected: Exception) {
            log.warn("Failed to verify signature: ${expected.message}")
            IdkError.fromString(message = "Failed to verify signature: ${expected.message}", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is VerifyRawSignatureArgs && args.keyInfo != null
}

/**
 * Implementation of SignDigestCommand.
 * Creates a signature over a caller-supplied digest or scalar.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class SignDigestCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<SignDigestArgs, SignDigestResult, IdkError>(
        commandId = SignDigestCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<SignDigestArgs>(),
        outputTypeToken = typeToken<SignDigestResult>(),
    ),
    SignDigestCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = SignDigestCommand.COMMAND_ID

    override suspend fun doExecute(
        args: SignDigestArgs,
        applyDuring: (SignDigestArgs) -> SignDigestArgs,
    ): IdkResult<SignDigestResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()
        val signatureAlgorithm =
            appliedArgs.signatureAlgorithm ?: keyInfo.signatureAlgorithm
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "signatureAlgorithm is required").asErrorResult()
        if (appliedArgs.digest.isEmpty()) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "digest is required").asErrorResult()
        }

        val inspected = CryptoAssetInspector.inspectKeyInfo(keyInfo, signatureAlgorithm)
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    purpose = AlgorithmPurposes.SIGN,
                    algorithmId = inspected.algorithmId ?: signatureAlgorithm.serialName,
                    keySizeBits = inspected.keySizeBits,
                    operation = SignDigestCommand.COMMAND_ID,
                    providerId = keyInfo.providerId,
                    keyAlias = keyInfo.alias ?: keyInfo.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            // Resolve an explicitly selected provider without filtering by algorithm first. The
            // command owns capability validation and must return UNSUPPORTED_OPERATION when that
            // provider is known but does not advertise the requested algorithm; asking the
            // registry for both values turns the same condition into a generic PKI/CRYPTO_ERROR.
            val provider =
                keyInfo.providerId?.let { providerRegistry.getProviderById(it) }
                    ?: providerRegistry.getProvider(alg = signatureAlgorithm)
            if (!provider.getCapabilities().supportsOperation(KmsProviderOperation.SIGN_DIGEST)) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.SIGN_DIGEST.name,
                        reason = "Provider ${provider.id} does not advertise digest signing",
                    ).asErrorResult()
            }
            if (!provider.supportsSignatureAlgorithm(KmsProviderOperation.SIGN_DIGEST, signatureAlgorithm)) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.SIGN_DIGEST.name,
                        reason = "Provider ${provider.id} does not advertise digest signing for $signatureAlgorithm",
                    ).asErrorResult()
            }
            provider.requireManagedSigningKeySelection(keyInfo)
            val signature =
                provider.signDigest(
                    keyInfo = keyInfo,
                    digest = appliedArgs.digest,
                    signatureAlgorithm = signatureAlgorithm,
                    signatureEncoding = appliedArgs.signatureEncoding,
                    requireX5Chain = appliedArgs.requireX5Chain,
                )
            SignDigestResult(signature).asOkResult()
        } catch (expected: Exception) {
            log.warn("Failed to create digest signature: ${expected.message}")
            IdkError
                .fromString(
                    message = "Failed to create digest signature: ${expected.message}",
                    code = "CRYPTO_ERROR",
                    exception = expected,
                ).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is SignDigestArgs && args.keyInfo != null && args.digest.isNotEmpty()
}

/**
 * Implementation of VerifyDigestCommand.
 * Verifies a signature over a caller-supplied digest or scalar.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class VerifyDigestCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<VerifyDigestArgs, VerifyDigestResult, IdkError>(
        commandId = VerifyDigestCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<VerifyDigestArgs>(),
        outputTypeToken = typeToken<VerifyDigestResult>(),
    ),
    VerifyDigestCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = VerifyDigestCommand.COMMAND_ID

    override suspend fun doExecute(
        args: VerifyDigestArgs,
        applyDuring: (VerifyDigestArgs) -> VerifyDigestArgs,
    ): IdkResult<VerifyDigestResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()
        val signatureAlgorithm =
            appliedArgs.signatureAlgorithm ?: keyInfo.signatureAlgorithm
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "signatureAlgorithm is required").asErrorResult()
        if (appliedArgs.digest.isEmpty()) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "digest is required").asErrorResult()
        }
        if (appliedArgs.signature.isEmpty()) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "signature is required").asErrorResult()
        }

        val inspected = CryptoAssetInspector.inspectKeyInfo(keyInfo, signatureAlgorithm)
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    purpose = AlgorithmPurposes.VERIFY,
                    algorithmId = inspected.algorithmId ?: signatureAlgorithm.serialName,
                    keySizeBits = inspected.keySizeBits,
                    operation = VerifyDigestCommand.COMMAND_ID,
                    providerId = keyInfo.providerId,
                    keyAlias = keyInfo.alias ?: keyInfo.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            // See SignDigestCommandImpl: keep provider lookup separate from operation/algorithm
            // capability reporting so callers receive a stable unsupported-operation error.
            val provider =
                keyInfo.providerId?.let { providerRegistry.getProviderById(it) }
                    ?: providerRegistry.getProvider(alg = signatureAlgorithm)
            if (!provider.getCapabilities().supportsOperation(KmsProviderOperation.VERIFY_DIGEST)) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.VERIFY_DIGEST.name,
                        reason = "Provider ${provider.id} does not advertise digest verification",
                    ).asErrorResult()
            }
            if (!provider.supportsSignatureAlgorithm(KmsProviderOperation.VERIFY_DIGEST, signatureAlgorithm)) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = KmsProviderOperation.VERIFY_DIGEST.name,
                        reason = "Provider ${provider.id} does not advertise digest verification for $signatureAlgorithm",
                    ).asErrorResult()
            }
            val isValid =
                provider.verifyDigest(
                    keyInfo = keyInfo,
                    digest = appliedArgs.digest,
                    signature = appliedArgs.signature,
                    signatureAlgorithm = signatureAlgorithm,
                    signatureEncoding = appliedArgs.signatureEncoding,
                )
            VerifyDigestResult(isValid).asOkResult()
        } catch (expected: Exception) {
            log.warn("Failed to verify digest signature: ${expected.message}")
            IdkError
                .fromString(
                    message = "Failed to verify digest signature: ${expected.message}",
                    code = "CRYPTO_ERROR",
                    exception = expected,
                ).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean =
        args is VerifyDigestArgs &&
            args.keyInfo != null &&
            args.digest.isNotEmpty() &&
            args.signature.isNotEmpty()
}

private fun com.sphereon.crypto.core.kms.KmsProvider.supportsSignatureAlgorithm(
    operation: KmsProviderOperation,
    signatureAlgorithm: com.sphereon.crypto.core.generic.SignatureAlgorithm,
): Boolean {
    val capability = getCapabilities().getOperationCapability(operation) ?: return false
    return capability.supported &&
        (
            capability.signatureAlgorithms.isEmpty() ||
                capability.signatureAlgorithms.contains(signatureAlgorithm)
        )
}

/**
 * Generates a PQ/T composite signature keypair and persists the private key material inside the
 * selected KMS provider's keystore (never returning raw private keys to REST callers).
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GenerateCompositeKeyCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val keyReferenceStore: KeyReferenceStore,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<GenerateCompositeKeyArgs, GenerateCompositeKeyResult, IdkError>(
        commandId = GenerateCompositeKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GenerateCompositeKeyArgs>(),
        outputTypeToken = typeToken<GenerateCompositeKeyResult>(),
    ),
    GenerateCompositeKeyCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
        algorithmPolicyService: AlgorithmPolicyService,
    ) : this(execution, providerRegistry, NoOpKeyReferenceStore(), algorithmPolicyService)

    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, NoOpKeyReferenceStore(), PermissiveAlgorithmPolicyService())

    override val commandId: String get() = GenerateCompositeKeyCommand.COMMAND_ID

    @OptIn(ExperimentalUuidApi::class)
    override suspend fun doExecute(
        args: GenerateCompositeKeyArgs,
        applyDuring: (GenerateCompositeKeyArgs) -> GenerateCompositeKeyArgs,
    ): IdkResult<GenerateCompositeKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val tenantId = execution.sessionContext.context.tenant.tenantId
        val requestedPurpose = appliedArgs.purpose ?: AlgorithmPurposes.KEY_GENERATION
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = tenantId,
                    purpose = requestedPurpose,
                    secondaryPurpose = if (requestedPurpose != AlgorithmPurposes.KEY_GENERATION) AlgorithmPurposes.KEY_GENERATION else null,
                    algorithmId = appliedArgs.algorithm.identifier,
                    keySizeBits = appliedArgs.algorithm.descriptor?.keySizeBits,
                    operation = GenerateCompositeKeyCommand.COMMAND_ID,
                    providerId = appliedArgs.providerId,
                    keyAlias = appliedArgs.alias,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            val provider = providerRegistry.getProvider(appliedArgs.providerId, null)
            val isSoftwareProvider =
                provider.kmsProviderType == com.sphereon.crypto.core.kms.PredefinedKmsProviderTypes.SOFTWARE.kmsProviderType
            if (appliedArgs.keyVisibility == KeyVisibility.PRIVATE && !isSoftwareProvider) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = "GENERATE_COMPOSITE_KEY",
                        reason =
                            "Private key exposure during composite key generation (keyVisibility=PRIVATE) is only supported by software KMS providers, not '${provider.id}' (${provider.kmsProviderType})",
                    ).asErrorResult()
            }
            val kp = CompositeSignatureEngine.generateKeyPair(appliedArgs.algorithm)
            val generatedId = Uuid.random().toString()
            val alias = appliedArgs.alias?.takeIf { it.isNotBlank() } ?: "composite-${appliedArgs.algorithm.name.lowercase()}-$generatedId"
            val kid = generatedId
            val privateJwk =
                Jwk.Builder()
                    .withKty(JwaKeyType.AKP)
                    .withKid(kid)
                    .withUse(JwkUse.sig.value)
                    .withPub(kp.publicKeyBytes.encodeToBase64Url())
                    .withPriv(kp.privateKeyBytes.encodeToBase64Url())
                    .build()
            val stored =
                provider.storeKey(
                    keyInfo =
                        ResolvedKeyInfo(
                            key = privateJwk,
                            kid = kid,
                            alias = alias,
                            providerId = provider.id,
                            keyVisibility = KeyVisibility.PRIVATE,
                            keyType = KeyTypeMapping.AKP,
                        ),
                    providerId = provider.id,
                    alias = alias,
                    certChain = null,
                )
            if (!provider.maintainsKeyReferenceIndex && keyReferenceStore.isAvailable) {
                runCatching {
                    val record = KeyReferenceRecord.fromManagedKey(stored, tenantId = tenantId)
                    keyReferenceStore.upsert(record)
                }
            }
            val returnedPrivateKey =
                if (isSoftwareProvider && appliedArgs.keyVisibility == KeyVisibility.PRIVATE) {
                    kp.privateKeyBytes.copyOf()
                } else {
                    null
                }
            kp.privateKeyBytes.fill(0)
            GenerateCompositeKeyResult(
                alias = stored.alias,
                kid = stored.kid ?: kid,
                providerId = stored.providerId,
                algorithm = appliedArgs.algorithm,
                publicKeyBytes = kp.publicKeyBytes,
                privateKeyBytes = returnedPrivateKey,
            ).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "Composite key generation failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is GenerateCompositeKeyArgs
}

/**
 * Signs [CreateCompositeSignatureArgs.input] using a KMS-managed composite signing key.
 * Inline private key material is rejected so private keys never traverse external HTTP boundaries.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class CreateCompositeSignatureCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<CreateCompositeSignatureArgs, CreateCompositeSignatureResult, IdkError>(
        commandId = CreateCompositeSignatureCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<CreateCompositeSignatureArgs>(),
        outputTypeToken = typeToken<CreateCompositeSignatureResult>(),
    ),
    CreateCompositeSignatureCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = CreateCompositeSignatureCommand.COMMAND_ID

    override suspend fun doExecute(
        args: CreateCompositeSignatureArgs,
        applyDuring: (CreateCompositeSignatureArgs) -> CreateCompositeSignatureArgs,
    ): IdkResult<CreateCompositeSignatureResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()
        if (keyInfo.key != null) {
            return IdkError
                .ILLEGAL_ARGUMENT_ERROR(message = "Composite signing requires a managed KMS key selector (alias or kid); inline key material is not accepted")
                .asErrorResult()
        }
        val tenantId = execution.sessionContext.context.tenant.tenantId
        val requestedPurpose = appliedArgs.purpose ?: AlgorithmPurposes.SIGN
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = tenantId,
                    purpose = requestedPurpose,
                    secondaryPurpose = if (requestedPurpose != AlgorithmPurposes.SIGN) AlgorithmPurposes.SIGN else null,
                    algorithmId = appliedArgs.algorithm.identifier,
                    keySizeBits = appliedArgs.algorithm.descriptor?.keySizeBits,
                    operation = CreateCompositeSignatureCommand.COMMAND_ID,
                    providerId = appliedArgs.providerId ?: keyInfo.providerId,
                    keyAlias = keyInfo.alias ?: keyInfo.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            val provider = providerRegistry.getProvider(appliedArgs.providerId ?: keyInfo.providerId, null)
            val managed =
                provider.getKey(
                    KeyInfo<Jwk>(
                        alias = keyInfo.alias,
                        kid = keyInfo.kid,
                        providerId = keyInfo.providerId ?: provider.id,
                        keyVisibility = KeyVisibility.PRIVATE,
                        keyType = KeyTypeMapping.AKP,
                    ),
                )
            val jwk = CoseJoseKeyMappingService.toJoseJwk(managed.key)
            require(jwk.kty == JwaKeyType.AKP) { "Composite signing requires a kty=AKP managed key" }
            require(jwk.use == null || jwk.use == JwkUse.sig.value) { "Composite signing key must have use 'sig', got '${jwk.use}'" }
            val pubBytes = jwk.pub?.decodeFrom(Encoding.BASE64URL)
            if (pubBytes != null) {
                require(pubBytes.size == appliedArgs.algorithm.totalPublicKeyBytes) {
                    "Managed key public length ${pubBytes.size} does not match ${appliedArgs.algorithm.identifier} (${appliedArgs.algorithm.totalPublicKeyBytes} bytes)"
                }
            }
            val privBytes =
                jwk.priv?.decodeFrom(Encoding.BASE64URL)
                    ?: throw IllegalArgumentException("Managed composite key is missing private material ('priv')")
            val sig = CompositeSignatureEngine.sign(appliedArgs.algorithm, privBytes, appliedArgs.input)
            privBytes.fill(0)
            CreateCompositeSignatureResult(algorithm = appliedArgs.algorithm, signature = sig).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "Composite signature creation failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is CreateCompositeSignatureArgs && args.keyInfo != null
}

/**
 * Verifies a PQ/T composite signature against either raw [VerifyCompositeSignatureArgs.publicKeyBytes]
 * or a KMS-managed public key referenced by [VerifyCompositeSignatureArgs.keyInfo], enforcing
 * [AlgorithmPolicyService] verification rules (including `enforceVerificationAcceptList`).
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class VerifyCompositeSignatureCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<VerifyCompositeSignatureArgs, VerifyCompositeSignatureResult, IdkError>(
        commandId = VerifyCompositeSignatureCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<VerifyCompositeSignatureArgs>(),
        outputTypeToken = typeToken<VerifyCompositeSignatureResult>(),
    ),
    VerifyCompositeSignatureCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
    ) : this(execution, providerRegistry, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = VerifyCompositeSignatureCommand.COMMAND_ID

    override suspend fun doExecute(
        args: VerifyCompositeSignatureArgs,
        applyDuring: (VerifyCompositeSignatureArgs) -> VerifyCompositeSignatureArgs,
    ): IdkResult<VerifyCompositeSignatureResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val policyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    purpose = AlgorithmPurposes.VERIFY,
                    algorithmId = appliedArgs.algorithm.identifier,
                    keySizeBits = appliedArgs.algorithm.descriptor?.keySizeBits,
                    operation = VerifyCompositeSignatureCommand.COMMAND_ID,
                    providerId = appliedArgs.providerId ?: appliedArgs.keyInfo?.providerId,
                    keyAlias = appliedArgs.keyInfo?.alias ?: appliedArgs.keyInfo?.kid,
                ),
            )
        if (policyCheck.isErr) {
            return policyCheck.error.asErrorResult()
        }

        return try {
            val publicKeyBytes =
                appliedArgs.publicKeyBytes
                    ?: run {
                        val keyInfo =
                            appliedArgs.keyInfo
                                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Either publicKey or keyInfo is required").asErrorResult()
                        val provider = providerRegistry.getProvider(appliedArgs.providerId ?: keyInfo.providerId, null)
                        val managed =
                            provider.getKey(
                                KeyInfo<Jwk>(
                                    alias = keyInfo.alias,
                                    kid = keyInfo.kid,
                                    providerId = keyInfo.providerId ?: provider.id,
                                    keyVisibility = KeyVisibility.PUBLIC,
                                    keyType = KeyTypeMapping.AKP,
                                ),
                            )
                        val jwk = CoseJoseKeyMappingService.toJoseJwk(managed.key)
                        require(jwk.kty == JwaKeyType.AKP) { "Composite verification requires a kty=AKP key" }
                        require(jwk.use == null || jwk.use == JwkUse.sig.value) { "Composite verification key must have use 'sig', got '${jwk.use}'" }
                        jwk.pub?.decodeFrom(Encoding.BASE64URL)
                            ?: throw IllegalArgumentException("Managed composite key is missing public material ('pub')")
                    }
            val isValid =
                CompositeSignatureEngine.verify(
                    algorithm = appliedArgs.algorithm,
                    publicKeyBytes = publicKeyBytes,
                    message = appliedArgs.input,
                    signature = appliedArgs.signature,
                )
            VerifyCompositeSignatureResult(isValid = isValid).asOkResult()
        } catch (expected: Exception) {
            if (expected is CancellationException) throw expected
            IdkError.fromString(message = "Composite signature verification failed", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean =
        args is VerifyCompositeSignatureArgs && (args.publicKeyBytes != null || args.keyInfo != null)
}
