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

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.asErrorResult
import com.sphereon.core.api.asOkResult
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorException
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.ManagedKeyReference
import com.sphereon.crypto.core.ManagedKeyReferenceFilter
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluationRequest
import com.sphereon.crypto.core.agility.AlgorithmPolicyService
import com.sphereon.crypto.core.agility.AlgorithmPurposes
import com.sphereon.crypto.core.agility.CryptoAssetInspector
import com.sphereon.crypto.core.agility.PermissiveAlgorithmPolicyService
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.kms.KmsProviderRegistry
import com.sphereon.crypto.core.kms.ManagedKeyStoreService
import com.sphereon.crypto.core.kms.command.DeleteKeyArgs
import com.sphereon.crypto.core.kms.command.DeleteKeyCommand
import com.sphereon.crypto.core.kms.command.DeleteKeyResult
import com.sphereon.crypto.core.kms.command.GenerateKeyArgs
import com.sphereon.crypto.core.kms.command.GenerateKeyCommand
import com.sphereon.crypto.core.kms.command.GenerateKeyResult
import com.sphereon.crypto.core.kms.command.GetKeyArgs
import com.sphereon.crypto.core.kms.command.GetKeyCommand
import com.sphereon.crypto.core.kms.command.GetKeyResult
import com.sphereon.crypto.core.kms.command.ListKeysArgs
import com.sphereon.crypto.core.kms.command.ListKeysCommand
import com.sphereon.crypto.core.kms.command.ListKeysResult
import com.sphereon.crypto.core.kms.command.StoreKeyArgs
import com.sphereon.crypto.core.kms.command.StoreKeyCommand
import com.sphereon.crypto.core.kms.command.StoreKeyResult
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.KeyReferenceResolutionException
import com.sphereon.crypto.key.persistence.KeyReferenceStore
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Implementation of GenerateKeyCommand.
 * Generates a new cryptographic key pair and indexes it in the key reference store
 * if persistence is available.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GenerateKeyCommandImpl(
    execution: SessionExecution,
    private val providerRegistry: KmsProviderRegistry,
    private val keyReferenceStore: KeyReferenceStore,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<GenerateKeyArgs, GenerateKeyResult, IdkError>(
        commandId = GenerateKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GenerateKeyArgs>(),
        outputTypeToken = typeToken<GenerateKeyResult>(),
    ),
    GenerateKeyCommand {
    constructor(
        execution: SessionExecution,
        providerRegistry: KmsProviderRegistry,
        keyReferenceStore: KeyReferenceStore,
    ) : this(execution, providerRegistry, keyReferenceStore, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = GenerateKeyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GenerateKeyArgs,
        applyDuring: (GenerateKeyArgs) -> GenerateKeyArgs,
    ): IdkResult<GenerateKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)

        log.debug("Generating key with provider: ${appliedArgs.providerId ?: "default"}, alias: ${appliedArgs.alias ?: "none"}")

        run {
            val effectiveAlgId =
                appliedArgs.alg?.let { it.descriptor?.id ?: it.serialName }
                    ?: if (appliedArgs.use == com.sphereon.crypto.core.jose.JwkUse.enc) {
                        "A256GCM"
                    } else {
                        SignatureAlgorithm.ECDSA_SHA256.descriptor?.id ?: SignatureAlgorithm.ECDSA_SHA256.serialName
                    }
            val effectiveKeyBits =
                appliedArgs.alg?.descriptor?.keySizeBits
                    ?: if (appliedArgs.use == com.sphereon.crypto.core.jose.JwkUse.enc) {
                        256
                    } else {
                        SignatureAlgorithm.ECDSA_SHA256.descriptor?.keySizeBits
                    }
            val tenantId = execution.sessionContext.context.tenant.tenantId
            val primaryPurpose = appliedArgs.binding?.purpose ?: AlgorithmPurposes.KEY_GENERATION
            val secondaryPurpose = if (primaryPurpose != AlgorithmPurposes.KEY_GENERATION) AlgorithmPurposes.KEY_GENERATION else null
            val policyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = tenantId,
                        purpose = primaryPurpose,
                        secondaryPurpose = secondaryPurpose,
                        algorithmId = effectiveAlgId,
                        keySizeBits = effectiveKeyBits,
                        operation = GenerateKeyCommand.COMMAND_ID,
                        providerId = appliedArgs.providerId,
                        keyAlias = appliedArgs.alias,
                    ),
                )
            if (policyCheck.isErr) {
                return policyCheck.error.asErrorResult()
            }
        }

        return try {
            val provider = providerRegistry.getProvider(appliedArgs.providerId, appliedArgs.alg)
            val requestedVisibility = appliedArgs.keyVisibility ?: com.sphereon.crypto.core.KeyVisibility.PUBLIC
            if (requestedVisibility == com.sphereon.crypto.core.KeyVisibility.PRIVATE &&
                provider.kmsProviderType != com.sphereon.crypto.core.kms.PredefinedKmsProviderTypes.SOFTWARE.kmsProviderType
            ) {
                return IdkError
                    .UNSUPPORTED_OPERATION_ERROR(
                        operation = "GENERATE_KEY",
                        reason =
                            "Private key exposure during key generation (keyVisibility=PRIVATE) is only supported by software KMS providers, not '${provider.id}' (${provider.kmsProviderType})",
                    ).asErrorResult()
            }
            val keyPair =
                provider.generateKeyAsync(
                    alias = appliedArgs.alias,
                    use = appliedArgs.use,
                    keyOperations = appliedArgs.keyOperations,
                    alg = appliedArgs.alg,
                    certificateOptions = null,
                    keyVisibility = requestedVisibility,
                )
            log.debug("Key generated successfully: ${keyPair.kid ?: keyPair.alias ?: "unknown"}")
            // A provider that wrote the authoritative index row itself is not indexed again here.
            // Repeating the write under the provider id the returned key reports is what produced a
            // second row for one key whenever that provider answers to more than one id.
            if (!provider.maintainsKeyReferenceIndex) {
                indexGeneratedKey(keyPair, appliedArgs.walletUnitId, appliedArgs.binding)
            } else {
                appliedArgs.binding?.let { bindSelfIndexedKey(keyPair, it) }
            }
            GenerateKeyResult(
                keyPair = keyPair,
                keyReference =
                    ManagedKeyReference(
                        alias = keyPair.alias,
                        kid = keyPair.kid,
                        providerId = keyPair.providerId,
                        signatureAlgorithm = appliedArgs.alg,
                        keyVisibility = appliedArgs.keyVisibility,
                        walletUnitId = appliedArgs.walletUnitId,
                        bindings = listOfNotNull(appliedArgs.binding),
                    ),
            ).asOkResult()
        } catch (expected: Exception) {
            log.warn("Key generation failed: ${expected.message}")
            IdkError.fromString(message = "Key generation failed: ${expected.message}", code = "CRYPTO_ERROR", exception = expected).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is GenerateKeyArgs

    /**
     * A provider that writes its own index row does not know the binding, so it is added to that
     * row afterwards. The row can live under the provider's internal address, so the alias is tried
     * with the reported provider id first and then on its own. A key whose binding could not be
     * recorded stays a general tenant key, which is the narrower visibility.
     */
    private suspend fun bindSelfIndexedKey(
        keyPair: com.sphereon.crypto.core.generic.ManagedKeyPair,
        binding: com.sphereon.crypto.core.KeyBinding,
    ) {
        if (!keyReferenceStore.isAvailable) {
            return
        }
        try {
            val tenantId = execution.sessionContext.context.tenant.tenantId
            val alias = keyPair.alias ?: return
            val reference =
                keyReferenceStore.findByAlias(tenantId, alias, keyPair.providerId).getOrElse { null }
                    ?: keyReferenceStore.findByAlias(tenantId, alias, null).getOrElse { null }
            if (reference == null) {
                log.warn("Generated key '$alias' has no reference row to bind to ${binding.scope.value}")
                return
            }
            val bound = keyReferenceStore.addBinding(tenantId, reference.id, binding)
            if (bound.isErr) {
                log.warn("Failed to bind generated key '$alias' to ${binding.scope.value}: ${bound.error.code}")
            }
        } catch (expected: Exception) {
            log.warn("Failed to bind generated key to ${binding.scope.value}: ${expected.message}")
        }
    }

    /** Index the generated key in the reference store. Silently skips if persistence is unavailable. */
    private suspend fun indexGeneratedKey(
        keyPair: com.sphereon.crypto.core.generic.ManagedKeyPair,
        walletUnitId: String?,
        binding: com.sphereon.crypto.core.KeyBinding?,
    ) {
        if (!keyReferenceStore.isAvailable) {
            return
        }
        try {
            val managedKeyInfo = keyPair.joseToManagedKeyInfo()
            val record =
                KeyReferenceRecord.fromManagedKey(
                    managedKeyInfo,
                    tenantId = execution.sessionContext.context.tenant.tenantId,
                    walletUnitId = walletUnitId,
                    bindings = listOfNotNull(binding),
                )
            keyReferenceStore.upsert(record)
        } catch (expected: Exception) {
            log.warn("Failed to index generated key in reference store: ${expected.message}")
        }
    }
}

/**
 * Implementation of ListKeysCommand.
 * Lists all keys in the key store.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class ListKeysCommandImpl(
    execution: SessionExecution,
    private val keyStore: ManagedKeyStoreService,
) : TypedServiceCommandAdapter<ListKeysArgs, ListKeysResult, IdkError>(
        commandId = ListKeysCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ListKeysArgs>(),
        outputTypeToken = typeToken<ListKeysResult>(),
    ),
    ListKeysCommand {
    override val commandId: String get() = ListKeysCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ListKeysArgs,
        applyDuring: (ListKeysArgs) -> ListKeysArgs,
    ): IdkResult<ListKeysResult, IdkError> {
        val appliedArgs = applyDuring(args)

        log.debug("Listing keys${appliedArgs.providerId?.let { " for provider: $it" } ?: ""}")

        return try {
            val filteredKeys =
                keyStore.listKeys(
                    ManagedKeyReferenceFilter(
                        providerId = appliedArgs.providerId,
                        alias = appliedArgs.alias,
                    ),
                )
            log.debug("Listed ${filteredKeys.size} keys")
            ListKeysResult(filteredKeys).asOkResult()
        } catch (expected: Exception) {
            log.warn("List keys failed: ${expected.message}")
            IdkError.UNKNOWN_ERROR(message = "Failed to list keys: ${expected.message}").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is ListKeysArgs
}

/**
 * Implementation of GetKeyCommand.
 * Retrieves a specific key from the key store.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GetKeyCommandImpl(
    execution: SessionExecution,
    private val keyStore: ManagedKeyStoreService,
) : TypedServiceCommandAdapter<GetKeyArgs, GetKeyResult, IdkError>(
        commandId = GetKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetKeyArgs>(),
        outputTypeToken = typeToken<GetKeyResult>(),
    ),
    GetKeyCommand {
    override val commandId: String get() = GetKeyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GetKeyArgs,
        applyDuring: (GetKeyArgs) -> GetKeyArgs,
    ): IdkResult<GetKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()

        log.debug("KMS_KEY_LOOKUP stage=begin kid_present=${keyInfo.kid != null} alias_present=${keyInfo.alias != null}")

        return try {
            val key = keyStore.getKey(keyInfo)
            log.debug("Key retrieved successfully")
            GetKeyResult(key).asOkResult()
        } catch (expected: Exception) {
            log.warn("KMS_KEY_LOOKUP_FAILED stage=key-store exception=${expected::class.simpleName}")
            IdkError
                .NOT_FOUND_ERROR(
                    resource = "Key",
                    message = "Key not found: ${expected.message}",
                ).asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is GetKeyArgs && args.keyInfo != null
}

/**
 * Implementation of StoreKeyCommand.
 * Stores a key in the key store.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class StoreKeyCommandImpl(
    execution: SessionExecution,
    private val keyStore: ManagedKeyStoreService,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<StoreKeyArgs, StoreKeyResult, IdkError>(
        commandId = StoreKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<StoreKeyArgs>(),
        outputTypeToken = typeToken<StoreKeyResult>(),
    ),
    StoreKeyCommand {
    constructor(
        execution: SessionExecution,
        keyStore: ManagedKeyStoreService,
    ) : this(execution, keyStore, PermissiveAlgorithmPolicyService())

    override val commandId: String get() = StoreKeyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: StoreKeyArgs,
        applyDuring: (StoreKeyArgs) -> StoreKeyArgs,
    ): IdkResult<StoreKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()

        if (appliedArgs.providerId.isBlank()) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "providerId is required").asErrorResult()
        }
        if (appliedArgs.alias.isBlank()) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "alias is required").asErrorResult()
        }

        val inspected = CryptoAssetInspector.inspectKeyInfo(keyInfo)
        if (inspected.algorithmId != null) {
            val tenantId = execution.sessionContext.context.tenant.tenantId
            val policyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = tenantId,
                        purpose = AlgorithmPurposes.KEY_IMPORT,
                        algorithmId = inspected.algorithmId,
                        keySizeBits = inspected.keySizeBits,
                        operation = StoreKeyCommand.COMMAND_ID,
                        providerId = appliedArgs.providerId,
                        keyAlias = appliedArgs.alias,
                    ),
                )
            if (policyCheck.isErr) {
                return policyCheck.error.asErrorResult()
            }
        }

        log.debug("Storing key with alias: ${appliedArgs.alias} in provider: ${appliedArgs.providerId}")

        return try {
            val storedKey =
                keyStore.storeKey(
                    keyInfo,
                    appliedArgs.providerId,
                    appliedArgs.alias,
                    appliedArgs.certChain,
                )
            log.debug("Key stored successfully")
            StoreKeyResult(storedKey).asOkResult()
        } catch (expected: IdkErrorException) {
            // The store refused with a classified error, such as replacing a key that is still in use.
            // Keep its code, message and category; the exception travels along so callers that report
            // failures by throwing can rethrow it unchanged.
            log.warn("Store key refused: ${expected.error.code}")
            IdkError(
                code = expected.error.code,
                message = expected.error.message,
                category = expected.error.category,
                exception = expected,
            ).asErrorResult()
        } catch (expected: Exception) {
            log.warn("Store key failed: ${expected.message}")
            IdkError.UNKNOWN_ERROR(message = "Failed to store key: ${expected.message}").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is StoreKeyArgs && args.keyInfo != null
}

/**
 * Implementation of DeleteKeyCommand.
 * Deletes a key from the key store.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class DeleteKeyCommandImpl(
    execution: SessionExecution,
    private val keyStore: ManagedKeyStoreService,
) : TypedServiceCommandAdapter<DeleteKeyArgs, DeleteKeyResult, IdkError>(
        commandId = DeleteKeyCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<DeleteKeyArgs>(),
        outputTypeToken = typeToken<DeleteKeyResult>(),
    ),
    DeleteKeyCommand {
    override val commandId: String get() = DeleteKeyCommand.COMMAND_ID

    override suspend fun doExecute(
        args: DeleteKeyArgs,
        applyDuring: (DeleteKeyArgs) -> DeleteKeyArgs,
    ): IdkResult<DeleteKeyResult, IdkError> {
        val appliedArgs = applyDuring(args)
        val keyInfo =
            appliedArgs.keyInfo
                ?: return IdkError.ILLEGAL_ARGUMENT_ERROR(message = "keyInfo is required").asErrorResult()

        log.debug("Deleting key: ${keyInfo.kid ?: keyInfo.alias ?: "unknown"}")

        return try {
            val deleted = keyStore.deleteKey(keyInfo)
            log.debug("Key deletion result: $deleted")
            DeleteKeyResult(deleted).asOkResult()
        } catch (expected: KeyReferenceResolutionException) {
            log.warn("Delete key rejected during reference resolution: ${expected.message}")
            IdkError.fromString(
                message = "Key deletion rejected: ${expected.message}",
                code = expected.code,
                exception = expected,
                // A refusal the store classified, such as a key still in use, keeps that category so
                // transports answer it as the refusal it is instead of an internal failure.
                category = expected.category ?: ErrorCategory.INTERNAL,
            ).asErrorResult()
        } catch (expected: Exception) {
            log.warn("Delete key failed: ${expected.message}")
            IdkError.UNKNOWN_ERROR(message = "Failed to delete key: ${expected.message}").asErrorResult()
        }
    }

    override suspend fun supports(args: Any): Boolean = args is DeleteKeyArgs && args.keyInfo != null
}
