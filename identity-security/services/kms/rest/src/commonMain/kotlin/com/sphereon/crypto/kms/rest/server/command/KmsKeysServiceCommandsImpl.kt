/*
 * © 2026 Sphereon International B.V.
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
 */

package com.sphereon.crypto.kms.rest.server.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorException
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.key.persistence.KeyReferenceResolutionException
import com.sphereon.crypto.key.persistence.impl.ManagedKeyReferenceRegistrar
import com.sphereon.crypto.kms.rest.api.command.BindKeyInput
import com.sphereon.crypto.kms.rest.api.command.BindKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.UnbindKeyInput
import com.sphereon.crypto.kms.rest.api.command.UnbindKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.generated.models.KeyBindingsResponse
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyInput
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyOutput
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.GenerateKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.GetKeyInput
import com.sphereon.crypto.kms.rest.api.command.GetKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ListKeysInput
import com.sphereon.crypto.kms.rest.api.command.ListKeysServiceCommand
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceInput
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceResponse
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceServiceCommand
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyGlobal
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.GetKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKey
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ListKeysResponse
import com.sphereon.crypto.kms.rest.api.mapper.toRest
import com.sphereon.crypto.kms.rest.api.mapper.toSdk
import com.sphereon.crypto.kms.rest.server.service.KmsRestService
import com.sphereon.crypto.kms.rest.server.service.resolveKeyReference
import com.sphereon.crypto.kms.rest.server.service.ProviderKeyReferenceInspector
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import dev.zacsweers.metro.ExposeImplBinding
import com.sphereon.crypto.kms.rest.api.generated.models.KeyOperations as KeyOperationsRest

// ========== KMS Keys Service Command Implementations ==========
//
// These are the LOCAL implementations (business logic).
// Each command provides TWO DI bindings:
//   1. Command interface single binding - for direct injection by consumers
//   2. Map multibinding (@IntoMap @StringKey) - for registry discovery
//
// The -remote module's KSP-generated routed class contributes ONLY map multibinding
// (no single binding), so direct injection always resolves to the -impl.
// The config-aware registry selects between them for transport dispatching.

// ========== GetKey Service Command Implementation ==========

/**
 * LOCAL implementation of [GetKeyServiceCommand].
 *
 * GET /keys/{aliasOrKid}
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GetKeyServiceCommandImpl(
    execution: SessionExecution,
    private val kmsService: KmsRestService,
) : TypedServiceCommandAdapter<GetKeyInput, GetKeyResponse, IdkError>(
        commandId = GetKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetKeyInput>(),
        outputTypeToken = typeToken<GetKeyResponse>(),
    ),
    GetKeyServiceCommand {
    override val commandId = GetKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GetKeyInput,
        applyDuring: (GetKeyInput) -> GetKeyInput,
    ): IdkResult<GetKeyResponse, IdkError> {
        val input = applyDuring(args)

        val keyInfo =
            try {
                kmsService.getKey(input.aliasOrKid, input.providerId)
            } catch (expected: Exception) {
                return Err(
                    IdkError.NOT_FOUND_ERROR(
                        message = "Key not found: ${input.aliasOrKid}",
                        throwable = expected,
                    ),
                )
            }

        val reference =
            try {
                kmsService.resolveKeyReference(input.aliasOrKid, keyInfo)
            } catch (expected: Exception) {
                return Err(
                    IdkError.UNKNOWN_ERROR(
                        message = "Failed to resolve key lifecycle metadata: ${input.aliasOrKid}",
                        exception = expected,
                    ),
                )
            }

        return Ok(GetKeyResponse(keyInfo = keyInfo.toRest(reference)))
    }
}

// ========== ListKeys Service Command Implementation ==========

/**
 * LOCAL implementation of [ListKeysServiceCommand].
 *
 * GET /keys
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class ListKeysServiceCommandImpl(
    execution: SessionExecution,
    private val kmsService: KmsRestService,
) : TypedServiceCommandAdapter<ListKeysInput, ListKeysResponse, IdkError>(
        commandId = ListKeysServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ListKeysInput>(),
        outputTypeToken = typeToken<ListKeysResponse>(),
    ),
    ListKeysServiceCommand {
    override val commandId = ListKeysServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ListKeysInput,
        applyDuring: (ListKeysInput) -> ListKeysInput,
    ): IdkResult<ListKeysResponse, IdkError> {
        val input = applyDuring(args)
        val criteria = input.bindingCriteria().getOrElse { error -> return Err(error) }

        val keyInfos =
            try {
                kmsService
                    .listKeysByBinding(
                        providerId = input.providerId,
                        bindingScope = criteria.scope,
                        bindingResourceId = criteria.resourceId,
                        bound = criteria.bound,
                    ).map { it.toRest() }
                    .toTypedArray()
            } catch (expected: IllegalArgumentException) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = expected.message ?: "Invalid key listing criteria", throwable = expected))
            } catch (expected: Exception) {
                return Err(
                    IdkError.UNKNOWN_ERROR(
                        message = "Failed to list keys: ${expected.message}",
                        exception = expected,
                    ),
                )
            }

        return Ok(ListKeysResponse(keyInfos = keyInfos))
    }
}

// ========== ImportKey Service Command Implementation ==========

/**
 * LOCAL implementation of [ImportKeyServiceCommand].
 *
 * POST /keys/import
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class ImportKeyServiceCommandImpl(
    execution: SessionExecution,
    private val kmsService: KmsRestService,
) : TypedServiceCommandAdapter<ImportKey, ImportKeyResponse, IdkError>(
        commandId = ImportKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ImportKey>(),
        outputTypeToken = typeToken<ImportKeyResponse>(),
    ),
    ImportKeyServiceCommand {
    override val commandId = ImportKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ImportKey,
        applyDuring: (ImportKey) -> ImportKey,
    ): IdkResult<ImportKeyResponse, IdkError> {
        val importKeyRequest = applyDuring(args)

        val key =
            try {
                kmsService.storeKey(
                    keyInfo = importKeyRequest.keyInfo.toSdk(),
                    certChain = importKeyRequest.certChain,
                )
            } catch (expected: IdkErrorException) {
                // A classified refusal, such as replacing a key that is still in use, keeps its code,
                // message and category.
                return Err(
                    IdkError(
                        code = expected.error.code,
                        message = expected.error.message,
                        category = expected.error.category,
                        exception = expected,
                    ),
                )
            } catch (expected: Exception) {
                return Err(
                    IdkError.UNKNOWN_ERROR(
                        message = "Failed to import key: ${expected.message}",
                        exception = expected,
                    ),
                )
            }

        return Ok(ImportKeyResponse(keyInfo = key.toRest()))
    }
}

// ========== GenerateKey Service Command Implementation ==========

/**
 * LOCAL implementation of [GenerateKeyServiceCommand].
 *
 * POST /keys
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class GenerateKeyServiceCommandImpl(
    execution: SessionExecution,
    private val kmsService: KmsRestService,
    private val registrar: ManagedKeyReferenceRegistrar,
) : TypedServiceCommandAdapter<GenerateKeyGlobal, GenerateKeyResponse, IdkError>(
        commandId = GenerateKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GenerateKeyGlobal>(),
        outputTypeToken = typeToken<GenerateKeyResponse>(),
    ),
    GenerateKeyServiceCommand {
    override val commandId = GenerateKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GenerateKeyGlobal,
        applyDuring: (GenerateKeyGlobal) -> GenerateKeyGlobal,
    ): IdkResult<GenerateKeyResponse, IdkError> {
        val generateRequest = applyDuring(args)

        val keyPair =
            try {
                generateKeyWithBinding(registrar, generateRequest.binding) {
                    kmsService.generateKey(
                        alias = generateRequest.alias,
                        use = generateRequest.use?.let { JwkUse.valueOf(it.value) },
                        keyOperations =
                            generateRequest.keyOperations
                                ?.map<KeyOperationsRest, KeyOperations> {
                                    KeyOperations.fromValue(it.value)
                                }?.toTypedArray(),
                        alg = generateRequest.alg?.let { SignatureAlgorithm.fromValue(it.value) },
                        providerId = generateRequest.providerId,
                    )
                }.getOrElse { error -> return Err(error) }
            } catch (expected: Exception) {
                return Err(
                    IdkError.UNKNOWN_ERROR(
                        message = "Failed to generate key: ${expected.message}",
                        exception = expected,
                    ),
                )
            }

        return Ok(GenerateKeyResponse(keyPair = keyPair.toRest()))
    }
}

// ========== DeleteKey Service Command Implementation ==========

/**
 * LOCAL implementation of [DeleteKeyServiceCommand].
 *
 * DELETE /keys/{aliasOrKid}
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class DeleteKeyServiceCommandImpl(
    execution: SessionExecution,
    private val kmsService: KmsRestService,
) : TypedServiceCommandAdapter<DeleteKeyInput, DeleteKeyOutput, IdkError>(
        commandId = DeleteKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<DeleteKeyInput>(),
        outputTypeToken = typeToken<DeleteKeyOutput>(),
    ),
    DeleteKeyServiceCommand {
    override val commandId = DeleteKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: DeleteKeyInput,
        applyDuring: (DeleteKeyInput) -> DeleteKeyInput,
    ): IdkResult<DeleteKeyOutput, IdkError> {
        val input = applyDuring(args)

        try {
            val deleted = kmsService.deleteKey(input.aliasOrKid, input.providerId)
            return Ok(DeleteKeyOutput(aliasOrKid = input.aliasOrKid, deleted = deleted))
        } catch (expected: KeyReferenceResolutionException) {
            return Err(
                IdkError.fromString(
                    code = expected.code,
                    message = expected.message ?: "Key reference resolution failed: ${input.aliasOrKid}",
                    exception = expected,
                    category = expected.category ?: ErrorCategory.INTERNAL,
                ),
            )
        } catch (expected: Exception) {
            return Err(
                IdkError.UNKNOWN_ERROR(
                    message = "Key deletion failed: ${input.aliasOrKid}",
                    exception = expected,
                ),
            )
        }
    }
}

// ========== RegisterKeyReference Service Command Implementation ==========

/**
 * LOCAL implementation of [RegisterKeyReferenceServiceCommand].
 *
 * POST /keys/register
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<RegisterKeyReferenceServiceCommand>())
@ExposeImplBinding
class RegisterKeyReferenceServiceCommandImpl(
    execution: SessionExecution,
    private val registrar: ManagedKeyReferenceRegistrar,
    private val inspector: ProviderKeyReferenceInspector,
) : TypedServiceCommandAdapter<RegisterKeyReferenceInput, RegisterKeyReferenceResponse, IdkError>(
        commandId = RegisterKeyReferenceServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<RegisterKeyReferenceInput>(),
        outputTypeToken = typeToken<RegisterKeyReferenceResponse>(),
    ),
    RegisterKeyReferenceServiceCommand {
    override val commandId = RegisterKeyReferenceServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: RegisterKeyReferenceInput,
        applyDuring: (RegisterKeyReferenceInput) -> RegisterKeyReferenceInput,
    ): IdkResult<RegisterKeyReferenceResponse, IdkError> {
        val input = applyDuring(args)

        if (input.providerId.isBlank() || input.alias.isBlank() || input.kid?.isBlank() == true) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "providerId, alias, and kid must not be blank"))
        }

        val resolvedKey = inspector.inspect(input.providerId, input.alias, input.kid).getOrElse { error -> return Err(error) }
        val publicKeyJwk = resolvedKey.safePublicJwk().getOrElse { error -> return Err(error) }

        val result =
            registrar.registerKeyReference(
                // Typed managed resources are addressed by a logical provider id at REST, while
                // authority-backed execution plans and generated references use the immutable
                // runtime provider id returned by the inspector. Configured providers return the
                // same id, so this remains backward-compatible for the non-typed path.
                providerId = resolvedKey.providerId?.takeIf { it.isNotBlank() } ?: input.providerId,
                alias = input.alias,
                kid = resolvedKey.kid ?: resolvedKey.key.getKeyId(false),
                keyType = resolvedKey.keyType,
                signatureAlgorithm = resolvedKey.signatureAlgorithm,
                keyVisibility = resolvedKey.keyVisibility,
                keyEncoding = resolvedKey.keyEncoding,
                publicKeyJwk = publicKeyJwk,
                bindings = listOfNotNull(input.binding),
            )

        val record = result.getOrElse { error -> return Err(error) }

        return Ok(
            RegisterKeyReferenceResponse(
                registered = true,
                alias = record.alias,
                // Preserve the caller-facing logical id in the REST response. The persisted
                // record intentionally carries the runtime id used by execution-plan resolution.
                providerId = input.providerId,
                kid = record.kid,
                origin = record.origin,
                controlMode = record.controlMode,
            ),
        )
    }
}

// ========== BindKey Service Command Implementation ==========

/**
 * LOCAL implementation of [BindKeyServiceCommand].
 *
 * POST /keys/{aliasOrKid}/bindings
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<BindKeyServiceCommand>())
@ExposeImplBinding
class BindKeyServiceCommandImpl(
    execution: SessionExecution,
    private val registrar: ManagedKeyReferenceRegistrar,
) : TypedServiceCommandAdapter<BindKeyInput, KeyBindingsResponse, IdkError>(
        commandId = BindKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<BindKeyInput>(),
        outputTypeToken = typeToken<KeyBindingsResponse>(),
    ),
    BindKeyServiceCommand {
    override val commandId = BindKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: BindKeyInput,
        applyDuring: (BindKeyInput) -> BindKeyInput,
    ): IdkResult<KeyBindingsResponse, IdkError> {
        val input = applyDuring(args)
        if (input.aliasOrKid.isBlank()) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "aliasOrKid must not be blank"))
        }
        val binding = keyBindingOf(input.scope, input.resourceId, input.purpose).getOrElse { error -> return Err(error) }
        return registrar
            .addBinding(input.aliasOrKid, input.providerId, binding)
            .map { it.toKeyBindingsResponse() }
    }
}

// ========== UnbindKey Service Command Implementation ==========

/**
 * LOCAL implementation of [UnbindKeyServiceCommand].
 *
 * DELETE /keys/{aliasOrKid}/bindings
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<UnbindKeyServiceCommand>())
@ExposeImplBinding
class UnbindKeyServiceCommandImpl(
    execution: SessionExecution,
    private val registrar: ManagedKeyReferenceRegistrar,
) : TypedServiceCommandAdapter<UnbindKeyInput, KeyBindingsResponse, IdkError>(
        commandId = UnbindKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<UnbindKeyInput>(),
        outputTypeToken = typeToken<KeyBindingsResponse>(),
    ),
    UnbindKeyServiceCommand {
    override val commandId = UnbindKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: UnbindKeyInput,
        applyDuring: (UnbindKeyInput) -> UnbindKeyInput,
    ): IdkResult<KeyBindingsResponse, IdkError> {
        val input = applyDuring(args)
        if (input.aliasOrKid.isBlank()) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "aliasOrKid must not be blank"))
        }
        val binding = keyBindingOf(input.scope, input.resourceId, input.purpose).getOrElse { error -> return Err(error) }
        return registrar
            .removeBinding(input.aliasOrKid, input.providerId, binding)
            .map { it.toKeyBindingsResponse() }
    }
}

internal const val KMS_PUBLIC_JWK_PROJECTION_FAILED = "KMS_PUBLIC_JWK_PROJECTION_FAILED"

internal fun ManagedKeyInfoType<*>.safePublicJwk(): IdkResult<String?, IdkError> {
    val jwk = key as? Jwk ?: return Ok(null)
    if (jwk.kty == JwaKeyType.oct) return Ok(null)
    return try {
        when (jwk.kty) {
            JwaKeyType.EC -> {
                require(jwk.crv != null && !jwk.x.isNullOrBlank() && !jwk.y.isNullOrBlank())
            }
            JwaKeyType.RSA -> {
                require(!jwk.n.isNullOrBlank() && !jwk.e.isNullOrBlank())
            }
            JwaKeyType.OKP -> {
                require(jwk.crv != null && !jwk.x.isNullOrBlank())
            }
            JwaKeyType.AKP -> {
                require(!jwk.pub.isNullOrBlank())
            }
            JwaKeyType.oct -> return Ok(null)
        }
        val publicJwk =
            jwk.toPublicKey().copy(
                k = null,
                x5c = jwk.x5c,
                x5u = null,
                x5t = jwk.x5t,
                x5t_S256 = jwk.x5t_S256,
            )
        Ok(Json.encodeToString(Jwk.serializer(), publicJwk))
    } catch (_: Exception) {
        Err(
            IdkError.fromString(
                code = KMS_PUBLIC_JWK_PROJECTION_FAILED,
                message = "The provider public key could not be safely projected",
            ),
        )
    }
}
