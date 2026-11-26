/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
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
import com.sphereon.core.api.error.NotFoundException
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.key.persistence.KeyReferenceResolutionException
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyOutput
import com.sphereon.crypto.kms.rest.api.command.ProviderDeleteKeyInput
import com.sphereon.crypto.kms.rest.api.command.ProviderDeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ProviderImportKeyInput
import com.sphereon.crypto.kms.rest.api.command.ProviderImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKeyResponse
import com.sphereon.crypto.kms.rest.api.mapper.toRest
import com.sphereon.crypto.kms.rest.api.mapper.toSdk
import com.sphereon.crypto.kms.rest.server.service.ProvidersRestService
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

// ========== Provider-scoped key route commands ==========
//
// The provider-scoped import and delete routes run as these commands, so the command a transport
// dispatches is the route's own. The key store and provider commands they reach run one level below
// it and stay internal to the service.

/**
 * LOCAL implementation of [ProviderImportKeyServiceCommand].
 *
 * POST /providers/{providerId}/keys/import
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<ProviderImportKeyServiceCommand>())
@ExposeImplBinding
class ProviderImportKeyServiceCommandImpl(
    execution: SessionExecution,
    private val providersService: ProvidersRestService,
) : TypedServiceCommandAdapter<ProviderImportKeyInput, ImportKeyResponse, IdkError>(
        commandId = ProviderImportKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ProviderImportKeyInput>(),
        outputTypeToken = typeToken<ImportKeyResponse>(),
    ),
    ProviderImportKeyServiceCommand {
    override val commandId = ProviderImportKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ProviderImportKeyInput,
        applyDuring: (ProviderImportKeyInput) -> ProviderImportKeyInput,
    ): IdkResult<ImportKeyResponse, IdkError> {
        val input = applyDuring(args)

        val key =
            try {
                providersService.providerImportKey(
                    providerId = input.providerId,
                    keyInfo = input.keyInfo.toSdk(),
                    certChain = input.certChain?.toTypedArray(),
                )
            } catch (expected: Exception) {
                return Err(providerKeyFailure(expected, "Failed to import key into provider: ${input.providerId}"))
            }

        return Ok(ImportKeyResponse(keyInfo = key.toRest()))
    }
}

/**
 * LOCAL implementation of [ProviderDeleteKeyServiceCommand].
 *
 * DELETE /providers/{providerId}/keys/{aliasOrKid}
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<ProviderDeleteKeyServiceCommand>())
@ExposeImplBinding
class ProviderDeleteKeyServiceCommandImpl(
    execution: SessionExecution,
    private val providersService: ProvidersRestService,
) : TypedServiceCommandAdapter<ProviderDeleteKeyInput, DeleteKeyOutput, IdkError>(
        commandId = ProviderDeleteKeyServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ProviderDeleteKeyInput>(),
        outputTypeToken = typeToken<DeleteKeyOutput>(),
    ),
    ProviderDeleteKeyServiceCommand {
    override val commandId = ProviderDeleteKeyServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ProviderDeleteKeyInput,
        applyDuring: (ProviderDeleteKeyInput) -> ProviderDeleteKeyInput,
    ): IdkResult<DeleteKeyOutput, IdkError> {
        val input = applyDuring(args)

        val deleted =
            try {
                providersService.providerDeleteKey(input.providerId, input.aliasOrKid)
            } catch (expected: Exception) {
                return Err(providerKeyFailure(expected, "Key deletion failed: ${input.aliasOrKid}"))
            }

        return Ok(DeleteKeyOutput(aliasOrKid = input.aliasOrKid, deleted = deleted))
    }
}

/**
 * Turns what a provider key operation threw into the command's error. A classified refusal keeps its
 * code, message and category, and the cause stays attached so the HTTP route answers it as it did
 * before the route was backed by a command.
 */
private fun providerKeyFailure(
    cause: Exception,
    fallbackMessage: String,
): IdkError =
    when (cause) {
        is IdkErrorException ->
            IdkError(
                code = cause.error.code,
                message = cause.error.message,
                category = cause.error.category,
                exception = cause,
            )
        is KeyReferenceResolutionException ->
            IdkError.fromString(
                code = cause.code,
                message = cause.message ?: fallbackMessage,
                exception = cause,
                category = cause.category ?: ErrorCategory.INTERNAL,
            )
        is NotFoundException -> IdkError.NOT_FOUND_ERROR(message = cause.message ?: fallbackMessage, throwable = cause)
        is IllegalArgumentException ->
            IdkError.ILLEGAL_ARGUMENT_ERROR(message = cause.message ?: fallbackMessage, throwable = cause)
        else -> IdkError.UNKNOWN_ERROR(message = fallbackMessage, exception = cause)
    }
