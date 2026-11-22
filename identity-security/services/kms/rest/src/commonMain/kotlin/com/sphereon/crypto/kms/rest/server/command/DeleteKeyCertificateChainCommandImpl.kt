/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.rest.server.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.kms.command.DeleteKeyCertificateChainArgs
import com.sphereon.crypto.core.kms.command.DeleteKeyCertificateChainCommand
import com.sphereon.crypto.core.kms.command.DeleteKeyCertificateChainResult
import com.sphereon.crypto.kms.rest.server.service.CertificateReferenceResolutionException
import com.sphereon.crypto.kms.rest.server.service.CertificatesRestService
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlin.coroutines.cancellation.CancellationException

/**
 * LOCAL implementation of [DeleteKeyCertificateChainCommand]: removes the chain of an existing key through the same
 * certificate service as `DELETE /certificate-chains/{alias}`, so the certificate reference is retired with it. The
 * key stays. Callers in another process reach this implementation through the routed command of the KMS service that
 * holds the key.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class DeleteKeyCertificateChainCommandImpl(
    execution: SessionExecution,
    private val certificates: CertificatesRestService,
) : TypedServiceCommandAdapter<DeleteKeyCertificateChainArgs, DeleteKeyCertificateChainResult, IdkError>(
        commandId = DeleteKeyCertificateChainCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<DeleteKeyCertificateChainArgs>(),
        outputTypeToken = typeToken<DeleteKeyCertificateChainResult>(),
    ),
    DeleteKeyCertificateChainCommand {
    override val commandId = DeleteKeyCertificateChainCommand.COMMAND_ID

    override suspend fun doExecute(
        args: DeleteKeyCertificateChainArgs,
        applyDuring: (DeleteKeyCertificateChainArgs) -> DeleteKeyCertificateChainArgs,
    ): IdkResult<DeleteKeyCertificateChainResult, IdkError> {
        val input = applyDuring(args)
        if (input.alias.isBlank()) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "alias is required"))
        return try {
            val deleted = certificates.deleteCertificateChain(alias = input.alias, providerId = input.providerId?.takeIf { it.isNotBlank() })
            Ok(DeleteKeyCertificateChainResult(deleted))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (refused: CertificateReferenceResolutionException) {
            Err(IdkError.fromString(message = refused.message ?: "The certificate chain could not be removed", code = refused.code))
        } catch (failure: Exception) {
            Err(IdkError.UNKNOWN_ERROR(message = "Removing the certificate chain of '${input.alias}' failed", exception = failure))
        }
    }

    override suspend fun supports(args: Any): Boolean = args is DeleteKeyCertificateChainArgs
}
