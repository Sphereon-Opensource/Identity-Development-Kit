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
import com.sphereon.crypto.core.kms.command.StoreKeyCertificateChainArgs
import com.sphereon.crypto.core.kms.command.StoreKeyCertificateChainCommand
import com.sphereon.crypto.core.kms.command.StoreKeyCertificateChainResult
import com.sphereon.crypto.kms.rest.api.generated.infrastructure.Base64ByteArray
import com.sphereon.crypto.kms.rest.api.generated.models.StoreCertificateChainRequest
import com.sphereon.crypto.kms.rest.server.service.CertificateReferenceResolutionException
import com.sphereon.crypto.kms.rest.server.service.CertificatesRestService
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * LOCAL implementation of [StoreKeyCertificateChainCommand]: stores the chain of an existing key through the same
 * certificate service as `POST /certificate-chains/{alias}`, so the certificate reference is registered and the
 * chain lands on the key the same way. Callers in another process reach this implementation through the routed
 * command of the KMS service that holds the key.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
@OptIn(ExperimentalEncodingApi::class)
class StoreKeyCertificateChainCommandImpl(
    execution: SessionExecution,
    private val certificates: CertificatesRestService,
) : TypedServiceCommandAdapter<StoreKeyCertificateChainArgs, StoreKeyCertificateChainResult, IdkError>(
        commandId = StoreKeyCertificateChainCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<StoreKeyCertificateChainArgs>(),
        outputTypeToken = typeToken<StoreKeyCertificateChainResult>(),
    ),
    StoreKeyCertificateChainCommand {
    override val commandId = StoreKeyCertificateChainCommand.COMMAND_ID

    override suspend fun doExecute(
        args: StoreKeyCertificateChainArgs,
        applyDuring: (StoreKeyCertificateChainArgs) -> StoreKeyCertificateChainArgs,
    ): IdkResult<StoreKeyCertificateChainResult, IdkError> {
        val input = applyDuring(args)
        if (input.alias.isBlank()) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "alias is required"))
        if (input.certificates.isEmpty()) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "certificates must not be empty"))
        val der =
            try {
                input.certificates.map { Base64ByteArray(Base64.Default.decode(it)) }
            } catch (_: IllegalArgumentException) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "certificates must be base64 encoded DER"))
            }
        return try {
            val stored =
                certificates.storeCertificateChain(
                    alias = input.alias,
                    request = StoreCertificateChainRequest(certificates = der.toTypedArray()),
                    providerId = input.providerId?.takeIf { it.isNotBlank() },
                )
            Ok(StoreKeyCertificateChainResult(stored.certificates.map { Base64.Default.encode(it.value) }))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (invalid: IllegalArgumentException) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = invalid.message ?: "Invalid certificate chain"))
        } catch (refused: CertificateReferenceResolutionException) {
            Err(IdkError.fromString(message = refused.message ?: "The certificate chain could not be registered", code = refused.code))
        } catch (failure: Exception) {
            Err(IdkError.UNKNOWN_ERROR(message = "Storing the certificate chain of '${input.alias}' failed", exception = failure))
        }
    }

    override suspend fun supports(args: Any): Boolean = args is StoreKeyCertificateChainArgs
}
