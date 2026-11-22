/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.kms.CertificateService
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.command.CreateKeyCertificateSigningRequestArgs
import com.sphereon.crypto.core.kms.command.CreateKeyCertificateSigningRequestCommand
import com.sphereon.crypto.core.kms.command.CreateKeyCertificateSigningRequestResult
import com.sphereon.crypto.core.x509.X509DnsNames
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.SingleIn
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * LOCAL implementation of [CreateKeyCertificateSigningRequestCommand]: resolves the key in this KMS and has the
 * certificate service build and sign the request with it. Callers in another process reach this implementation
 * through the routed command of the KMS service that holds the key.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
@OptIn(ExperimentalEncodingApi::class)
class CreateKeyCertificateSigningRequestCommandImpl(
    execution: SessionExecution,
    // Resolved on use: the key manager service depends on the command registry this command is part of.
    private val kmsProvider: Provider<KeyManagerService>,
    private val certificateServiceProvider: Provider<CertificateService>,
) : TypedServiceCommandAdapter<CreateKeyCertificateSigningRequestArgs, CreateKeyCertificateSigningRequestResult, IdkError>(
        commandId = CreateKeyCertificateSigningRequestCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<CreateKeyCertificateSigningRequestArgs>(),
        outputTypeToken = typeToken<CreateKeyCertificateSigningRequestResult>(),
    ),
    CreateKeyCertificateSigningRequestCommand {
    override val commandId = CreateKeyCertificateSigningRequestCommand.COMMAND_ID

    override suspend fun doExecute(
        args: CreateKeyCertificateSigningRequestArgs,
        applyDuring: (CreateKeyCertificateSigningRequestArgs) -> CreateKeyCertificateSigningRequestArgs,
    ): IdkResult<CreateKeyCertificateSigningRequestResult, IdkError> {
        val input = applyDuring(args)
        val kms = kmsProvider()
        if (input.alias.isBlank()) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "alias is required"))
        input.dnsNames.firstNotNullOfOrNull { X509DnsNames.problem(it) }?.let { return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = it)) }
        val attributes = if (input.dnsNames.isEmpty()) emptyList() else listOf(X509DnsNames.extensionRequest(input.dnsNames))
        val providerId = input.providerId?.takeIf { it.isNotBlank() } ?: kms.defaultProviderId()
        val found = kms.getKeyResult(KeyInfo<KeyType>(alias = input.alias, providerId = providerId))
        if (found.isErr) return Err(found.error)
        val key =
            found.value.key as? ManagedKeyInfoType<*>
                ?: return Err(IdkError.NOT_FOUND_ERROR(message = "The KMS has no key '${input.alias}'"))
        return try {
            val csr = certificateServiceProvider().generateCSR(subjectKeyInfo = key, distinguishedNameElements = input.subject, attributes = attributes)
            Ok(CreateKeyCertificateSigningRequestResult(csr = Base64.Default.encode(csr.der)))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (invalid: IllegalArgumentException) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = invalid.message ?: "The key cannot sign a certificate signing request"))
        } catch (failure: Exception) {
            Err(IdkError.UNKNOWN_ERROR(message = "Creating the certificate signing request of '${input.alias}' failed", exception = failure))
        }
    }

    override suspend fun supports(args: Any): Boolean = args is CreateKeyCertificateSigningRequestArgs
}
