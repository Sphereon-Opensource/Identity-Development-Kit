/*
 * Copyright (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.command

import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.kms.rest.api.command.CertificateRevocationListOutput
import com.sphereon.crypto.kms.rest.api.command.GetCertificateRevocationListInput
import com.sphereon.crypto.kms.rest.api.command.GetCertificateRevocationListServiceCommand
import com.sphereon.crypto.kms.rest.api.command.RevokeCertificateInput
import com.sphereon.crypto.kms.rest.api.command.RevokeCertificateServiceCommand
import com.sphereon.crypto.kms.rest.api.generated.models.CertificateRevocationResponse
import com.sphereon.crypto.kms.rest.server.service.CertificatesRestService
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<RevokeCertificateServiceCommand>())
@ExposeImplBinding
class RevokeCertificateServiceCommandImpl(
    execution: SessionExecution,
    private val certificatesService: CertificatesRestService,
) : TypedServiceCommandAdapter<RevokeCertificateInput, CertificateRevocationResponse, IdkError>(
        commandId = RevokeCertificateServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<RevokeCertificateInput>(),
        outputTypeToken = typeToken<CertificateRevocationResponse>(),
    ),
    RevokeCertificateServiceCommand {
    override val commandId: String = RevokeCertificateServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: RevokeCertificateInput,
        applyDuring: (RevokeCertificateInput) -> RevokeCertificateInput,
    ) = Ok(certificatesService.revokeCertificate(applyDuring(args)))
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<GetCertificateRevocationListServiceCommand>())
@ExposeImplBinding
class GetCertificateRevocationListServiceCommandImpl(
    execution: SessionExecution,
    private val certificatesService: CertificatesRestService,
) : TypedServiceCommandAdapter<GetCertificateRevocationListInput, CertificateRevocationListOutput, IdkError>(
        commandId = GetCertificateRevocationListServiceCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetCertificateRevocationListInput>(),
        outputTypeToken = typeToken<CertificateRevocationListOutput>(),
    ),
    GetCertificateRevocationListServiceCommand {
    override val commandId: String = GetCertificateRevocationListServiceCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GetCertificateRevocationListInput,
        applyDuring: (GetCertificateRevocationListInput) -> GetCertificateRevocationListInput,
    ) = Ok(certificatesService.getCertificateRevocationList(applyDuring(args)))
}
