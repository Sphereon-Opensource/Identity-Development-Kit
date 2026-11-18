/*
 * Copyright (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.service

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.kms.CertificateAuthorityService
import com.sphereon.crypto.core.kms.IssuedCertificateRecord
import com.sphereon.crypto.core.kms.X509CertificateIssuanceRequest
import com.sphereon.crypto.core.kms.X509CrlRequest
import com.sphereon.crypto.core.kms.X509CrlResult
import com.sphereon.crypto.core.kms.X509CsrIssuanceRequest
import com.sphereon.crypto.core.kms.X509IssuedCertificate
import com.sphereon.crypto.core.kms.X509RevocationRequest
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * Seam between the KMS REST service and the certificate authority. The session default delegates
 * to [CertificateAuthorityService]; hosts can replace it to add their own controls around issuance.
 */
interface CertificateIssuanceExecutor {
    suspend fun issue(request: X509CertificateIssuanceRequest): IdkResult<X509IssuedCertificate, IdkError>

    suspend fun issueFromCsr(request: X509CsrIssuanceRequest): IdkResult<X509IssuedCertificate, IdkError>

    suspend fun revoke(request: X509RevocationRequest): IdkResult<IssuedCertificateRecord, IdkError>

    suspend fun currentCrl(request: X509CrlRequest): IdkResult<X509CrlResult, IdkError>
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CertificateIssuanceExecutor>())
class SessionCertificateIssuanceExecutor(
    private val certificateAuthorityService: CertificateAuthorityService,
) : CertificateIssuanceExecutor {
    override suspend fun issue(request: X509CertificateIssuanceRequest) = certificateAuthorityService.issue(request)

    override suspend fun issueFromCsr(request: X509CsrIssuanceRequest) = certificateAuthorityService.issueFromCsr(request)

    override suspend fun revoke(request: X509RevocationRequest) = certificateAuthorityService.revoke(request)

    override suspend fun currentCrl(request: X509CrlRequest) = certificateAuthorityService.currentCrl(request)
}
