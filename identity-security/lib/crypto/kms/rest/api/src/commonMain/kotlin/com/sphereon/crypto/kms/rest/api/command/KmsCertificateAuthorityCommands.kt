/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.api.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.PublicApiCommand
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.crypto.kms.rest.api.generated.infrastructure.Base64ByteArray
import com.sphereon.crypto.kms.rest.api.generated.models.CertificateRevocationResponse
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/** Media type of a DER encoded CRL (RFC 2585). */
val PkixCrlMediaType: MediaType = MediaType.Custom("application/pkix-crl")

/**
 * Arguments of [RevokeCertificateServiceCommand]: the CA key from the path and query, the
 * revocation from the body (`RevokeCertificateRequest`).
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("RevokeCertificateInput", exact = true)
@Serializable
data class RevokeCertificateInput(
    val caAlias: String,
    val providerId: String? = null,
    val serialNumber: String,
    val reason: String? = null,
    val revocationTime: String? = null,
    val invalidityDate: String? = null,
)

@OptIn(ExperimentalObjCName::class)
@ObjCName("GetCertificateRevocationListInput", exact = true)
@Serializable
data class GetCertificateRevocationListInput(
    val caAlias: String,
    val providerId: String? = null,
    val validitySeconds: Long? = null,
)

/** The current CRL of a CA key; HTTP returns [crl] as `application/pkix-crl`. */
@OptIn(ExperimentalObjCName::class)
@ObjCName("CertificateRevocationListOutput", exact = true)
@Serializable
data class CertificateRevocationListOutput(
    val crl: Base64ByteArray,
    val crlNumber: Long,
    val thisUpdate: String,
    val nextUpdate: String,
)

interface RevokeCertificateServiceCommand :
    ServiceCommand<RevokeCertificateInput, CertificateRevocationResponse, IdkError>,
    PublicApiCommand {
    companion object {
        const val COMMAND_ID = "kms.certificate-authorities.revoke"
        val ENDPOINT = HttpEndpointDescriptor(
            method = HttpMethod.POST,
            pathPattern = "/certificate-authorities/{caAlias}/revocations",
            consumes = setOf(MediaType.ApplicationJson),
            produces = setOf(MediaType.ApplicationJson),
            commandId = COMMAND_ID,
            handlerCommandId = COMMAND_ID,
            tags = setOf("Certificates"),
            summary = "Revoke a certificate issued by a CA key",
        )
    }

    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.UPDATE
    override val httpEndpoint: HttpEndpointDescriptor get() = ENDPOINT
}

interface GetCertificateRevocationListServiceCommand :
    ServiceCommand<GetCertificateRevocationListInput, CertificateRevocationListOutput, IdkError>,
    PublicApiCommand {
    companion object {
        const val COMMAND_ID = "kms.certificate-authorities.crl"
        val ENDPOINT = HttpEndpointDescriptor(
            method = HttpMethod.GET,
            pathPattern = "/certificate-authorities/{caAlias}/crl",
            produces = setOf(PkixCrlMediaType),
            commandId = COMMAND_ID,
            handlerCommandId = COMMAND_ID,
            tags = setOf("Certificates"),
            summary = "Get the current CRL of a CA key",
        )
    }

    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.READ
    override val httpEndpoint: HttpEndpointDescriptor get() = ENDPOINT
}
