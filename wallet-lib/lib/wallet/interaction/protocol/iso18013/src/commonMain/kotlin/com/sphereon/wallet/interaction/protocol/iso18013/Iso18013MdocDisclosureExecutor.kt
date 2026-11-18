/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.iso18013

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.asErrorResult
import com.sphereon.core.api.asOkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.cose.CoseKeyType
import com.sphereon.mdoc.data.device.DeviceNameSpaces
import com.sphereon.mdoc.data.device.DeviceRequest
import com.sphereon.mdoc.data.device.DeviceResponse
import com.sphereon.mdoc.data.device.DeviceResponseCborCodec
import com.sphereon.mdoc.data.device.DocRequest
import com.sphereon.mdoc.data.device.DocumentWithKeyAlias
import com.sphereon.mdoc.data.device.DocumentResponseEncryptionProvider
import com.sphereon.mdoc.data.device.DocumentResponseEncryptionProviderResolver
import com.sphereon.mdoc.data.device.EncryptedDocumentsPlaintext
import com.sphereon.mdoc.data.device.ZkProofProvider
import com.sphereon.mdoc.data.device.ZkProofProviderResolver
import com.sphereon.mdoc.data.device.createZkDocument
import com.sphereon.mdoc.data.device.matchesIssuerIdentifiers
import com.sphereon.mdoc.engagement.MdocEngagementManager
import com.sphereon.mdoc.transfer.DocumentProvider
import com.sphereon.mdoc.transfer.DocumentRequestSingleDocumentSelector
import com.sphereon.mdoc.transfer.RequestDocumentsSelector
import com.sphereon.mdoc.transfer.RequestResponseProcessor
import com.sphereon.mdoc.transfer.TransferManager
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.trust.eudi.wrp.WrpOverAskingEvaluator
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpOverAskingEvaluator
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletRegistrationAssessment
import com.sphereon.wallet.interaction.WalletRegistrationDecision
import com.sphereon.wallet.interaction.WalletRelyingPartyCertificates
import com.sphereon.wallet.interaction.WalletRelyingPartyPolicy
import kotlinx.coroutines.CancellationException
import kotlin.time.Clock

fun interface Iso18013DocumentProviderResolver {
    suspend fun resolve(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): DocumentProvider?
}

class Iso18013MdocDisclosureExecutor(
    private val engagementManager: MdocEngagementManager,
    private val documentProvider: DocumentProvider? = null,
    private val documentProviderResolver: Iso18013DocumentProviderResolver? = null,
    private val deviceResponseCborCodec: DeviceResponseCborCodec? = null,
    private val zkProofProviders: List<ZkProofProvider> = emptyList(),
    private val documentResponseEncryptionProviders: List<DocumentResponseEncryptionProvider> = emptyList(),
    /** The wallet provider's policy for readers that over-ask or present no valid registration certificate. */
    private val relyingPartyPolicy: WalletRelyingPartyPolicy = WalletRelyingPartyPolicy.default,
    private val overAskingEvaluator: WrpOverAskingEvaluator = DefaultWrpOverAskingEvaluator(),
    private val clock: Clock = Clock.System,
) : Iso18013DisclosureExecutor {
    override suspend fun sendDeviceResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Iso18013DisclosureExecutionResult {
        val rawEntryPoint =
            context.privateSessionStore
                .get(context.sessionId, Iso18013WalletInteractionProtocolAdapter.ADAPTER_ID)
                ?.values
                ?.get("entry_point.raw")
                .orEmpty()
        if (rawEntryPoint.isBlank()) {
            return failed(
                code = WalletInteractionFailureCodes.ISO18013_ENGAGEMENT_MISSING,
                messageKey = "wallet.interaction.error.iso18013_engagement_missing",
                retryable = true,
            )
        }
        return try {
            // The protocol adapter validates and materializes the TO_APP engagement during
            // start(). Reuse that instance for the response so the transfer retains the
            // ReaderEngagement and its declared ISO 18013-7 WEBSITE retrieval method. Calling
            // toApp() again would close the active engagement and cancel its event scope before
            // the response is sent. A direct call remains the fallback for callers that invoke
            // this executor without the adapter start step.
            val engagement =
                engagementManager.toAppEngagement.value
                    ?: run {
                        val created = engagementManager.toApp(rawEntryPoint, autoStart = false)
                        if (created.isErr) {
                            return failed(
                                code = WalletInteractionFailureCodes.ISO18013_ENGAGEMENT_FAILED,
                                messageKey = "wallet.interaction.error.iso18013_engagement_failed",
                                providerErrorCode = created.error.code,
                            )
                        }
                        created.value
                    }
            val transfer = engagement.start()
            val deviceRequest = transfer.receiveDeviceRequest()
            registrationRefusal(context, state, transfer, deviceRequest)?.let { return it }
            val effectiveDocumentProvider = documentProviderResolver?.resolve(context, state) ?: documentProvider
            if (effectiveDocumentProvider != null) {
                transfer.registerIso18013SigningResponseProcessor(
                    documentProvider = effectiveDocumentProvider,
                    deviceResponseCborCodec = deviceResponseCborCodec,
                    zkProofProviders = zkProofProviders,
                    documentResponseEncryptionProviders = documentResponseEncryptionProviders,
                )
            }
            val deviceResponse = transfer.createResponse(deviceRequest, effectiveDocumentProvider)
            transfer.sendDeviceResponse(deviceResponse)
            Iso18013DisclosureExecutionResult.Sent()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            failed(
                code = WalletInteractionFailureCodes.ISO18013_DEVICE_RESPONSE_FAILED,
                messageKey = "wallet.interaction.error.iso18013_device_response_failed",
                retryable = true,
            )
        }
    }

    /**
     * Evaluates each document request's reader access certificate and `euWrprc` registration certificate (ETSI TS 119
     * 472-2 ISO/IEC 18013-REQ-08) through the wallet's trust resolver and refuses the response when the wallet
     * provider's policy says so: over-asking under [com.sphereon.wallet.interaction.WalletOverAskingPolicy.REJECT],
     * or a missing or invalid registration certificate where one is mandatory. The registered subset cannot be applied
     * to a device request that was already consented to, so that policy refuses over-asking as well.
     */
    private suspend fun registrationRefusal(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        transfer: TransferManager,
        deviceRequest: DeviceRequest,
    ): Iso18013DisclosureExecutionResult.Failed? {
        val reader = state.counterparty ?: WalletCounterpartySummary(role = WalletCounterpartyRole.MDOC_READER, identifier = "mdoc-reader")
        // Only a reader acting in the EUDI Wallet ecosystem is assessed; without any relying-party certificate it is not.
        for (docRequest in deviceRequest.effectiveDocRequests()) {
            val evidence = transfer.evaluateReaderAuthentication(docRequest, requireReaderAuthentication = false)
            val authenticated = !evidence.signature.error && evidence.readerCertificateChain.isNotEmpty()
            val certificates =
                WalletRelyingPartyCertificates(
                    accessCertificateChain = if (authenticated) evidence.readerCertificateChain else emptyList(),
                    registrationCertificates = listOfNotNull(evidence.euWrprc?.takeIf { it.isNotEmpty() }?.encodeToBase64Url()),
                )
            if (certificates.isEmpty) continue
            val trust =
                context.trustResolver.resolve(
                    WalletCounterpartyTrustRequest(
                        counterparty = reader,
                        protocol = WalletProtocol.ISO18013,
                        relyingPartyCertificates = certificates.takeUnless { it.isEmpty },
                    ),
                )
            val requested = evidence.requestedCredential
            val assessment =
                WalletRegistrationAssessment.assess(
                    trust.relyingParty,
                    mapOf((requested.id ?: requested.doctype ?: docRequest.itemsRequest.docType.toString()) to requested),
                    overAskingEvaluator,
                )
            when (assessment.decide(relyingPartyPolicy, clock.now())) {
                WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED ->
                    return failed(
                        code = WalletInteractionFailureCodes.ISO18013_REGISTRATION_CERTIFICATE_REQUIRED,
                        messageKey = "wallet.interaction.error.registration_certificate_required",
                    )
                WalletRegistrationDecision.REJECT_OVER_ASKING,
                WalletRegistrationDecision.DISCLOSE_REGISTERED_SUBSET,
                ->
                    return failed(
                        code = WalletInteractionFailureCodes.ISO18013_READER_OVER_ASKING,
                        messageKey = "wallet.interaction.error.reader_over_asking",
                    )
                WalletRegistrationDecision.WARN_AND_APPROVE,
                WalletRegistrationDecision.PROCEED,
                -> Unit
            }
        }
        return null
    }

    private fun failed(
        code: String,
        messageKey: String,
        retryable: Boolean = false,
        providerErrorCode: String? = null,
    ): Iso18013DisclosureExecutionResult.Failed =
        Iso18013DisclosureExecutionResult.Failed(
            code = code,
            messageKey = messageKey,
            retryable = retryable,
            arguments = providerErrorCode?.let { mapOf("providerErrorCode" to it) }.orEmpty(),
        )
}

private fun TransferManager.registerIso18013SigningResponseProcessor(
    documentProvider: DocumentProvider,
    deviceResponseCborCodec: DeviceResponseCborCodec?,
    zkProofProviders: List<ZkProofProvider>,
    documentResponseEncryptionProviders: List<DocumentResponseEncryptionProvider>,
) {
    registerCustomResponseSelectors(
        requestResponseProcesser =
            Iso18013SigningRequestResponseProcessor(
                transferManager = this,
                documentProvider = documentProvider,
                deviceResponseCborCodec = deviceResponseCborCodec,
                zkProofProviders = zkProofProviders,
                documentResponseEncryptionProviders = documentResponseEncryptionProviders,
            ),
        requestDocumentsSelector = UnusedIso18013RequestDocumentsSelector,
        docRequestSingleDocumentSelector = UnusedIso18013DocumentSelector,
    )
}

private class Iso18013SigningRequestResponseProcessor(
    private val transferManager: TransferManager,
    private val documentProvider: DocumentProvider,
    private val deviceResponseCborCodec: DeviceResponseCborCodec?,
    private val zkProofProviders: List<ZkProofProvider>,
    private val documentResponseEncryptionProviders: List<DocumentResponseEncryptionProvider>,
) : RequestResponseProcessor {
    override suspend fun createDeviceResponse(
        deviceRequest: DeviceRequest,
        documentProvider: DocumentProvider?,
    ): IdkResult<DeviceResponse, IdkErrorType> {
        val docRequests = deviceRequest.effectiveDocRequests()
        if (docRequests.isEmpty()) {
            return IdkError
                .ILLEGAL_ARGUMENT_ERROR(arg = "DeviceRequest contains no document requests")
                .asErrorResult()
        }

        docRequests
            .mapNotNull { it.itemsRequest.docRequestInfo?.zkRequest }
            .forEach { request ->
                val provider = ZkProofProviderResolver.resolve(request, zkProofProviders)
                if (provider.isErr) {
                    return IdkError
                        .ILLEGAL_ARGUMENT_ERROR(arg = provider.error.code)
                        .asErrorResult()
                }
            }

        return try {
            val provider = documentProvider ?: this.documentProvider
            val requestedDocTypes = docRequests.map { it.itemsRequest.docType.toString() }.toSet()
            val availableDocuments = provider.getDocuments(Iso18013DocumentSelectorData(requestedDocTypes))
            val selectedDocuments = selectIso18013Documents(deviceRequest, docRequests, availableDocuments)
                .onFailure { return it.asErrorResult() }
                .value
            val signedDocuments = selectedDocuments.map { (request, selectedDocument) ->
                request to transferManager.signDocument(
                    request = request,
                    document = selectedDocument.document,
                    deviceKeyInfo = selectedDocument.signingKeyInfo(),
                    deviceNamespaces = DeviceNameSpaces(mapOf()),
                )
            }
            val clearDocuments = mutableListOf<com.sphereon.mdoc.data.device.Document>()
            val zkDocuments = mutableListOf<com.sphereon.mdoc.data.device.ZkDocument>()
            val encryptedDocuments = mutableListOf<com.sphereon.mdoc.data.device.EncryptedDocuments>()
            signedDocuments.forEach { (request, signedDocument) ->
                val zkRequest = request.itemsRequest.docRequestInfo?.zkRequest
                val zkProvider =
                    zkRequest?.let {
                        val resolved = ZkProofProviderResolver.resolve(it, zkProofProviders)
                        if (resolved.isErr) {
                            return resolved.error.asErrorResult()
                        }
                        resolved.value
                    }
                val zkDocument =
                    if (zkRequest != null && zkProvider != null) {
                        zkProvider
                            .createZkDocument(
                                request = zkRequest,
                                document = signedDocument,
                                sessionTranscript = transferManager.getSessionTranscript().data(),
                            ).onFailure { return it.asErrorResult() }
                            .value
                    } else {
                        null
                    }
                val encryptionParameters = request.itemsRequest.docRequestInfo?.docResponseEncryption
                if (encryptionParameters == null && zkDocument == null) {
                    clearDocuments += signedDocument
                } else if (encryptionParameters == null) {
                    zkDocuments += requireNotNull(zkDocument)
                } else {
                    val docRequestId =
                        docRequests.indexOfFirst { it === request }.takeIf { it >= 0 }
                            ?: docRequests.indexOf(request).takeIf { it >= 0 }
                            ?: return IdkError
                                .ILLEGAL_ARGUMENT_ERROR(arg = "Encrypted document does not map to a DeviceRequest docRequests entry")
                                .asErrorResult()
                    val encryptionProvider =
                        DocumentResponseEncryptionProviderResolver
                            .resolve(encryptionParameters, documentResponseEncryptionProviders)
                            .onFailure { return it.asErrorResult() }
                            .value
                    val encrypted =
                        encryptionProvider
                            .encrypt(
                                plaintext =
                                    if (zkDocument == null) {
                                        EncryptedDocumentsPlaintext(documents = listOf(signedDocument))
                                    } else {
                                        EncryptedDocumentsPlaintext(zkDocuments = listOf(zkDocument))
                                    },
                                parameters = encryptionParameters,
                                sessionTranscript = transferManager.getSessionTranscript().data(),
                                docRequestID = docRequestId.toUInt(),
                            )
                            .onFailure { return it.asErrorResult() }
                            .value
                    encryptedDocuments += encrypted
                }
            }
            val response = DeviceResponse
                .Builder()
                .withDocuments(clearDocuments.toTypedArray())
                .withZkDocuments(zkDocuments.takeIf { it.isNotEmpty() }?.toTypedArray())
                .withEncryptedDocuments(encryptedDocuments.takeIf { it.isNotEmpty() }?.toTypedArray())
                .build()
            val maximumResponseSize =
                docRequests
                    .mapNotNull { it.itemsRequest.docRequestInfo?.maximumResponseSize }
                    .minOrNull()
            if (maximumResponseSize == null) {
                response.asOkResult()
            } else {
                val codec = deviceResponseCborCodec
                    ?: return IdkError
                        .ILLEGAL_ARGUMENT_ERROR(
                            arg = "maximumResponseSize was requested but no DeviceResponseCborCodec is configured",
                        ).asErrorResult()
                val encoded = codec.encode(response)
                if (encoded.isErr) {
                    return encoded.error.asErrorResult()
                }
                if (encoded.value.size.toUInt() > maximumResponseSize) {
                    return IdkError
                        .ILLEGAL_ARGUMENT_ERROR(
                            arg = "DeviceResponse exceeds maximumResponseSize ($maximumResponseSize bytes)",
                        ).asErrorResult()
                }
                response.asOkResult()
            }
        } catch (expected: Exception) {
            IdkError
                .UNKNOWN_ERROR(
                    message = "Failed to create ISO 18013 device response: ${expected.message}",
                    exception = expected,
                ).asErrorResult()
        }
    }
}

/**
 * Selects the declared document set for each mandatory/optional use case. The old
 * implementation selected one document per request and therefore ignored the
 * second-edition use-case contract entirely.
 */
private fun selectIso18013Documents(
    deviceRequest: DeviceRequest,
    docRequests: List<DocRequest>,
    availableDocuments: Set<DocumentWithKeyAlias>,
): IdkResult<List<Pair<DocRequest, DocumentWithKeyAlias>>, IdkErrorType> {
    val available = availableDocuments.toList()
    val uniqueDocumentSetRequired = docRequests.any { it.itemsRequest.docRequestInfo?.uniqueDocSetRequired == true }

    fun candidateFor(request: DocRequest): DocumentWithKeyAlias? {
        val identifiers = request.itemsRequest.docRequestInfo?.issuerIdentifiers.orEmpty()
        return available.firstOrNull { candidate ->
            candidate.document.docType == request.itemsRequest.docType &&
                candidate.document.issuerSigned.issuerAuth.matchesIssuerIdentifiers(identifiers)
        }
    }

    fun resolveRequests(requests: List<DocRequest>): List<Pair<DocRequest, DocumentWithKeyAlias>>? {
        val selected = requests.map { request -> request to (candidateFor(request) ?: return null) }
        if (uniqueDocumentSetRequired && selected.map { it.second }.distinct().size != selected.size) {
            return null
        }
        return selected
    }

    val useCases = deviceRequest.deviceRequestInfo?.useCases.orEmpty()
    if (useCases.isEmpty()) {
        val selected = resolveRequests(docRequests)
            ?: return IdkError.NOT_FOUND_ERROR(resource = "No document set satisfies the DeviceRequest").asErrorResult()
        return selected.asOkResult()
    }

    val selected = mutableListOf<Pair<DocRequest, DocumentWithKeyAlias>>()
    for ((useCaseIndex, useCase) in useCases.withIndex()) {
        val chosen =
            useCase.documentSets
                .asSequence()
                .filter { it.isNotEmpty() }
                .mapNotNull { documentSet ->
                    if (documentSet.any { requestIndex ->
                            requestIndex > Int.MAX_VALUE.toUInt() || docRequests.getOrNull(requestIndex.toInt()) == null
                        }
                    ) {
                        null
                    } else {
                        resolveRequests(documentSet.map { requestIndex -> docRequests[requestIndex.toInt()] })
                    }
                }.firstOrNull { candidateSet ->
                    !uniqueDocumentSetRequired || candidateSet.none { (_, document) -> selected.any { it.second == document } }
                }
        if (chosen == null) {
            if (useCase.mandatory) {
                return IdkError.NOT_FOUND_ERROR(resource = "Mandatory ISO 18013 use case $useCaseIndex cannot be satisfied").asErrorResult()
            }
            continue
        }
        selected += chosen
    }
    return selected.asOkResult()
}

internal data class Iso18013DocumentSelectorData(
    val requestedDocTypes: Set<String>,
)

private fun DocumentWithKeyAlias.signingKeyInfo(): KeyInfo<CoseKeyType>? {
    val alias = keyAlias.takeIf { it.isNotBlank() } ?: return null
    return KeyInfo(alias = alias, providerId = providerId.takeIf { it.isNotBlank() })
}

private object UnusedIso18013RequestDocumentsSelector : RequestDocumentsSelector {
    override suspend fun selectDocuments(
        deviceRequest: DeviceRequest,
        minDocRequests: Int,
        documentProvider: DocumentProvider?,
    ): IdkResult<Map<DocRequest, DocumentWithKeyAlias>, IdkErrorType> =
        IdkError
            .UNKNOWN_ERROR(message = "ISO 18013 signing response processor should handle document selection directly")
            .asErrorResult()
}

private object UnusedIso18013DocumentSelector : DocumentRequestSingleDocumentSelector {
    override suspend fun select(
        docRequest: DocRequest,
        documentProvider: DocumentProvider?,
        selectorData: Any?,
    ): IdkResult<Pair<DocRequest, DocumentWithKeyAlias>?, IdkErrorType> =
        IdkError
            .UNKNOWN_ERROR(message = "ISO 18013 signing response processor should handle document selection directly")
            .asErrorResult()
}
