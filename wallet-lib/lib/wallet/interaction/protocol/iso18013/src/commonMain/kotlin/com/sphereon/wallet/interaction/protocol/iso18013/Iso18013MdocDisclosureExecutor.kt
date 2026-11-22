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
import com.sphereon.mdoc.data.device.DeviceResponseStatus
import com.sphereon.mdoc.data.device.DocRequest
import com.sphereon.mdoc.data.device.DocumentError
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
import com.sphereon.wallet.interaction.WalletClaimDescriptor
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCredentialRequirement
import com.sphereon.wallet.interaction.WalletCredentialSelectionRequest
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletRegistrationAssessment
import com.sphereon.wallet.interaction.WalletRegistrationDecision
import com.sphereon.wallet.interaction.WalletRegistrationOutcome
import com.sphereon.wallet.interaction.WalletRelyingPartyCertificates
import com.sphereon.wallet.interaction.WalletRelyingPartyPolicy
import com.sphereon.wallet.interaction.WalletRequestedClaim
import com.sphereon.wallet.interaction.withRegistration
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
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
    /** Received requests awaiting the holder's decision, by interaction session. */
    private val pending = mutableMapOf<WalletInteractionSessionId, PendingRequest>()
    private val pendingLock = Mutex()

    private class PendingRequest(
        val transfer: TransferManager,
        val deviceRequest: DeviceRequest,
        val requirementIds: List<String>,
        /** The registered claim paths per requirement when only the registered part is shared. */
        val registeredSubset: Map<String, List<List<JsonElement>>>?,
    )

    override suspend fun receiveRequest(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Iso18013RequestReceiveResult {
        val transfer =
            when (val opened = openTransfer(context)) {
                is OpenedTransfer.Open -> opened.transfer
                is OpenedTransfer.Unavailable ->
                    return Iso18013RequestReceiveResult.Failed(opened.failure.code, opened.failure.messageKey, opened.failure.retryable, opened.failure.arguments)
            }
        var received: DeviceRequest? = null
        return try {
            val deviceRequest = transfer.receiveDeviceRequest().also { received = it }
            val reviewed = review(context, state, transfer, deviceRequest)
            pendingLock.withLock {
                pending[context.sessionId] = PendingRequest(transfer, deviceRequest, reviewed.requirementIds, reviewed.registeredSubset)
            }
            Iso18013RequestReceiveResult.Received(reviewed.review)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // A request the wallet could not review is not answered with data; the reader is told so when it is known.
            received?.let { sendRefusal(transfer, it) }
            Iso18013RequestReceiveResult.Failed(
                code = WalletInteractionFailureCodes.ISO18013_DEVICE_RESPONSE_FAILED,
                messageKey = "wallet.interaction.error.iso18013_device_response_failed",
            )
        }
    }

    override suspend fun refuse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Iso18013RefusalOutcome {
        val request = pendingLock.withLock { pending.remove(context.sessionId) } ?: return Iso18013RefusalOutcome.NO_READER_SESSION
        return sendRefusal(request.transfer, request.deviceRequest)
    }

    override suspend fun sendDeviceResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): Iso18013DisclosureExecutionResult {
        val received = pendingLock.withLock { pending.remove(context.sessionId) }
        if (received != null) {
            return respond(context, state, received.transfer, received.deviceRequest.withRegisteredSubset(received.requirementIds, received.registeredSubset), received.deviceRequest)
        }
        if (context.adapterValue(DEVICE_REQUEST_RECEIVED_PRIVATE_KEY) == "true") {
            // The holder reviewed a request this executor no longer holds; answering a fresh one would share without consent.
            return failed(
                code = WalletInteractionFailureCodes.ISO18013_DEVICE_RESPONSE_FAILED,
                messageKey = "wallet.interaction.error.iso18013_device_response_failed",
            )
        }
        // A caller that did not receive the request first: the request is read now, and a request the wallet provider's
        // policy does not let through without a review is refused, and the reader told so.
        val transfer =
            when (val opened = openTransfer(context)) {
                is OpenedTransfer.Open -> opened.transfer
                is OpenedTransfer.Unavailable -> return opened.failure
            }
        return try {
            val deviceRequest = transfer.receiveDeviceRequest()
            val reviewed = review(context, state, transfer, deviceRequest)
            when (reviewed.review.decision) {
                WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED -> {
                    sendRefusal(transfer, deviceRequest)
                    failed(
                        code = WalletInteractionFailureCodes.ISO18013_REGISTRATION_CERTIFICATE_REQUIRED,
                        messageKey = "wallet.interaction.error.registration_certificate_required",
                    )
                }
                WalletRegistrationDecision.REJECT_OVER_ASKING,
                WalletRegistrationDecision.DISCLOSE_REGISTERED_SUBSET,
                -> {
                    sendRefusal(transfer, deviceRequest)
                    failed(
                        code = WalletInteractionFailureCodes.ISO18013_READER_OVER_ASKING,
                        messageKey = "wallet.interaction.error.reader_over_asking",
                    )
                }
                WalletRegistrationDecision.WARN_AND_APPROVE,
                WalletRegistrationDecision.PROCEED,
                -> respond(context, state, transfer, deviceRequest, deviceRequest)
            }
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

    /** Creates and sends the response to [request]; when that fails the reader is told nothing is shared for [received]. */
    private suspend fun respond(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        transfer: TransferManager,
        request: DeviceRequest,
        received: DeviceRequest,
    ): Iso18013DisclosureExecutionResult {
        val deviceResponse =
            try {
                val effectiveDocumentProvider = documentProviderResolver?.resolve(context, state) ?: documentProvider
                if (effectiveDocumentProvider != null) {
                    transfer.registerIso18013SigningResponseProcessor(
                        documentProvider = effectiveDocumentProvider,
                        selectedCredentialIds = context.selectedCredentialIds(),
                        deviceResponseCborCodec = deviceResponseCborCodec,
                        zkProofProviders = zkProofProviders,
                        documentResponseEncryptionProviders = documentResponseEncryptionProviders,
                    )
                }
                transfer.createResponse(request, effectiveDocumentProvider)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                val outcome = sendRefusal(transfer, received)
                return failed(
                    code = WalletInteractionFailureCodes.ISO18013_DEVICE_RESPONSE_FAILED,
                    messageKey = "wallet.interaction.error.iso18013_device_response_failed",
                    arguments = mapOf(READER_INFORMED_ARGUMENT to (outcome == Iso18013RefusalOutcome.READER_INFORMED).toString()),
                )
            }
        return try {
            transfer.sendDeviceResponse(deviceResponse)
            Iso18013DisclosureExecutionResult.Sent()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            failed(
                code = WalletInteractionFailureCodes.ISO18013_DEVICE_RESPONSE_FAILED,
                messageKey = "wallet.interaction.error.iso18013_device_response_failed",
            )
        }
    }

    /**
     * Reviews [deviceRequest]: one requirement per document request, the reader's trust resolved with its access
     * certificate (the authenticated `readerAuth` chain) and `euWrprc` registration certificates (ETSI TS 119 472-2
     * ISO/IEC 18013-REQ-08), and the registration assessment and decision the OpenID4VP path makes as well. Only a
     * reader acting in the EUDI Wallet ecosystem is assessed; any other reader keeps its request as is.
     */
    private suspend fun review(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        transfer: TransferManager,
        deviceRequest: DeviceRequest,
    ): ReviewedRequest {
        val docRequests = deviceRequest.effectiveDocRequests()
        val requirementIds = requirementIdsOf(docRequests)
        val evidence = docRequests.map { transfer.evaluateReaderAuthentication(it, requireReaderAuthentication = false) }
        val authenticated = evidence.firstOrNull { !it.signature.error && it.readerCertificateChain.isNotEmpty() }
        val accessChain = authenticated?.readerCertificateChain.orEmpty()
        val readerCertificate =
            authenticated?.let {
                Iso18013ReaderCertificate(
                    chain = it.readerCertificateChain,
                    organizationName = it.accessCertificate?.organizationName?.takeIf(String::isNotBlank),
                    commonName = it.accessCertificate?.commonName?.takeIf(String::isNotBlank),
                )
            }
        val certificates =
            WalletRelyingPartyCertificates(
                accessCertificateChain = accessChain,
                registrationCertificates = evidence.mapNotNull { it.euWrprc?.takeIf(ByteArray::isNotEmpty)?.encodeToBase64Url() }.distinct(),
            )
        val reader = state.counterparty ?: WalletCounterpartySummary(role = WalletCounterpartyRole.MDOC_READER, identifier = "mdoc-reader")
        val trust =
            certificates.takeUnless { it.isEmpty }?.let {
                context.trustResolver.resolve(
                    WalletCounterpartyTrustRequest(counterparty = reader, protocol = WalletProtocol.ISO18013, relyingPartyCertificates = it),
                )
            }
        val provider = documentProviderResolver?.resolve(context, state) ?: documentProvider
        val docTypes = docRequests.map { it.itemsRequest.docType.toString() }.toSet()
        val candidates = (provider as? Iso18013CandidateCredentialSource)?.candidateCredentialIds(docTypes).orEmpty()
        val requirements =
            docRequests.mapIndexed { index, docRequest ->
                val paths = docRequest.claimPaths()
                WalletCredentialRequirement(
                    id = requirementIds[index],
                    format = MSO_MDOC_FORMAT,
                    requiredClaimPaths = paths,
                    candidateCredentialIds = candidates[docRequest.itemsRequest.docType.toString()].orEmpty(),
                    requestedClaims = paths.map { WalletRequestedClaim(path = it) },
                )
            }
        val requestedClaims =
            docRequests.flatMap { docRequest ->
                docRequest.itemsRequest.nameSpaces.flatMap { (nameSpace, elements) ->
                    elements.map { (element, intentToRetain) ->
                        WalletClaimDescriptor(
                            path = listOf(JsonPrimitive(nameSpace.toString()), JsonPrimitive(element.toString())),
                            intentToRetain = intentToRetain.toString().toBooleanStrictOrNull(),
                        )
                    }
                }
            }
        val selection = WalletCredentialSelectionRequest(requirements, satisfiable = requirements.all { it.candidateCredentialIds.isNotEmpty() })
        val requested = requirementIds.zip(evidence).associate { (id, item) -> id to item.requestedCredential.copy(id = id) }
        val assessment = WalletRegistrationAssessment.assess(trust?.relyingParty, requested, overAskingEvaluator).takeIf { it.eudiContext }
        var decision = assessment?.takeIf { requirements.isNotEmpty() }?.decide(relyingPartyPolicy, clock.now()) ?: WalletRegistrationDecision.PROCEED
        var assessedSelection = selection
        var registeredSubset: Map<String, List<List<JsonElement>>>? = null
        if (assessment != null) {
            val subset = decision == WalletRegistrationDecision.DISCLOSE_REGISTERED_SUBSET
            assessedSelection = selection.withRegistration(assessment, relyingPartyPolicy.overAsking, registeredSubset = subset)
            if (subset) {
                registeredSubset =
                    assessment.byRequirement
                        .filterValues { it.outcome == WalletRegistrationOutcome.OUTSIDE_REGISTRATION }
                        .keys
                        .associateWith { assessment.registeredSubsetByRequirement[it].orEmpty() }
                val dropsDocument = registeredSubset.values.any { it.isEmpty() }
                // Dropping a document request renumbers the rest, which use cases and response encryption refer to by
                // position; such a request is refused rather than answered against the wrong numbers.
                val positional = deviceRequest.deviceRequestInfo?.useCases.orEmpty().isNotEmpty() ||
                    docRequests.any { it.itemsRequest.docRequestInfo?.docResponseEncryption != null }
                if (assessedSelection.requirements.isEmpty() || (dropsDocument && positional)) {
                    decision = WalletRegistrationDecision.REJECT_OVER_ASKING
                    registeredSubset = null
                }
            }
        }
        val assessedClaims =
            if (registeredSubset == null) {
                requestedClaims
            } else {
                val kept = assessedSelection.requirements.flatMap { it.requiredClaimPaths }.toSet()
                requestedClaims.filter { it.path in kept }
            }
        return ReviewedRequest(
            review =
                Iso18013RequestReview(
                    selection = assessedSelection,
                    requestedClaims = assessedClaims,
                    trust = trust,
                    decision = decision,
                    registrationInvalid = assessment?.registrationInvalid == true,
                    readerCertificate = readerCertificate,
                ),
            requirementIds = requirementIds,
            registeredSubset = registeredSubset,
        )
    }

    private class ReviewedRequest(
        val review: Iso18013RequestReview,
        val requirementIds: List<String>,
        val registeredSubset: Map<String, List<List<JsonElement>>>?,
    )

    private sealed interface OpenedTransfer {
        class Open(val transfer: TransferManager) : OpenedTransfer

        class Unavailable(val failure: Iso18013DisclosureExecutionResult.Failed) : OpenedTransfer
    }

    private suspend fun openTransfer(context: WalletInteractionContext): OpenedTransfer {
        val rawEntryPoint = context.adapterValue("entry_point.raw").orEmpty()
        if (rawEntryPoint.isBlank()) {
            return OpenedTransfer.Unavailable(
                failed(
                    code = WalletInteractionFailureCodes.ISO18013_ENGAGEMENT_MISSING,
                    messageKey = "wallet.interaction.error.iso18013_engagement_missing",
                    retryable = true,
                ),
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
                            return OpenedTransfer.Unavailable(
                                failed(
                                    code = WalletInteractionFailureCodes.ISO18013_ENGAGEMENT_FAILED,
                                    messageKey = "wallet.interaction.error.iso18013_engagement_failed",
                                    providerErrorCode = created.error.code,
                                ),
                            )
                        }
                        created.value
                    }
            OpenedTransfer.Open(engagement.start())
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            OpenedTransfer.Unavailable(
                failed(
                    code = WalletInteractionFailureCodes.ISO18013_DEVICE_RESPONSE_FAILED,
                    messageKey = "wallet.interaction.error.iso18013_device_response_failed",
                    retryable = true,
                ),
            )
        }
    }

    /**
     * Tells the reader that nothing is shared: a DeviceResponse without documents that names every requested document
     * with error code 0 (data not returned), ISO/IEC 18013-5 8.3.2.1.2.3. The transfer sends it in SessionData with
     * status 20 (session termination). A request without document requests gets status 10 (general error).
     */
    private suspend fun sendRefusal(
        transfer: TransferManager,
        deviceRequest: DeviceRequest,
    ): Iso18013RefusalOutcome =
        try {
            transfer.sendDeviceResponse(iso18013RefusalResponse(deviceRequest))
            Iso18013RefusalOutcome.READER_INFORMED
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            Iso18013RefusalOutcome.NOT_DELIVERED
        }

    private fun failed(
        code: String,
        messageKey: String,
        retryable: Boolean = false,
        providerErrorCode: String? = null,
        arguments: Map<String, String> = emptyMap(),
    ): Iso18013DisclosureExecutionResult.Failed =
        Iso18013DisclosureExecutionResult.Failed(
            code = code,
            messageKey = messageKey,
            retryable = retryable,
            arguments = providerErrorCode?.let { mapOf("providerErrorCode" to it) }.orEmpty() + arguments,
        )

    internal companion object {
        /** Private session key the adapter sets once the request was received for the holder's review. */
        const val DEVICE_REQUEST_RECEIVED_PRIVATE_KEY: String = "device_request.received"

        /** Private session key holding the credentials the holder chose, comma separated. */
        const val SELECTED_CREDENTIAL_IDS_PRIVATE_KEY: String = "selected_credential_ids"

        /** Failure argument telling whether the reader was told that nothing is shared. */
        const val READER_INFORMED_ARGUMENT: String = "readerInformed"

        const val MSO_MDOC_FORMAT: String = "mso_mdoc"
    }
}

/**
 * Lists the stored credentials that can answer a document request, by docType, so the holder sees what would be shared
 * before anything is sent.
 */
interface Iso18013CandidateCredentialSource {
    suspend fun candidateCredentialIds(docTypes: Set<String>): Map<String, List<String>>
}

private suspend fun WalletInteractionContext.adapterValue(key: String): String? =
    privateSessionStore
        .get(sessionId, Iso18013WalletInteractionProtocolAdapter.ADAPTER_ID)
        ?.values
        ?.get(key)

private suspend fun WalletInteractionContext.selectedCredentialIds(): Set<String> =
    adapterValue(Iso18013MdocDisclosureExecutor.SELECTED_CREDENTIAL_IDS_PRIVATE_KEY)
        .orEmpty()
        .split(',')
        .filter(String::isNotBlank)
        .toSet()

/** One requirement id per document request: its docType, numbered when the request asks for one docType twice. */
internal fun requirementIdsOf(docRequests: List<DocRequest>): List<String> {
    val docTypes = docRequests.map { it.itemsRequest.docType.toString() }
    val seen = mutableMapOf<String, Int>()
    return docTypes.map { docType ->
        val count = seen.getOrElse(docType) { 0 }
        seen[docType] = count + 1
        if (docTypes.count { it == docType } == 1) docType else "$docType#$count"
    }
}

/** The requested data elements as `[namespace, element]` claim paths. */
internal fun DocRequest.claimPaths(): List<List<JsonElement>> =
    itemsRequest.nameSpaces.flatMap { (nameSpace, elements) ->
        elements.keys.map { element -> listOf(JsonPrimitive(nameSpace.toString()), JsonPrimitive(element.toString())) }
    }

/**
 * This request narrowed to [subset] (claim paths by requirement id, [requirementIds] in document-request order): a
 * document request with an empty subset is removed, one with a subset asks only for those data elements.
 */
internal fun DeviceRequest.withRegisteredSubset(
    requirementIds: List<String>,
    subset: Map<String, List<List<JsonElement>>>?,
): DeviceRequest {
    if (subset.isNullOrEmpty()) return this
    val narrowed =
        effectiveDocRequests().mapIndexedNotNull { index, docRequest ->
            val paths = subset[requirementIds.getOrNull(index)] ?: return@mapIndexedNotNull docRequest
            if (paths.isEmpty()) return@mapIndexedNotNull null
            val nameSpaces =
                docRequest.itemsRequest.nameSpaces
                    .mapValues { (nameSpace, elements) ->
                        elements.filterKeys { element -> listOf(JsonPrimitive(nameSpace.toString()), JsonPrimitive(element.toString())) in paths }
                    }.filterValues { it.isNotEmpty() }
            // The received encodings no longer match the narrowed items, so they are dropped.
            docRequest.copy(itemsRequest = docRequest.itemsRequest.copy(nameSpaces = nameSpaces, original = null), original = null)
        }
    return copy(docRequests = narrowed.toTypedArray(), oid4vpRequest = null)
}

/** The DeviceResponse that shares nothing: every requested document with error code 0, or status 10 without any. */
internal fun iso18013RefusalResponse(deviceRequest: DeviceRequest): DeviceResponse {
    val docTypes = deviceRequest.effectiveDocRequests().map { it.itemsRequest.docType }.distinct()
    return DeviceResponse
        .Builder()
        .withDocumentErrors(docTypes.map { mapOf(it to DocumentError(DOCUMENT_ERROR_DATA_NOT_RETURNED)) }.toTypedArray())
        .withStatus(if (docTypes.isEmpty()) DeviceResponseStatus(DEVICE_RESPONSE_GENERAL_ERROR) else DeviceResponseStatus(0u))
        .build()
}

/** ISO/IEC 18013-5 8.3.2.1.2.3: document and data element error code 0, data not returned. */
private const val DOCUMENT_ERROR_DATA_NOT_RETURNED: Int = 0

/** ISO/IEC 18013-5 8.3.2.1.2.3: status 10, general error. */
private const val DEVICE_RESPONSE_GENERAL_ERROR: UInt = 10u

private fun TransferManager.registerIso18013SigningResponseProcessor(
    documentProvider: DocumentProvider,
    selectedCredentialIds: Set<String>,
    deviceResponseCborCodec: DeviceResponseCborCodec?,
    zkProofProviders: List<ZkProofProvider>,
    documentResponseEncryptionProviders: List<DocumentResponseEncryptionProvider>,
) {
    registerCustomResponseSelectors(
        requestResponseProcesser =
            Iso18013SigningRequestResponseProcessor(
                transferManager = this,
                documentProvider = documentProvider,
                selectedCredentialIds = selectedCredentialIds,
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
    private val selectedCredentialIds: Set<String>,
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
            val availableDocuments = provider.getDocuments(Iso18013DocumentSelectorData(requestedDocTypes, selectedCredentialIds))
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
    /** The credentials the holder chose; empty leaves the choice to the provider. */
    val selectedCredentialIds: Set<String> = emptySet(),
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
