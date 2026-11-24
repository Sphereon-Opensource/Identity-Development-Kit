/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.iso18013

import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.toException
import com.sphereon.mdoc.data.device.DocType
import com.sphereon.mdoc.data.device.Document
import com.sphereon.mdoc.data.device.DocumentWithKeyAlias
import com.sphereon.mdoc.data.device.IssuerSignedCborCodec
import com.sphereon.mdoc.data.mso.MobileSecurityObjectCborCodec
import com.sphereon.mdoc.data.mso.Status
import com.sphereon.mdoc.transfer.DocumentProvider
import com.sphereon.statuslist.CredentialStatusInput
import com.sphereon.statuslist.CredentialStatusMetadata
import com.sphereon.statuslist.CredentialStatusReference
import com.sphereon.statuslist.CredentialStatusDecision
import com.sphereon.statuslist.CredentialStatusPolicy
import com.sphereon.statuslist.MdocCredentialStatusMetadata
import com.sphereon.statuslist.evaluateCredentialStatus
import com.sphereon.statuslist.spi.CredentialStatusVerifier
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialMetadata
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.CredentialValidityState
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionState
import kotlin.time.Clock
import kotlin.time.Instant

class WalletStoreIso18013DocumentProviderResolver(
    private val credentialStore: WalletCredentialStore,
    private val issuerSignedCborCodec: IssuerSignedCborCodec,
    private val mobileSecurityObjectCborCodec: MobileSecurityObjectCborCodec,
    private val credentialStatusVerifiers: Set<CredentialStatusVerifier> = emptySet(),
    private val credentialStatusPolicy: CredentialStatusPolicy = CredentialStatusPolicy(requireStatus = true),
) : Iso18013DocumentProviderResolver {
    override suspend fun resolve(
        context: WalletInteractionContext,
        state: WalletInteractionState,
    ): DocumentProvider =
        WalletStoreIso18013DocumentProvider(
            credentialStore = credentialStore,
            walletUnitId = context.walletUnitId,
            issuerSignedCborCodec = issuerSignedCborCodec,
            mobileSecurityObjectCborCodec = mobileSecurityObjectCborCodec,
            credentialStatusVerifiers = credentialStatusVerifiers,
            credentialStatusPolicy = credentialStatusPolicy,
        )
}

class WalletStoreIso18013DocumentProvider(
    private val credentialStore: WalletCredentialStore,
    private val walletUnitId: String,
    private val issuerSignedCborCodec: IssuerSignedCborCodec,
    private val mobileSecurityObjectCborCodec: MobileSecurityObjectCborCodec,
    private val credentialStatusVerifiers: Set<CredentialStatusVerifier> = emptySet(),
    private val credentialStatusPolicy: CredentialStatusPolicy = CredentialStatusPolicy(requireStatus = true),
) : DocumentProvider,
    Iso18013CandidateCredentialSource {
    override suspend fun getDocuments(selectorData: Any?): Set<DocumentWithKeyAlias> {
        val selector = selectorData as? Iso18013DocumentSelectorData
        val requestedDocTypes = selector?.requestedDocTypes.orEmpty()
        val selected = selector?.selectedCredentialIds.orEmpty()
        val metadata = credentialMetadata(requestedDocTypes)
        val now = Clock.System.now()

        return metadata
            .filter { it.isPresentationCandidate() }
            // Only the credentials the holder chose are shared when a choice was made.
            .filter { selected.isEmpty() || it.credentialRecordId in selected }
            .mapNotNull { candidate -> candidate.toWalletDocument(now) }
            .toSet()
    }

    override suspend fun candidateCredentialIds(docTypes: Set<String>): Map<String, List<String>> =
        docTypes.associateWith { docType ->
            credentialMetadata(setOf(docType)).filter { it.isPresentationCandidate() }.map { it.credentialRecordId }
        }

    private suspend fun credentialMetadata(requestedDocTypes: Set<String>): List<CredentialMetadata> {
        if (requestedDocTypes.isEmpty()) {
            val result =
                credentialStore.listMetadata(
                    walletUnitId = walletUnitId,
                    filter =
                        com.sphereon.wallet.credential.CredentialMetadataFilter(
                            formats = setOf(CredentialFormat.MSO_MDOC),
                            lifecycleStates = setOf(CredentialLifecycleState.ACTIVE),
                        ),
                )
            if (result.isErr) error("Failed to list mdoc wallet credentials: ${result.error.code}")
            return result.value
        }

        val collected = linkedMapOf<String, CredentialMetadata>()
        for (docType in requestedDocTypes) {
            val result =
                credentialStore.findByCredentialTypeRef(
                    walletUnitId = walletUnitId,
                    ref =
                        CredentialTypeRef(
                            format = CredentialFormat.MSO_MDOC,
                            kind = CredentialTypeRefKind.MDOC_DOCTYPE,
                            value = docType,
                            source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                            primary = true,
                        ),
                )
            if (result.isErr) error("Failed to query mdoc wallet credentials for '$docType': ${result.error.code}")
            for (candidate in result.value) {
                collected[candidate.credentialRecordId] = candidate
            }
        }
        return collected.values.toList()
    }

    private suspend fun CredentialMetadata.toWalletDocument(now: Instant): DocumentWithKeyAlias? {
        // The copy is chosen from stored fields only, so the envelope picks it and only that copy's body is opened.
        val envelopeResult = credentialStore.getCredentialEnvelope(walletUnitId, credentialRecordId)
        if (envelopeResult.isErr) error("Failed to open mdoc wallet credential '$credentialRecordId': ${envelopeResult.error.code}")
        val chosen =
            envelopeResult.value
                ?.instances
                ?.firstOrNull { it.isPresentableMdoc(now) }
                ?: return null
        // This read builds the device response, right before the presentation, so the record and the chosen copy are
        // read with every store check; a copy that fails one is not presented. Candidate listing opens no body.
        val recordResult = credentialStore.getVerifiedCredentialWithInstanceBody(walletUnitId, credentialRecordId, chosen.id)
        if (recordResult.isErr) error("Failed to open mdoc wallet credential '$credentialRecordId': ${recordResult.error.code}")
        val record = recordResult.value ?: return null
        val instance =
            record.instances
                .firstOrNull { it.id == chosen.id && it.isPresentableMdoc(now) }
                ?: return null
        val docType =
            (record.credentialTypeRefs + credentialTypeRefs)
                .firstOrNull { it.format.isMdoc && it.kind == CredentialTypeRefKind.MDOC_DOCTYPE }
                ?.value
                ?: return null
        val issuerSignedBytes = instance.requireRaw().decodeFromBase64Url()
        val issuerSigned =
            issuerSignedCborCodec
                .decode(issuerSignedBytes)
                .getOrElse { throw it.toException() }
                .value

        // Every ISO presentation candidate must cross the authenticated MSO boundary. Persisted
        // claims or a status snapshot are not substitutes for signed MSO metadata, so the codec is
        // a required construction dependency rather than an optional runtime fallback.
        val payload = issuerSigned.issuerAuth.payload?.value ?: return null
        val mobileSecurityObject = mobileSecurityObjectCborCodec.decode(payload).getOrNull()?.value ?: return null

        // A reference in the authenticated MSO is a live holder-policy input, not an ordinary
        // disclosed claim. Require an installed verifier and fail closed on missing, malformed,
        // or unacceptable status resolution.
        if (!mobileSecurityObject.status.allowsPresentation()) return null

        return WalletStoreIso18013Document(
            providerId = "",
            keyAlias = instance.holderKeyRef?.alias.orEmpty(),
            document =
                Document(
                    docType = DocType(docType),
                    issuerSigned = issuerSigned,
                    deviceSigned = null,
                    original = null,
                ),
        )
    }

    private suspend fun Status?.allowsPresentation(): Boolean {
        if (this == null) return true
        if (credentialStatusVerifiers.isEmpty()) return false
        val evaluation =
            evaluateCredentialStatus(
                verifiers = credentialStatusVerifiers,
                input = CredentialStatusInput(metadata = toCredentialStatusMetadata()),
                // An MSO status reference must be recognized by at least one configured verifier;
                // a generic policy's optional-status default is not safe for this authenticated
                // ISO status mechanism.
                policy = credentialStatusPolicy.copy(requireStatus = true),
            )
        return evaluation.decision == CredentialStatusDecision.ACCEPT
    }
}

/** Adapt the authenticated MSO status structure without flattening it into wallet claims. */
private fun Status.toCredentialStatusMetadata(): CredentialStatusMetadata {
    val references = buildList {
        statusList?.let { reference ->
            add(
                CredentialStatusReference(
                    mechanism = "mdoc_status",
                    uri = reference.uri,
                    index = reference.idx.toInt(),
                    certificate = reference.certificate,
                ),
            )
        }
        identifierList?.let { reference ->
            add(
                CredentialStatusReference(
                    mechanism = "mdoc_status",
                    uri = reference.uri,
                    index = 0,
                    identifier = reference.id,
                    certificate = reference.certificate,
                ),
            )
        }
    }
    return CredentialStatusMetadata(MdocCredentialStatusMetadata(references))
}

private fun CredentialMetadata.isPresentationCandidate(): Boolean =
    activeInstanceCount > 0 &&
        lifecycleSummary.lifecycleState == CredentialLifecycleState.ACTIVE &&
        lifecycleSummary.validityState != CredentialValidityState.NOT_YET_VALID &&
        lifecycleSummary.validityState != CredentialValidityState.EXPIRED

private fun CredentialInstance.isPresentableMdoc(now: Instant): Boolean =
    format.isMdoc &&
        lifecycleState == CredentialLifecycleState.ACTIVE &&
        validity.stateAt(now) != CredentialValidityState.NOT_YET_VALID &&
        validity.stateAt(now) != CredentialValidityState.EXPIRED &&
        // A status refresh persists the live decision separately from the lifecycle projection.
        // Never present a credential whose known status is anything other than valid, even if a
        // stale store/metadata read still reports the instance as active.
        status.let { snapshot -> snapshot == null || snapshot.status.equals("valid", ignoreCase = true) }

private data class WalletStoreIso18013Document(
    override val providerId: String,
    override val keyAlias: String,
    override val document: Document,
) : DocumentWithKeyAlias
