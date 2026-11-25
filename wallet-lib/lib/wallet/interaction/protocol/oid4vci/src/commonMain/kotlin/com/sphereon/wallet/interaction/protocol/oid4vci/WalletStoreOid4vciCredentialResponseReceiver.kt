/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.compat.Uuid
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.wallet.credential.CredentialReceipt
import com.sphereon.wallet.credential.CredentialReceiptChannel
import com.sphereon.wallet.credential.CredentialTypeMetadataCandidate
import com.sphereon.wallet.credential.ProfileValidationLevel
import com.sphereon.wallet.credential.RecognisedCredentialProfile
import com.sphereon.wallet.interaction.WalletCredentialReceipt
import com.sphereon.wallet.interaction.WalletCredentialSealStatus
import com.sphereon.wallet.interaction.WalletSealChainTrust
import com.sphereon.wallet.credential.SealChainTrust
import com.sphereon.wallet.interaction.WalletCredentialReceiptChannel
import com.sphereon.wallet.interaction.WalletProfileValidationLevel
import com.sphereon.wallet.interaction.WalletRecognisedCredentialProfile
import com.sphereon.wallet.credential.profile.CredentialProfileRecogniser
import com.sphereon.wallet.credential.profile.CredentialProfileRecognition
import com.sphereon.wallet.credential.profile.AuthenticatedCredentialProof
import com.sphereon.wallet.credential.profile.CredentialSecuringMechanism
import com.sphereon.wallet.credential.profile.StandardCredentialProfileRecogniser
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialResponse
import com.sphereon.openid.oid4vci.holder.ResolvedCredentialOffer
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialClaimDisplay
import com.sphereon.wallet.credential.CredentialClaimMetadata
import com.sphereon.wallet.credential.CredentialDisplayMetadata
import com.sphereon.wallet.credential.CredentialDisplayProperties
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialImageProperties
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialLogoProperties
import com.sphereon.wallet.credential.CredentialMetadataFilter
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialRefreshMethod
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.CredentialValidityWindow
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.IssuanceProvenance
import com.sphereon.wallet.credential.KeyRef
import com.sphereon.wallet.credential.RefreshPolicy
import com.sphereon.wallet.credential.RefreshState
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.WalletIssuanceSessionStore
import com.sphereon.wallet.WalletHolderVerificationMethodResolver
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.selfAssertedDisplayNameSource
import com.sphereon.wallet.interaction.WalletCredentialPreview
import com.sphereon.wallet.interaction.WalletCredentialBranding
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.admitForIssuer
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationRequest
import com.sphereon.wallet.interaction.walletInteractionStage
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.intOrNull
import kotlin.time.Clock
import com.sphereon.openid.oid4vc.common.DisplayProperties as Oid4vcDisplayProperties
import com.sphereon.openid.oid4vc.common.ImageProperties as Oid4vcImageProperties
import com.sphereon.openid.oid4vc.common.LogoProperties as Oid4vcLogoProperties
import com.sphereon.openid.oid4vci.common.model.ClaimDisplay as Oid4vciClaimDisplay
import com.sphereon.openid.oid4vci.common.model.CredentialClaim as Oid4vciCredentialClaim

class WalletStoreOid4vciCredentialResponseReceiver(
    private val credentialStore: WalletCredentialStore,
    private val issuanceSessionStore: WalletIssuanceSessionStore,
    private val acceptance: Oid4vciIssuedCredentialAcceptance,
    private val holderVerificationMethodResolver: WalletHolderVerificationMethodResolver? = null,
    /**
     * Recognises public credential profiles (Open Badges 3.0.3, European Learning Model EDC 3.3)
     * in received W3C credentials. A rejection refuses the whole response; a recognised profile is
     * recorded on the instance receipt.
     */
    private val profileRecogniser: CredentialProfileRecogniser = StandardCredentialProfileRecogniser(),
) : Oid4vciCredentialResponseReceiver {
    override suspend fun receiveCredentialResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedOffer: ResolvedCredentialOffer,
        credentialResponse: CredentialResponse,
        credentialResponseText: String?,
    ): List<WalletCredentialPreview> {
        var stage = "credential-response-validation"
        var reason = "operation_failed"
        var providerError: IdkErrorType? = null
        var profileRule: String? = null
        try {
            val sessionState = context.oid4vciState()
            val credentialConfigurationId =
                sessionState.credentialConfigurationId?.takeIf { it.isNotBlank() }
                    ?: state.credentialOffer?.credentialConfigurationIds?.firstOrNull()
                    ?: resolvedOffer.offer.credentialConfigurationIds.firstOrNull()
                    ?: error("OID4VCI credential response cannot be stored without a credential configuration id")
            val credentialConfiguration =
                resolvedOffer.issuerMetadata.credentialConfigurationsSupported[credentialConfigurationId]
                    ?: error("OID4VCI issuer metadata does not contain credential configuration '$credentialConfigurationId'")
            CredentialFormat.fromValue(credentialConfiguration.format)
                ?.takeUnless { it.isOid4vcWireFormat }
                ?.let { offWire ->
                    reason = "credential_format_not_oid4vci"
                    error(
                        "OID4VCI credential configuration '$credentialConfigurationId' declares format '${offWire.value}', which is not an " +
                            "OID4VC wire format; a credential in that format is only received by file import",
                    )
                }
            val credentialFormat =
                CredentialFormat.fromValueLenient(credentialConfiguration.format)
                    ?: error("Unsupported OID4VCI credential format '${credentialConfiguration.format}'")
            val responseItems =
                credentialResponse.credentials
                    ?.takeIf { it.isNotEmpty() }
                    ?: error("OID4VCI credential response contained no credentials")
            val holderKeyAliases =
                sessionState.holderKeyAliases
                    .takeIf { it.isNotEmpty() }
                    ?: error("OID4VCI credential response cannot be stored without holder key aliases")
            if (holderKeyAliases.size != responseItems.size) {
                error("OID4VCI credential response item count ${responseItems.size} does not match holder key count ${holderKeyAliases.size}")
            }
            stage = "holder-verification-method"
            val holderVerificationMethods =
                walletInteractionStage("oid4vci.receive.holder-verification-method") {
                    if (credentialFormat.isVcdm) {
                        val resolver = holderVerificationMethodResolver
                            ?: run {
                                reason = "holder_resolver_missing"
                                error("OID4VCI VCDM storage requires an explicit holder signing-identifier association")
                            }
                        holderKeyAliases.map { alias ->
                            resolver.resolve(context.walletUnitId, KeyRef(alias = alias))
                                ?: run {
                                    reason = "holder_association_missing"
                                    error("OID4VCI VCDM storage has no holder signing-identifier association for key '$alias'")
                                }
                        }
                    } else {
                        emptyList()
                    }
                }
            stage = "credential-type-metadata"
            val issuerRef = resolvedOffer.offer.credentialIssuer.toIssuerRef()
            val typeRefs = credentialConfiguration.typeRefs(credentialFormat, credentialConfigurationId)
            require(typeRefs.isNotEmpty()) {
                "OID4VCI credential configuration '$credentialConfigurationId' produced no wallet credential type references"
            }

            // REFRESH TARGET: a wallet-initiated refresh names the EXACT existing
            // record by id - it must not be re-derived through the issuer+credential-configuration
            // heuristic below, which assumes at most one record per (issuer, credentialConfigurationId)
            // and would silently mis-target a wallet holding more than one.
            val refreshTargetCredentialRecordId = sessionState.refreshTargetCredentialRecordId?.takeIf { it.isNotBlank() }
            stage = "existing-credential-read"
            val existingRecord =
                walletInteractionStage("oid4vci.receive.existing-credential-read") {
                    if (refreshTargetCredentialRecordId != null) {
                        val getResult = credentialStore.getCredentialEnvelope(context.walletUnitId, refreshTargetCredentialRecordId)
                        if (getResult.isErr) {
                            providerError = getResult.error
                            error("Failed to load OID4VCI refresh target credential record '$refreshTargetCredentialRecordId': ${getResult.error.message.defaultMessage}")
                        }
                        getResult.value
                            ?: error("OID4VCI refresh target credential record '$refreshTargetCredentialRecordId' was not found")
                    } else {
                        existingRecord(context.walletUnitId, issuerRef, credentialConfigurationId)
                    }
                }
            stage = "refresh-target-validation"
            val refreshTargetCredentialInstanceIds =
                if (refreshTargetCredentialRecordId != null) {
                    val target = existingRecord ?: error("OID4VCI refresh target credential record '$refreshTargetCredentialRecordId' was not found")
                    val requested = sessionState.refreshTargetCredentialInstanceIds
                    val selected =
                        if (requested.isNotEmpty()) requested
                        else target.instances.filter { it.lifecycleState == CredentialLifecycleState.ACTIVE }.map { it.id }
                    require(selected.isNotEmpty()) { "OID4VCI refresh target credential record has no active credential instances" }
                    require(selected.distinct().size == selected.size) { "OID4VCI refresh target credential instances must be distinct" }
                    require(selected.all { id -> target.instances.any { it.id == id && it.lifecycleState == CredentialLifecycleState.ACTIVE } }) {
                        "OID4VCI refresh target credential instances must identify active instances in the target record"
                    }
                    require(
                        selected.zip(holderKeyAliases).all { (id, alias) ->
                            target.instances.single { it.id == id }.holderKeyRef?.alias == alias
                        },
                    ) {
                        "OID4VCI refresh target instance and holder-key alias mappings must match exactly"
                    }
                    selected
                } else {
                    emptyList()
                }
            val now = Clock.System.now()
            val credentialRecordId = existingRecord?.id ?: Uuid.v4String()
            val refreshToken = sessionState.tokens?.refreshToken?.takeIf { it.isNotBlank() }
            stage = "credential-body-validation"
            // A Data Integrity credential (ldp_vc for VCDM 1.1, vc for VCDM 2.0) is stored as the
            // issuer's exact text of its `credential` member, never re-serialized, so the stored
            // bytes (and the receipt digest over them) are the bytes the issuer sent. The text must
            // parse back to the parsed credential object.
            val ldpCredentialTexts =
                if (credentialFormat.isDataIntegrity) {
                    val responseText =
                        credentialResponseText ?: run {
                            reason = "ldp_response_text_unavailable"
                            error("OID4VCI ldp_vc credentials are stored as the issuer's exact text, but the credential response text is unavailable")
                        }
                    val texts =
                        try {
                            CredentialResponseTextScanner.credentialValueTexts(responseText)
                        } catch (malformed: IllegalArgumentException) {
                            reason = "ldp_response_text_mismatch"
                            throw malformed
                        }
                    if (texts.size != responseItems.size) {
                        reason = "ldp_response_text_mismatch"
                        error("OID4VCI credential response text holds ${texts.size} credentials but the parsed response holds ${responseItems.size}")
                    }
                    texts.mapIndexed { index, text ->
                        val reparsed = runCatching { Json.parseToJsonElement(text) }.getOrNull()
                        if (reparsed !is JsonObject || reparsed != responseItems[index].credential) {
                            reason = "ldp_response_text_mismatch"
                            error("OID4VCI ldp_vc credential response item $index text does not parse to the received credential object")
                        }
                        text
                    }
                } else {
                    null
                }
            val newInstances =
                responseItems.mapIndexed { index, item ->
                    val raw =
                        if (ldpCredentialTexts != null) {
                            ldpCredentialTexts[index]
                        } else {
                            (item.credential as? JsonPrimitive)?.content
                                ?: error("OID4VCI credential response item is not a primitive credential string")
                        }
                    val credentialInstanceId = Uuid.v4String()
                    CredentialInstance(
                        id = credentialInstanceId,
                        walletUnitId = context.walletUnitId,
                        credentialRecordId = credentialRecordId,
                        format = credentialFormat,
                        raw = raw,
                        bodyStorageRef =
                            BodyStorageRef(
                                kind = BodyStorageKind.WALLET_STORE,
                                path = credentialBodyPath(context.walletUnitId, credentialRecordId, credentialInstanceId),
                            ),
                        holderKeyRef =
                            KeyRef(
                                alias = holderKeyAliases[index],
                                kid = holderVerificationMethods.getOrNull(index)?.value,
                            ),
                        lifecycleState = CredentialLifecycleState.ACTIVE,
                        validity =
                            if (credentialFormat.isMdoc) {
                                acceptance.mdocValidityWindow(raw)
                                    ?: error("OID4VCI mso_mdoc credential has no decodable MSO validity window")
                            } else {
                                CredentialValidityWindow()
                            },
                        issuedAt = now,
                        issuanceSessionId = context.sessionId.value,
                        storedAt = now,
                        updatedAt = now,
                    )
                }

            // VERIFY: for SD-JWT VC formats, verify the issuer signature of every newly issued
            // instance before storing anything; a failed verification rejects the whole store
            // operation.
            stage = "credential-signature-verification"
            // This receiver currently treats a differing DID issuer as a separately admitted
            // credential issuer. A DID value does not imply automatic substitution from the
            // OID4VCI protocol issuer; the configured resolver must admit that exact DID. HTTPS
            // credentials use the offer's already-admitted issuer identity unless the deployment
            // supplies a separately authenticated protocol-to-credential issuer binding.
            val claimedDidIssuer =
                acceptance.claimedVcdmIssuer(credentialFormat, newInstances)
                    ?.takeIf { it != resolvedOffer.offer.credentialIssuer && it.startsWith("did:") }
            // The offer's own issuer authentication is that binding when it authorizes exactly this DID as its credential
            // `iss`; any other DID must still be admitted separately by the configured resolver.
            val boundByOfferAuthentication =
                claimedDidIssuer != null && state.issuerAuthentication?.credentialIssuer == claimedDidIssuer
            val issuerAuthentication =
                if (claimedDidIssuer == null || boundByOfferAuthentication) {
                    state.issuerAuthentication
                } else {
                    walletInteractionStage("oid4vci.receive.issuer-authentication") {
                        context.issuerAuthenticationResolver
                            .resolve(
                                WalletIssuerAuthenticationRequest(
                                    counterparty = WalletCounterpartySummary(role = WalletCounterpartyRole.ISSUER, identifier = claimedDidIssuer),
                                    protocol = WalletProtocol.OID4VCI,
                                    federationEntity = acceptance.claimedFederationEntity(credentialFormat, newInstances),
                                ),
                            )?.admitForIssuer(claimedDidIssuer)
                    }
                }
            val verifyResult =
                walletInteractionStage("oid4vci.receive.credential-verification") {
                    acceptance.verify(
                        credentialConfigurationId = credentialConfigurationId,
                        credentialFormat = credentialFormat,
                        instances = newInstances,
                        issuerAuthentication = issuerAuthentication,
                        expectedIssuer = claimedDidIssuer?.takeUnless { boundByOfferAuthentication } ?: resolvedOffer.offer.credentialIssuer,
                    )
                }
            if (verifyResult.isErr) {
                providerError = verifyResult.error
                error(verifyResult.error.message.defaultMessage)
            }

            // PROFILE: recognise public credential profiles in the verified W3C credential documents.
            // A document that claims a known profile but breaks one of its rules is refused.
            stage = "credential-profile-recognition"
            val securing =
                when {
                    credentialFormat.isDataIntegrity -> CredentialSecuringMechanism.DATA_INTEGRITY
                    credentialFormat == CredentialFormat.VC_COSE -> CredentialSecuringMechanism.ENVELOPING_COSE
                    else -> CredentialSecuringMechanism.ENVELOPING_JWT
                }
            val profilesByInstance: Map<String, RecognisedCredentialProfile?> =
                walletInteractionStage("oid4vci.receive.profile-recognition") {
                    newInstances.associate { instance ->
                        val document = acceptance.profileDocument(credentialFormat, instance.requireRaw())
                        val authenticatedProofs =
                            verifyResult.value.verifiedLdpVcDataIntegrity
                                .singleOrNull { it.instanceId == instance.id }
                                ?.authenticatedProofs
                                ?.map { proof ->
                                    AuthenticatedCredentialProof(
                                        verificationMethod = proof.verificationMethod,
                                        authenticatedController = proof.authenticatedController,
                                        proofPurpose = proof.proofPurpose.value,
                                    )
                                }
                                .orEmpty()
                        val recognition =
                            document?.let { profileRecogniser.recognise(it, securing, authenticatedProofs) }
                                ?: CredentialProfileRecognition.NotApplicable
                        instance.id to
                            when (recognition) {
                                CredentialProfileRecognition.NotApplicable -> null
                                is CredentialProfileRecognition.Recognised -> recognition.profile
                                is CredentialProfileRecognition.Rejected -> {
                                    profileRule = recognition.rule
                                    val rejection =
                                        IssuedCredentialVerificationError(
                                            reason = IssuedCredentialVerificationReason.CREDENTIAL_PROFILE_REJECTED,
                                            credentialConfigurationId = credentialConfigurationId,
                                            description =
                                                "credential claims profile ${recognition.profileId} ${recognition.profileVersion} " +
                                                    "but rule ${recognition.rule} failed: ${recognition.reason}",
                                        )
                                    providerError = rejection
                                    error(rejection.message.defaultMessage)
                                }
                            }
                    }
                }

            // RECONCILE: derive ACTUAL type refs from each issued payload; expected (issuer-metadata)
            // refs above stay canonical on the provenance record, and a mismatch is recorded as a
            // diagnostic rather than silently dropped. Issued credentials with no derivable payload
            // type refs are rejected.
            stage = "credential-type-reconciliation"
            // Persist only a lookup candidate. It is not an authentication result: consumers
            // must reverify the protected body before trusting metadata for presentation.
            val metadataByInstance = verifyResult.value.verifiedSdJwtMetadata.associateBy { it.instanceId }
            // RECEIPT: every accepted instance records the SHA-256 of its body exactly as stored.
            val acceptedInstances = newInstances.map { instance ->
                val identity = metadataByInstance[instance.id]
                val integrity = identity?.integrity
                val digest = sha256Hex(instance.requireRaw())
                instance.copy(
                    typeMetadataCandidate =
                        if (identity != null && integrity != null) {
                            CredentialTypeMetadataCandidate(identity.vct, integrity, digest)
                        } else {
                            instance.typeMetadataCandidate
                        },
                    receipt =
                        CredentialReceipt(
                            sha256 = digest,
                            channel = CredentialReceiptChannel.OID4VCI,
                            credentialConfigurationId = credentialConfigurationId,
                            profile = profilesByInstance[instance.id],
                            receivedAt = now,
                        ),
                )
            }
            val actualTypeRefsResult =
                walletInteractionStage("oid4vci.receive.type-reconciliation") {
                    acceptance.actualTypeRefs(credentialConfigurationId, credentialFormat, acceptedInstances)
                }
            if (actualTypeRefsResult.isErr) {
                providerError = actualTypeRefsResult.error
                error(actualTypeRefsResult.error.message.defaultMessage)
            }
            val actualTypeRefs = actualTypeRefsResult.value
            val diagnostics = acceptance.diagnostics(expected = typeRefs, actual = actualTypeRefs, observedAt = now)
            // Persist a rotated refresh token only after every response item has been validated. A
            // short/invalid batch must leave both the credential record and its token unchanged.
            stage = "refresh-token-store"
            val rotatedRefreshTokenRef =
                refreshToken?.let { token ->
                    val storedToken =
                        walletInteractionStage("oid4vci.receive.refresh-token-store") {
                            issuanceSessionStore.storeRefreshToken(context.walletUnitId, credentialRecordId, token)
                        }
                    if (storedToken.isErr) {
                        providerError = storedToken.error
                        error("Failed to persist OID4VCI refresh token: ${storedToken.error.message.defaultMessage}")
                    }
                    storedToken.value
                }
            val refreshState: RefreshState? =
                rotatedRefreshTokenRef?.let { ref ->
                    RefreshState(refreshMethod = CredentialRefreshMethod.OID4VCI_REISSUANCE, refreshTokenRef = ref, policy = RefreshPolicy())
                }

            stage = "credential-record-assembly"
            val currentDisplay =
                CredentialDisplayMetadata(
                    issuerDisplay = resolvedOffer.issuerMetadata.display.toWalletDisplayProperties(),
                    credentialDisplay = credentialConfiguration.resolvedCredentialDisplay().toWalletDisplayProperties(),
                    claims = credentialConfiguration.resolvedWalletClaimMetadata(),
                )
            val updatedRecord =
                if (refreshTargetCredentialRecordId != null) {
                    // SUPERSEDE: refresh/reissuance replaces only the selected holder instances rather
                    // than topping them up. Untargeted active siblings remain active and every new item
                    // carries the exact instance id it replaces.
                    // Unlike the append/new-record branches below, issuanceProvenance is left untouched
                    // on refresh; only refreshState (rotated token ref, lastRefreshAt, refresh-scoped
                    // diagnostics), the display (from the issuer's current metadata) and instances change.
                    val target =
                        existingRecord
                            ?: error("OID4VCI refresh target credential record '$refreshTargetCredentialRecordId' was not found")
                    val preservedRefreshState =
                        if (rotatedRefreshTokenRef != null) {
                            (target.refreshState ?: refreshState)?.copy(refreshTokenRef = rotatedRefreshTokenRef)
                        } else {
                            target.refreshState
                        }
                    require(refreshTargetCredentialInstanceIds.size == acceptedInstances.size) {
                        "OID4VCI refresh response item count must match the selected target instance count"
                    }
                    val refreshedBase =
                        target.copy(refreshState = preservedRefreshState, display = target.display.updatedWith(currentDisplay)).withRefreshedInstance(
                            acceptedInstances.first().copy(replacesInstanceId = refreshTargetCredentialInstanceIds.first()),
                            actualTypeRefs,
                        )
                    val selectedIds = refreshTargetCredentialInstanceIds.toSet()
                    val replacedExistingInstances =
                        target.instances.map { instance ->
                            if (instance.id in selectedIds && instance.lifecycleState == CredentialLifecycleState.ACTIVE && target.refreshState?.policy?.supersedePreviousActiveInstance != false) {
                                instance.copy(lifecycleState = CredentialLifecycleState.SUPERSEDED, updatedAt = now)
                            } else {
                                instance
                            }
                        }
                    refreshedBase.copy(
                        instances =
                            replacedExistingInstances +
                                acceptedInstances.mapIndexed { index, instance ->
                                    instance.copy(replacesInstanceId = refreshTargetCredentialInstanceIds[index])
                                },
                    )
                } else if (existingRecord != null) {
                    val existingProvenance = existingRecord.issuanceProvenance
                    acceptedInstances.fold(
                        existingRecord.copy(
                            // The record shows the issuer as its metadata describes it now: a name or branding the
                            // issuer published after the first issuance reaches the record with the next one.
                            display = existingRecord.display.updatedWith(currentDisplay),
                            credentialTypeRefs = existingRecord.credentialTypeRefs + actualTypeRefs,
                            refreshState = refreshState ?: existingRecord.refreshState,
                            issuanceProvenance = existingProvenance?.copy(diagnostics = existingProvenance.diagnostics + diagnostics),
                        ),
                    ) { record, instance ->
                        record.withAddedInstance(instance)
                    }
                } else {
                    // SUBJECTS: populate credential subjects from the first issued instance once, when
                    // the record is newly created; existing records are not re-populated on append.
                    stage = "credential-subject-resolution"
                    val subjectsResult =
                        walletInteractionStage("oid4vci.receive.subject-resolution") {
                            acceptance.resolveSubjects(credentialFormat, acceptedInstances.first().requireRaw())
                        }
                    if (subjectsResult.isErr) {
                        providerError = subjectsResult.error
                        error(subjectsResult.error.message.defaultMessage)
                    }
                    CredentialRecord(
                        id = credentialRecordId,
                        walletUnitId = context.walletUnitId,
                        issuerRef = issuerRef,
                        subjectRefs = subjectsResult.value,
                        format = credentialFormat,
                        credentialTypeRefs = actualTypeRefs,
                        display = currentDisplay,
                        instances = acceptedInstances,
                        refreshState = refreshState,
                        issuanceProvenance =
                            IssuanceProvenance(
                                issuanceSessionId = context.sessionId.value,
                                credentialIssuerUrl = resolvedOffer.offer.credentialIssuer,
                                credentialConfigurationId = credentialConfigurationId,
                                expectedCredentialTypeRefs = typeRefs,
                                diagnostics = diagnostics,
                                issuedAt = now,
                                notificationId = credentialResponse.notificationId,
                            ),
                        createdAt = now,
                        updatedAt = now,
                    )
                }
            stage = "credential-store"
            val stored = walletInteractionStage("oid4vci.receive.credential-store") { credentialStore.putCredential(context.walletUnitId, updatedRecord) }
            if (stored.isErr) {
                providerError = stored.error
                val cause = stored.error.exception
                throw IllegalStateException(
                    "Failed to store OID4VCI credential response: ${stored.error.message.defaultMessage}" +
                        cause?.let { " (${it::class.simpleName}: ${it.message})" }.orEmpty(),
                    cause,
                )
            }

            stage = "credential-preview"
            return listOf(
                WalletCredentialPreview(
                    id = stored.value.id,
                    name = stored.value.displayName() ?: credentialConfigurationId,
                    format = credentialFormat.value,
                    issuer = stored.value.toStoredIssuerSummary(),
                    branding = stored.value.toResolvedBranding(credentialConfigurationId),
                    // A batch response stores one instance per holder key; the preview stands for the
                    // record and carries the receipt of the first instance received in this response.
                    receipt = acceptedInstances.first().receipt?.toWalletCredentialReceipt(),
                ),
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            context.diagnostics.warn(
                event = "oid4vci.credential_receive.failed",
                sessionId = context.sessionId,
                details = buildMap {
                    put("code", WalletInteractionFailureCodes.OID4VCI_CREDENTIAL_RECEIVER_FAILED)
                    put("stage", stage)
                    profileRule?.let { put("profileRule", it) }
                    put("reason", (providerError as? IssuedCredentialVerificationError)?.reason?.diagnosticCode ?: reason)
                    put("causeType", failure::class.simpleName ?: "Exception")
                    // Closed throw site (class.method only, never the message) for failures that carry no provider error.
                    failureSite(failure)?.let { put("failureSite", it) }
                    var cause = failure.cause
                    var depth = 1
                    while (cause != null && depth <= 4) {
                        put("cause${depth}Type", cause::class.simpleName ?: "Exception")
                        cause = cause.cause?.takeIf { it !== cause }
                        depth++
                    }
                    var provider = providerError
                    var providerDepth = 0
                    while (provider != null && providerDepth <= 4) {
                        val prefix = if (providerDepth == 0) "providerError" else "providerCause$providerDepth"
                        put("${prefix}Code", provider.code)
                        provider.exception?.let { put("${prefix}Type", it::class.simpleName ?: "Exception") }
                        provider = provider.causes.firstOrNull()
                        providerDepth++
                    }
                },
            )
            throw failure
        }
    }

    private suspend fun existingRecord(
        walletUnitId: String,
        issuerRef: IdentifierRef,
        credentialConfigurationId: String,
    ): CredentialRecord? {
        val matchingMetadata =
            credentialStore.listMetadata(
                walletUnitId = walletUnitId,
                filter =
                    CredentialMetadataFilter(
                        issuerRef = issuerRef,
                        credentialConfigurationId = credentialConfigurationId,
                    ),
            )
        if (matchingMetadata.isErr) {
            error("Failed to query existing OID4VCI wallet credentials: ${matchingMetadata.error.message.defaultMessage}")
        }
        val existingId = matchingMetadata.value.firstOrNull()?.credentialRecordId ?: return null
        val existing = credentialStore.getCredentialEnvelope(walletUnitId, existingId)
        if (existing.isErr) {
            error("Failed to load existing OID4VCI wallet credential '$existingId': ${existing.error.message.defaultMessage}")
        }
        return existing.value
    }

    private fun String.toIssuerRef(): IdentifierRef =
        IdentifierRef(
            type = if (startsWith("did:")) IdentifierType.DID else IdentifierType("https"),
            value = this,
        )

    private fun CredentialConfigurationSupported.typeRefs(
        format: CredentialFormat,
        credentialConfigurationId: String,
    ): Set<CredentialTypeRef> =
        buildSet {
            when {
                // `vc+sd-jwt` is a VCDM 2.0 document: its types come from the credential definition, not from a `vct`.
                format.isSdJwt && format != CredentialFormat.W3C_VC_SD_JWT -> {
                    vct?.takeIf { it.isNotBlank() }?.let {
                        add(
                            CredentialTypeRef(
                                format = format,
                                kind = CredentialTypeRefKind.SD_JWT_VCT,
                                value = it,
                                source = CredentialTypeRefSource.ISSUER_METADATA,
                                primary = true,
                            ),
                        )
                    }
                }

                format.isMdoc -> {
                    doctype?.takeIf { it.isNotBlank() }?.let {
                        add(
                            CredentialTypeRef(
                                format = format,
                                kind = CredentialTypeRefKind.MDOC_DOCTYPE,
                                value = it,
                                source = CredentialTypeRefSource.ISSUER_METADATA,
                                primary = true,
                            ),
                        )
                    }
                }

                else -> {
                    addAll(w3cTypeRefs(format, credentialDefinition?.type.orEmpty()))
                }
            }
            if (isEmpty()) {
                add(
                    CredentialTypeRef(
                        format = format,
                        kind = CredentialTypeRefKind.W3C_VC_TYPE,
                        value = credentialConfigurationId,
                        source = CredentialTypeRefSource.ISSUER_METADATA,
                        primary = true,
                    ),
                )
            }
        }

    private fun w3cTypeRefs(
        format: CredentialFormat,
        types: List<String>,
    ): Set<CredentialTypeRef> {
        val cleanTypes = types.map { it.trim() }.filter { it.isNotBlank() }.distinct()
        val primaryType = cleanTypes.firstOrNull { it != "VerifiableCredential" } ?: cleanTypes.firstOrNull()
        return cleanTypes
            .map {
                CredentialTypeRef(
                    format = format,
                    kind = CredentialTypeRefKind.W3C_VC_TYPE,
                    value = it,
                    source = CredentialTypeRefSource.ISSUER_METADATA,
                    primary = it == primaryType,
                )
            }.toSet()
    }

    private fun List<Oid4vcDisplayProperties>?.toWalletDisplayProperties(): List<CredentialDisplayProperties> =
        orEmpty().map {
            CredentialDisplayProperties(
                name = it.name,
                locale = it.locale,
                logo = it.logo.toWalletLogoProperties(),
                description = it.description,
                backgroundColor = it.backgroundColor,
                backgroundImage = it.backgroundImage.toWalletImageProperties(),
                textColor = it.textColor,
            )
        }

    private fun CredentialConfigurationSupported.resolvedCredentialDisplay(): List<Oid4vcDisplayProperties>? =
        credentialMetadata?.display?.takeIf { it.isNotEmpty() } ?: display

    private fun CredentialConfigurationSupported.resolvedWalletClaimMetadata(): List<CredentialClaimMetadata> =
        credentialMetadata
            ?.claims
            ?.takeIf { it.isNotEmpty() }
            ?.map { claim ->
                CredentialClaimMetadata(
                    path =
                        claim.path.map { element ->
                            when {
                                element is JsonNull -> ClaimPathSegment.AnyArrayElement
                                element is JsonPrimitive && element.isString -> ClaimPathSegment.Property(element.content)
                                element is JsonPrimitive && element.intOrNull != null && element.intOrNull!! >= 0 -> ClaimPathSegment.Index(element.intOrNull!!)
                                else -> error("OID4VCI credential metadata claim paths must contain string, non-negative integer or null elements")
                            }
                        },
                    mandatory = claim.mandatory,
                    valueType = null,
                    display = claim.display.toWalletClaimDisplay(),
                )
            }
            ?: claims.toWalletClaimMetadata()

    private fun CredentialRecord.toResolvedBranding(credentialConfigurationId: String): WalletCredentialBranding? {
        val resolved = display.credentialDisplay.firstOrNull() ?: return null
        return WalletCredentialBranding(
            credentialConfigurationId = credentialConfigurationId,
            name = resolved.name,
            locale = resolved.locale,
            description = resolved.description,
            logoUri = resolved.logo?.uri,
            backgroundImageUri = resolved.backgroundImage?.uri,
            backgroundColor = resolved.backgroundColor,
            textColor = resolved.textColor,
        )
    }

    private fun CredentialRecord.toStoredIssuerSummary(): WalletCounterpartySummary {
        val resolved = display.issuerDisplay.firstOrNull()
        return WalletCounterpartySummary(
            role = WalletCounterpartyRole.ISSUER,
            identifier = issuerRef.value,
            displayName = resolved?.name ?: issuerRef.value,
            displayNameSource = selfAssertedDisplayNameSource(resolved?.name),
            logoUri = resolved?.logo?.uri,
        )
    }

    private fun Oid4vcLogoProperties?.toWalletLogoProperties(): CredentialLogoProperties? =
        this?.let {
            CredentialLogoProperties(
                uri = it.uri,
                altText = it.altText,
            )
        }

    private fun Oid4vcImageProperties?.toWalletImageProperties(): CredentialImageProperties? =
        this?.let {
            CredentialImageProperties(uri = it.uri)
        }

    private fun List<Oid4vciCredentialClaim>?.toWalletClaimMetadata(): List<CredentialClaimMetadata> =
        orEmpty().map {
            CredentialClaimMetadata(
                path = it.path.map(ClaimPathSegment::Property),
                mandatory = it.mandatory,
                valueType = it.valueType,
                display = it.display.toWalletClaimDisplay(),
            )
        }

    private fun List<Oid4vciClaimDisplay>?.toWalletClaimDisplay(): List<CredentialClaimDisplay> =
        orEmpty().map {
            CredentialClaimDisplay(
                name = it.name,
                locale = it.locale,
            )
        }

    private fun credentialBodyPath(
        walletUnitId: String,
        credentialRecordId: String,
        credentialInstanceId: String,
    ): String = "wallet-units/$walletUnitId/credentials/$credentialRecordId/instances/$credentialInstanceId/body"

    private fun CredentialReceipt.toWalletCredentialReceipt(): WalletCredentialReceipt =
        WalletCredentialReceipt(
            sha256 = sha256,
            channel =
                when (channel) {
                    CredentialReceiptChannel.OID4VCI -> WalletCredentialReceiptChannel.OID4VCI
                    CredentialReceiptChannel.FILE_IMPORT -> WalletCredentialReceiptChannel.FILE_IMPORT
                },
            credentialConfigurationId = credentialConfigurationId,
            profile =
                profile?.let {
                    WalletRecognisedCredentialProfile(
                        id = it.id,
                        version = it.version,
                        validation =
                            when (it.validation) {
                                ProfileValidationLevel.FULL -> WalletProfileValidationLevel.FULL
                                ProfileValidationLevel.STRUCTURAL -> WalletProfileValidationLevel.STRUCTURAL
                            },
                        notes = it.notes,
                    )
                },
            receivedAt = receivedAt,
            seal =
                seal?.let {
                    WalletCredentialSealStatus(
                        signatureValid = it.signatureValid,
                        chainTrust =
                            when (it.chainTrust) {
                                SealChainTrust.TRUSTED -> WalletSealChainTrust.TRUSTED
                                SealChainTrust.UNTRUSTED -> WalletSealChainTrust.UNTRUSTED
                                SealChainTrust.NOT_EVALUATED -> WalletSealChainTrust.NOT_EVALUATED
                            },
                        trustSource = it.trustSource,
                        signingTime = it.signingTime,
                        level = it.level,
                    )
                },
        )

    private fun sha256Hex(raw: String): String =
        hash(raw.encodeToByteArray(), DigestAlg.SHA256)
            .joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }

    private fun failureSite(failure: Throwable): String? =
        FAILURE_SITE_FRAME.find(failure.stackTraceToString())?.let { "${it.groupValues[1]}.${it.groupValues[2]}" }

    /** Each part the issuer's current metadata describes replaces the stored one; a part it no longer describes is kept. */
    private fun CredentialDisplayMetadata.updatedWith(current: CredentialDisplayMetadata): CredentialDisplayMetadata =
        CredentialDisplayMetadata(
            issuerDisplay = current.issuerDisplay.ifEmpty { issuerDisplay },
            credentialDisplay = current.credentialDisplay.ifEmpty { credentialDisplay },
            claims = current.claims.ifEmpty { claims },
        )

    private companion object {
        val FAILURE_SITE_FRAME = Regex("""at com\.sphereon\.(?:[\w$]+\.)*?([A-Z][\w$]*)\.([\w$<>-]+)\(""")
    }
}
