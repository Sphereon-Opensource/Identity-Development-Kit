/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.fileimport

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.wallet.credential.CredentialReceipt
import com.sphereon.wallet.credential.CredentialReceiptChannel
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.ProfileValidationLevel
import com.sphereon.wallet.credential.SealChainTrust
import com.sphereon.wallet.interaction.WalletCredentialPreview
import com.sphereon.wallet.interaction.WalletCredentialReceipt
import com.sphereon.wallet.interaction.WalletCredentialReceiptChannel
import com.sphereon.wallet.interaction.WalletCredentialSealStatus
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletEntryPointKind
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionActionType
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionProtocolAdapter
import com.sphereon.wallet.interaction.WalletInteractionSession
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletProfileValidationLevel
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletProtocolCapability
import com.sphereon.wallet.interaction.WalletProtocolMatch
import com.sphereon.wallet.interaction.WalletRecognisedCredentialProfile
import com.sphereon.wallet.interaction.WalletSealChainTrust
import com.sphereon.wallet.interaction.WalletTrustPolicyAction
import com.sphereon.wallet.interaction.classifiedWalletInteractionError
import com.sphereon.wallet.credential.CredentialFormat

/**
 * Receives a Europass European Digital Credential delivered as a JAdES-sealed `.jsonld` file.
 *
 * The host hands the file over as a [WalletEntryPointKind.PARSED_OBJECT] entry point of type
 * [PARSED_TYPE] with the exact file text in [WalletEntryPoint.raw] (or its UTF-8 bytes in
 * [WalletEntryPoint.bytes]). [start] checks the file with [JadesSealedCredentialImporter] and, when
 * it is acceptable, shows it for review ([WalletInteractionStatus.CredentialPreview]); nothing is
 * stored yet. CONTINUE re-checks the same text and stores it; DECLINE ends the interaction without
 * storing. The file text is kept only in the private session store between the two steps.
 */
class EuropassEdcImportAdapter(
    private val importer: JadesSealedCredentialImporter,
    priority: Int = 100,
) : WalletInteractionProtocolAdapter {
    override val capability: WalletProtocolCapability =
        WalletProtocolCapability(
            adapterId = ADAPTER_ID,
            protocol = WalletProtocol.CUSTOM,
            flowKinds = listOf(WalletInteractionFlowKind.CredentialReceive),
            priority = priority,
            labelKey = "wallet.interaction.adapter.europass_edc_file",
        )

    override suspend fun canHandle(entryPoint: WalletEntryPoint): WalletProtocolMatch =
        if (entryPoint.kind == WalletEntryPointKind.PARSED_OBJECT && entryPoint.parsedType == PARSED_TYPE) {
            WalletProtocolMatch.strong(capability.priority, "file_import.match.europass_edc_jades")
        } else {
            WalletProtocolMatch.none
        }

    override suspend fun start(
        context: WalletInteractionContext,
        entryPoint: WalletEntryPoint,
    ): WalletInteractionSession {
        val base =
            context.baseState(
                status = WalletInteractionStatus.CredentialPreview,
                flowKind = WalletInteractionFlowKind.CredentialReceive,
                protocol = WalletProtocol.CUSTOM,
                adapterId = capability.adapterId,
                entryPoint = entryPoint,
            )
        val fileText = entryPoint.raw ?: entryPoint.bytes?.decodeToString()
        if (fileText.isNullOrEmpty()) {
            return WalletInteractionSession(context.sessionId, base.rejected(context, RULE_FILE_MISSING, "The entry point carries no file content"))
        }
        val inspected = importer.inspect(fileText, context.trustResolver)
        if (inspected.isErr) {
            return WalletInteractionSession(context.sessionId, base.rejected(context, inspected.error))
        }
        val credential = inspected.value
        context.privateSessionStore.put(
            context.sessionId,
            WalletInteractionPrivateSessionData(namespace = ADAPTER_ID, values = mapOf(PRIVATE_FILE_TEXT to fileText)),
        )
        val trust = credential.trust.copy(policyAction = context.trustPolicy.evaluate(credential.trust).action)
        val state =
            base.copy(
                counterparty = credential.issuer,
                trust = trust,
                credentialPreview =
                    listOf(
                        WalletCredentialPreview(
                            id = credential.sha256,
                            name = credential.displayName,
                            format = CredentialFormat.JADES_VC_JSON.value,
                            issuer = credential.issuer,
                        ),
                    ),
            )
        return WalletInteractionSession(context.sessionId, state)
    }

    override suspend fun handle(
        context: WalletInteractionContext,
        sessionState: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletInteractionState =
        when (action.type) {
            WalletInteractionActionType.DECLINE,
            WalletInteractionActionType.CANCEL,
            -> {
                context.privateSessionStore.remove(context.sessionId, ADAPTER_ID)
                sessionState.next(WalletInteractionStatus.Cancelled, terminal = true)
            }

            WalletInteractionActionType.CONTINUE ->
                if (sessionState.status == WalletInteractionStatus.CredentialPreview && !sessionState.terminal) {
                    context.accept(sessionState)
                } else {
                    sessionState.rejectAction()
                }

            else -> sessionState.rejectAction()
        }

    private suspend fun WalletInteractionContext.accept(sessionState: WalletInteractionState): WalletInteractionState {
        if (sessionState.trust?.policyAction == WalletTrustPolicyAction.BLOCK) {
            return sessionState.rejected(this, RULE_ISSUER_BLOCKED, "The trust policy blocks the issuer of this credential file")
        }
        val fileText =
            privateSessionStore.get(sessionId, ADAPTER_ID)?.values?.get(PRIVATE_FILE_TEXT)
                ?: return sessionState.storeFailed(this, "The reviewed credential file is no longer available in this session")
        // Check the same text again: the stored body must be the file that passed every check.
        val inspected = importer.inspect(fileText, trustResolver)
        if (inspected.isErr) return sessionState.rejected(this, inspected.error)
        val stored: IdkResult<CredentialRecord, IdkError> = importer.store(walletUnitId, inspected.value)
        if (stored.isErr) {
            return sessionState.storeFailed(this, stored.error.message.defaultMessage)
        }
        privateSessionStore.remove(sessionId, ADAPTER_ID)
        val record = stored.value
        val receipt = record.instances.firstOrNull()?.receipt?.toWalletCredentialReceipt()
        return sessionState.copy(
            status = WalletInteractionStatus.Completed,
            revision = sessionState.revision + 1,
            terminal = true,
            error = null,
            receivedCredentialPreview =
                listOf(
                    WalletCredentialPreview(
                        id = record.id,
                        name = record.displayName() ?: inspected.value.displayName,
                        format = CredentialFormat.JADES_VC_JSON.value,
                        issuer = inspected.value.issuer,
                        receipt = receipt,
                    ),
                ),
        )
    }

    private fun WalletInteractionState.rejected(
        context: WalletInteractionContext,
        error: IdkError,
    ): WalletInteractionState =
        rejected(context, error.sealedCredentialRejectionRule ?: RULE_UNCLASSIFIED, error.message.defaultMessage)

    private fun WalletInteractionState.rejected(
        context: WalletInteractionContext,
        rule: String,
        reason: String,
    ): WalletInteractionState {
        context.diagnostics.warn(
            event = "file_import.europass_edc.rejected",
            sessionId = context.sessionId,
            details = mapOf("code" to WalletInteractionFailureCodes.FILE_IMPORT_REJECTED, "rule" to rule),
        )
        return copy(
            status = WalletInteractionStatus.Failed,
            revision = revision + 1,
            terminal = true,
            error =
                classifiedWalletInteractionError(
                    code = WalletInteractionFailureCodes.FILE_IMPORT_REJECTED,
                    messageKey = "wallet.interaction.error.file_import_rejected",
                    arguments = mapOf("rule" to rule, "reason" to reason),
                ),
        )
    }

    private fun WalletInteractionState.storeFailed(
        context: WalletInteractionContext,
        reason: String,
    ): WalletInteractionState {
        context.diagnostics.warn(
            event = "file_import.europass_edc.store_failed",
            sessionId = context.sessionId,
            details = mapOf("code" to WalletInteractionFailureCodes.FILE_IMPORT_STORE_FAILED),
        )
        return copy(
            status = WalletInteractionStatus.Failed,
            revision = revision + 1,
            terminal = true,
            error =
                classifiedWalletInteractionError(
                    code = WalletInteractionFailureCodes.FILE_IMPORT_STORE_FAILED,
                    messageKey = "wallet.interaction.error.file_import_store_failed",
                    arguments = mapOf("reason" to reason),
                ),
        )
    }

    private fun WalletInteractionState.rejectAction(): WalletInteractionState =
        copy(
            revision = revision + 1,
            error =
                classifiedWalletInteractionError(
                    code = WalletInteractionFailureCodes.FILE_IMPORT_ACTION_NOT_ALLOWED,
                    messageKey = "wallet.interaction.error.action_not_allowed",
                ),
        )

    companion object {
        const val ADAPTER_ID: String = "europass-edc-file"

        /** [WalletEntryPoint.parsedType] of a Europass European Digital Credential file sealed with JAdES. */
        const val PARSED_TYPE: String = "europass-edc+jades"

        const val RULE_FILE_MISSING: String = "file.missing"
        const val RULE_ISSUER_BLOCKED: String = "trust.issuer_blocked"
        private const val RULE_UNCLASSIFIED = "file.unclassified"
        private const val PRIVATE_FILE_TEXT = "file.text"
    }
}

/** Interaction-model mirror of a stored [CredentialReceipt], field for field. */
internal fun CredentialReceipt.toWalletCredentialReceipt(): WalletCredentialReceipt =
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
