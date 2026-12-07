/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.encodeUrlGraph
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.holder.Oid4vpHolderService
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.SubmissionResult
import com.sphereon.openid.oid4vp.holder.interactiveAuthorizationViolation
import com.sphereon.wallet.interaction.WalletApprovalOperation
import com.sphereon.wallet.interaction.WalletClaimDescriptor
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.counterpartyDetailFromDcrMetadata
import com.sphereon.wallet.interaction.selfAssertedDisplayNameSource
import com.sphereon.wallet.interaction.WalletDisclosureSummary
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletNestedPresentationChallenge
import com.sphereon.wallet.interaction.WalletNestedPresentationExecutionResult
import com.sphereon.wallet.interaction.WalletNestedPresentationExecutor
import com.sphereon.wallet.interaction.WalletNestedPresentationRequest
import com.sphereon.wallet.interaction.WalletNestedPresentationResponse
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.decodeFromJsonElement
import kotlin.time.Clock

class Oid4vpNestedPresentationExecutor(
    private val holder: Oid4vpHolderService,
    private val selectedCredentialResolver: Oid4vpSelectedCredentialResolver,
    private val sdJwtHolderBindingProvider: Oid4vpSdJwtHolderBindingProvider,
    private val dataIntegrityHolderBindingProvider: Oid4vpDataIntegrityHolderBindingProvider = Oid4vpDataIntegrityHolderBindingProvider.none,
    private val walletConfigProvider: Oid4vpWalletConfigProvider = Oid4vpWalletConfigProvider.none,
    /** Finds the wallet's credentials that answer each DCQL credential query, as the direct presentation flow does. */
    private val candidateResolver: Oid4vpCredentialCandidateResolver = Oid4vpCredentialCandidateResolver.none,
) : WalletNestedPresentationExecutor {
    override suspend fun preparePresentation(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        request: WalletNestedPresentationRequest,
    ): WalletNestedPresentationExecutionResult<WalletNestedPresentationChallenge> {
        context.storeNestedRequest(request)
        return when (val resolved = resolveNestedRequest(context, state, request)) {
            is WalletNestedPresentationExecutionResult.Failed -> {
                resolved
            }

            is WalletNestedPresentationExecutionResult.Success -> {
                val verifier = resolved.value.toCounterparty()
                val candidates = candidateResolver.candidateCredentialIds(context, resolved.value)
                val selection = resolved.value.dcqlQuery?.toCredentialSelectionRequest(candidates)
                // Nothing in the wallet answers the request: end the interaction with a clear reason instead of
                // waiting for a selection that can never be made.
                if (selection != null && !selection.satisfiable) {
                    return failed(
                        code = WalletInteractionFailureCodes.OID4VP_SELECTION_UNSATISFIABLE,
                        messageKey = "wallet.interaction.error.oid4vp_selection_unsatisfiable",
                    )
                }
                val requestedClaims =
                    selection
                        ?.requirements
                        .orEmpty()
                        .flatMap { requirement -> requirement.requiredClaimPaths.map { WalletClaimDescriptor(path = it) } }
                WalletNestedPresentationExecutionResult.Success(
                    WalletNestedPresentationChallenge(
                        credentialSelection = selection,
                        disclosure = WalletDisclosureSummary(verifier = verifier, requestedClaims = requestedClaims),
                    ),
                )
            }
        }
    }

    override suspend fun createPresentationResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletNestedPresentationExecutionResult<WalletNestedPresentationResponse> {
        val request =
            context.loadNestedRequest()
                ?: return failed(WalletInteractionFailureCodes.OID4VP_NESTED_REQUEST_MISSING, "wallet.interaction.error.oid4vp_nested_request_missing", retryable = true)
        val resolved =
            when (val resolved = resolveNestedRequest(context, state, request)) {
                is WalletNestedPresentationExecutionResult.Failed -> return resolved
                is WalletNestedPresentationExecutionResult.Success -> resolved.value
            }
        // An approved presentation signs exactly what was approved: the selection and the Key Binding JWT iat kept when
        // the approval was prepared.
        val approved = context.loadApprovedSelection()
        val selectedCredentials =
            try {
                selectedCredentialResolver.resolveSelectedCredentials(
                    context = context,
                    state = state,
                    resolvedRequest = resolved,
                    selectedCredentialIdsByRequirement = approved?.selection ?: selectedIdsByRequirement(action, state),
                )
            } catch (_: Oid4vpDisclosurePreviewMismatchException) {
                return failed(
                    code = WalletInteractionFailureCodes.OID4VP_DISCLOSURE_PREVIEW_MISMATCH,
                    messageKey = "wallet.interaction.error.oid4vp_disclosure_preview_mismatch",
                    retryable = false,
                )
            } catch (_: Exception) {
                return failed(
                    code = WalletInteractionFailureCodes.OID4VP_CREDENTIAL_RESOLUTION_FAILED,
                    messageKey = "wallet.interaction.error.oid4vp_credential_resolution_failed",
                    retryable = true,
                )
            }
        val operationBinding =
            state.adapterId?.let { namespace ->
                context.privateSessionStore
                    .get(context.sessionId, namespace)
                    ?.values
                    ?.get("security_operation_binding")
            }
        val selectedCredentialsWithBinding =
            selectedCredentials.map {
                it.copy(
                    holderJwtVpOperationBinding = operationBinding,
                    holderJwtVpWalletUnitId = context.walletUnitId,
                )
            }
        val dataIntegrityBinding =
            dataIntegrityHolderBindingProvider
                .applyHolderBinding(
                    Oid4vpDataIntegrityHolderBindingRequest(
                        walletUnitId = context.walletUnitId,
                        operationBinding = operationBinding,
                        request = resolved,
                        selectedCredentials = selectedCredentialsWithBinding,
                    ),
                ).getOrElse {
                    return failed(
                        WalletInteractionFailureCodes.OID4VP_RESPONSE_CREATION_FAILED,
                        "wallet.interaction.error.oid4vp_response_creation_failed",
                        arguments = mapOf("providerErrorCode" to it.code, "providerReason" to it.message.defaultMessage.take(240)),
                    )
                }
        val boundCredentials =
            sdJwtHolderBindingProvider
                .applyHolderBinding(
                    Oid4vpSdJwtHolderBindingRequest(
                        walletUnitId = context.walletUnitId,
                        operationBinding = operationBinding,
                        request = resolved,
                        selectedCredentials = dataIntegrityBinding.selectedCredentials,
                        issuedAtEpochSeconds = approved?.issuedAtEpochSeconds,
                    ),
                ).getOrElse {
                    return failed(
                        code = WalletInteractionFailureCodes.OID4VP_RESPONSE_CREATION_FAILED,
                        messageKey = "wallet.interaction.error.oid4vp_response_creation_failed",
                        arguments = mapOf("providerErrorCode" to it.code, "providerReason" to it.message.defaultMessage.take(240)),
                    )
                }

        val response = holder.createAuthorizationResponse(
            resolved,
            boundCredentials,
            dataIntegrityBinding.preparedPresentations,
        )
        if (response.isErr) {
            return failed(
                code = WalletInteractionFailureCodes.OID4VP_RESPONSE_CREATION_FAILED,
                messageKey = "wallet.interaction.error.oid4vp_response_creation_failed",
                arguments = mapOf("providerErrorCode" to response.error.code, "providerReason" to response.error.message.defaultMessage.take(240)),
            )
        }
        // The holder shapes the openid4vp_response for the requested ia_post or ia_post.jwt (encrypted to the verifier
        // key); the follow-up request to the Interactive Authorization endpoint carries it.
        val submitted = holder.submitAuthorizationResponse(resolved, response.value)
        val openid4vpResponse = (submitted.getOrNull() as? SubmissionResult.InteractiveAuthorization)?.openid4vpResponse
            ?: return failed(
                code = WalletInteractionFailureCodes.OID4VP_RESPONSE_CREATION_FAILED,
                messageKey = "wallet.interaction.error.oid4vp_response_creation_failed",
                arguments =
                    if (submitted.isErr) {
                        mapOf("providerErrorCode" to submitted.error.code, "providerReason" to submitted.error.message.defaultMessage.take(240))
                    } else {
                        mapOf("providerErrorCode" to "not_interactive_authorization")
                    },
            )
        return WalletNestedPresentationExecutionResult.Success(WalletNestedPresentationResponse(openid4vpResponse))
    }

    /**
     * Prepares the SD-JWT Key Binding JWT signatures of the selection in [action] with a fixed `iat`, keeps the selection
     * and that `iat`, and returns the signatures for the holder's approval, as the direct presentation flow does.
     */
    override suspend fun preparePresentationApproval(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletNestedPresentationExecutionResult<List<WalletApprovalOperation>> {
        val request =
            context.loadNestedRequest()
                ?: return failed(WalletInteractionFailureCodes.OID4VP_NESTED_REQUEST_MISSING, "wallet.interaction.error.oid4vp_nested_request_missing", retryable = true)
        val resolved =
            when (val resolved = resolveNestedRequest(context, state, request)) {
                is WalletNestedPresentationExecutionResult.Failed -> return resolved
                is WalletNestedPresentationExecutionResult.Success -> resolved.value
            }
        val selection = selectedIdsByRequirement(action, state)
        val selectedCredentials =
            try {
                selectedCredentialResolver.resolveSelectedCredentials(
                    context = context,
                    state = state,
                    resolvedRequest = resolved,
                    selectedCredentialIdsByRequirement = selection,
                )
            } catch (_: Oid4vpDisclosurePreviewMismatchException) {
                return failed(
                    code = WalletInteractionFailureCodes.OID4VP_DISCLOSURE_PREVIEW_MISMATCH,
                    messageKey = "wallet.interaction.error.oid4vp_disclosure_preview_mismatch",
                    retryable = false,
                )
            } catch (_: Exception) {
                return failed(
                    code = WalletInteractionFailureCodes.OID4VP_CREDENTIAL_RESOLUTION_FAILED,
                    messageKey = "wallet.interaction.error.oid4vp_credential_resolution_failed",
                    retryable = true,
                )
            }
        val operationBinding =
            state.adapterId?.let { namespace ->
                context.privateSessionStore.get(context.sessionId, namespace)?.values?.get("security_operation_binding")
            }
        val issuedAt = Clock.System.now().epochSeconds
        val operations =
            sdJwtHolderBindingProvider
                .prepareHolderBinding(
                    Oid4vpSdJwtHolderBindingRequest(
                        walletUnitId = context.walletUnitId,
                        operationBinding = operationBinding,
                        request = resolved,
                        selectedCredentials = selectedCredentials,
                        issuedAtEpochSeconds = issuedAt,
                    ),
                ).getOrElse {
                    return failed(
                        code = WalletInteractionFailureCodes.OID4VP_RESPONSE_CREATION_FAILED,
                        messageKey = "wallet.interaction.error.oid4vp_response_creation_failed",
                        arguments = mapOf("providerErrorCode" to it.code, "providerReason" to it.message.defaultMessage.take(240)),
                    )
                }
        context.storeApprovedSelection(ApprovedSelection(selection, issuedAt))
        return WalletNestedPresentationExecutionResult.Success(operations)
    }

    @kotlinx.serialization.Serializable
    private data class ApprovedSelection(
        val selection: Map<String, List<String>>,
        val issuedAtEpochSeconds: Long,
    )

    private suspend fun WalletInteractionContext.storeApprovedSelection(approved: ApprovedSelection) {
        val existing = privateSessionStore.get(sessionId, Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID)?.values.orEmpty()
        privateSessionStore.put(
            sessionId,
            WalletInteractionPrivateSessionData(
                namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                values = existing + (APPROVED_SELECTION_KEY to Oid4vpWalletInteractionProtocolAdapter.json.encodeToString(ApprovedSelection.serializer(), approved)),
            ),
        )
    }

    private suspend fun WalletInteractionContext.loadApprovedSelection(): ApprovedSelection? =
        privateSessionStore
            .get(sessionId, Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID)
            ?.values
            ?.get(APPROVED_SELECTION_KEY)
            ?.let { runCatching { Oid4vpWalletInteractionProtocolAdapter.json.decodeFromString(ApprovedSelection.serializer(), it) }.getOrNull() }

    private companion object {
        const val APPROVED_SELECTION_KEY = "iae_approved_selection"
    }

    private suspend fun resolveNestedRequest(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        request: WalletNestedPresentationRequest,
    ): WalletNestedPresentationExecutionResult<ResolvedOid4vpRequest> {
        val requestObject = request.requestObject
        // A signed request passed by value, as the Digital Credentials API signed form: {"request": "<compact JWS>"}.
        // The holder verifies the JWS and takes client_id and every request parameter from its payload.
        val signedRequest =
            requestObject
                ?.takeIf { it.keys == setOf("request") }
                ?.let { (it["request"] as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content }
                ?.takeIf(String::isNotBlank)
        val parsed =
            if (signedRequest != null) {
                val result =
                    holder.parseAuthorizationRequest(
                        requestUri = "openid4vp://?request=${signedRequest.encodeUrlGraph()}",
                        walletConfig = walletConfigProvider.walletConfig(context, state),
                    )
                if (result.isErr) {
                    failed(
                        code = WalletInteractionFailureCodes.OID4VP_REQUEST_PARSE_FAILED,
                        messageKey = "wallet.interaction.error.oid4vp_request_parse_failed",
                        // The parser's reason names the failed protocol check (no request content), for the logs.
                        arguments = mapOf(
                            "providerErrorCode" to result.error.code,
                            "providerReason" to result.error.message.defaultMessage.take(240),
                        ),
                    )
                } else {
                    WalletNestedPresentationExecutionResult.Success(result.value)
                }
            } else if (requestObject != null) {
                try {
                    WalletNestedPresentationExecutionResult.Success(
                        Oid4vpWalletInteractionProtocolAdapter.json.decodeFromJsonElement(
                            AuthorizationRequest.serializer(),
                            requestObject,
                        ),
                    )
                } catch (_: Exception) {
                    failed(WalletInteractionFailureCodes.OID4VP_NESTED_REQUEST_PARSE_FAILED, "wallet.interaction.error.oid4vp_request_parse_failed")
                }
            } else {
                val requestUri =
                    request.requestUri
                        ?: return failed(WalletInteractionFailureCodes.OID4VP_NESTED_REQUEST_MISSING, "wallet.interaction.error.oid4vp_nested_request_missing", retryable = true)
                val result =
                    holder.parseAuthorizationRequest(
                        requestUri = "openid4vp://?request_uri=${requestUri.encodeUrlGraph()}",
                        walletConfig = walletConfigProvider.walletConfig(context, state),
                    )
                if (result.isErr) {
                    failed(
                        code = WalletInteractionFailureCodes.OID4VP_REQUEST_PARSE_FAILED,
                        messageKey = "wallet.interaction.error.oid4vp_request_parse_failed",
                        arguments = mapOf("providerErrorCode" to result.error.code),
                    )
                } else {
                    WalletNestedPresentationExecutionResult.Success(result.value)
                }
            }

        val authorizationRequest =
            when (parsed) {
                is WalletNestedPresentationExecutionResult.Failed -> return parsed
                is WalletNestedPresentationExecutionResult.Success -> parsed.value
            }
        val resolved = holder.resolveAuthorizationRequest(authorizationRequest)
        if (resolved.isErr) {
            return failed(
                code = WalletInteractionFailureCodes.OID4VP_REQUEST_RESOLVE_FAILED,
                messageKey = "wallet.interaction.error.oid4vp_request_resolve_failed",
                arguments = mapOf("providerErrorCode" to resolved.error.code),
            )
        }
        // A nested presentation answers OID4VCI 1.1 Interactive Authorization: it is bound to the endpoint the wallet
        // posted to, and the request must name that endpoint's origin and an ia_post response mode.
        val endpoint =
            request.interactiveAuthorizationEndpoint?.takeIf { it.isNotBlank() }
                ?: return failed(WalletInteractionFailureCodes.OID4VP_NESTED_REQUEST_MISSING, "wallet.interaction.error.oid4vp_nested_request_missing", retryable = true)
        val bound = resolved.value.copy(interactiveAuthorizationEndpoint = endpoint)
        bound.interactiveAuthorizationViolation()?.let { violation ->
            return failed(
                code = WalletInteractionFailureCodes.OID4VP_REQUEST_RESOLVE_FAILED,
                messageKey = "wallet.interaction.error.oid4vp_request_resolve_failed",
                arguments = mapOf("providerErrorCode" to "interactive_authorization_binding", "providerReason" to violation),
            )
        }
        return WalletNestedPresentationExecutionResult.Success(bound)
    }

    private suspend fun WalletInteractionContext.storeNestedRequest(request: WalletNestedPresentationRequest) {
        val existing =
            privateSessionStore
                .get(sessionId, Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID)
                ?.values
                .orEmpty()
        val values =
            buildMap {
                request.requestObject?.let {
                    put("iae_request_object", Oid4vpWalletInteractionProtocolAdapter.json.encodeToString(JsonObject.serializer(), it))
                }
                request.requestUri?.let { put("iae_request_uri", it) }
                request.interactiveAuthorizationEndpoint?.let { put("iae_endpoint", it) }
            }
        privateSessionStore.put(
            sessionId,
            WalletInteractionPrivateSessionData(
                namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                values = existing + values,
            ),
        )
    }

    private suspend fun WalletInteractionContext.loadNestedRequest(): WalletNestedPresentationRequest? {
        val values =
            privateSessionStore
                .get(sessionId, Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID)
                ?.values
                .orEmpty()
        val requestObject =
            values["iae_request_object"]?.let {
                Oid4vpWalletInteractionProtocolAdapter.json.decodeFromString(JsonObject.serializer(), it)
            }
        val requestUri = values["iae_request_uri"]
        return if (requestObject != null || !requestUri.isNullOrBlank()) {
            WalletNestedPresentationRequest(
                protocol = com.sphereon.wallet.interaction.WalletProtocol.OID4VP,
                requestObject = requestObject,
                requestUri = requestUri,
                interactiveAuthorizationEndpoint = values["iae_endpoint"],
            )
        } else {
            null
        }
    }

    private fun selectedIdsByRequirement(
        action: WalletInteractionAction,
        state: WalletInteractionState,
    ): Map<String, List<String>> {
        action.selection
            ?.selectedCredentialIdsByRequirement
            ?.takeIf { it.isNotEmpty() }
            ?.let { return it }
        val selectedIds = state.disclosure?.selectedCredentialIds.orEmpty()
        val requirements = state.credentialSelection?.requirements.orEmpty()
        return if (selectedIds.isNotEmpty() && requirements.size == 1) {
            mapOf(requirements.single().id to selectedIds)
        } else {
            emptyMap()
        }
    }

    private fun ResolvedOid4vpRequest.toCounterparty(): WalletCounterpartySummary =
        WalletCounterpartySummary(
            role = WalletCounterpartyRole.VERIFIER,
            identifier = verifierInfo.clientId,
            displayName = verifierInfo.displayName,
            displayNameSource = selfAssertedDisplayNameSource(verifierInfo.displayName),
            logoUri = verifierInfo.logoUri,
            detail = counterpartyDetailFromDcrMetadata(request.additionalParameters["client_metadata"]),
            metadata = mapOf("client_id_scheme" to verifierInfo.clientIdScheme.name),
        )

    private fun failed(
        code: String,
        messageKey: String,
        retryable: Boolean = false,
        arguments: Map<String, String> = emptyMap(),
    ): WalletNestedPresentationExecutionResult.Failed =
        WalletNestedPresentationExecutionResult.Failed(
            code = code,
            messageKey = messageKey,
            retryable = retryable,
            arguments = arguments,
        )
}
