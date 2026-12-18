/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.credential.claims.mapper.impl.mapper.ClaimsMappingServiceImpl
import com.sphereon.credential.claims.mapper.impl.resolver.W3cVcClaimResolver
import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.loader.BuiltInContextLinkedDataDocumentLoader
import com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.credential.claims.mapper.impl.resolver.MdocClaimResolver
import com.sphereon.credential.claims.mapper.impl.resolver.SdJwtClaimResolver
import com.sphereon.credential.claims.mapper.api.resolver.CredentialClaimResolver
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.oauth2.common.model.AuthorizationErrorResponse
import com.sphereon.wallet.interaction.WalletTrustPolicyDecision
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.oauth2.common.model.AuthorizationResponse
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.ClientMetadata
import com.sphereon.openid.oid4vp.common.ResponseMode
import com.sphereon.openid.oid4vp.common.VpFormatInfo
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.dcql.ClaimsPathPointer
import com.sphereon.openid.oid4vp.dcql.claimsPathPointer
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialSetQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.mdocMeta
import com.sphereon.sdjwt.Disclosure
import com.sphereon.sdjwt.DisclosureDigest
import com.sphereon.sdjwt.SaltProvider
import com.sphereon.sdjwt.SdJwt
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.dcql.w3cVcMeta
import com.sphereon.openid.oid4vp.holder.JarmOptions
import com.sphereon.openid.oid4vp.holder.DigitalCredentialsAuthorizationRequest
import com.sphereon.openid.oid4vp.holder.Oid4vpHolderService
import com.sphereon.openid.oid4vp.holder.PreparedOid4vpJweRecipientBinding
import com.sphereon.openid.oid4vp.holder.PreparedPresentation
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.credentialDisclosurePathOptions
import com.sphereon.openid.oid4vp.holder.SelectedCredential
import com.sphereon.openid.oid4vp.holder.SubmissionResult
import com.sphereon.mdoc.data.device.IssuerSignedCborCodecImpl
import com.sphereon.openid.oid4vp.holder.VerifierInfo
import com.sphereon.openid.oid4vp.holder.WalletConfig
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialMetadata
import com.sphereon.wallet.credential.CredentialMetadataFilter
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.CredentialValidityWindow
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.KeyRef
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.WalletHolderIdentifierKind
import com.sphereon.wallet.credential.WalletHolderVerificationMethod
import com.sphereon.wallet.credential.keepingOnlyBodyOf
import com.sphereon.wallet.WalletHolderIdentityResolver
import com.sphereon.wallet.WalletHolderVerificationMethodResolver
import com.sphereon.wallet.interaction.WalletClaimDescriptor
import com.sphereon.wallet.interaction.WalletFailureDisposition
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationCandidate
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationDecision
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationRequest
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterRegistry
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterRequest
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterResult
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletCandidateDisclosure
import com.sphereon.wallet.interaction.WalletCredentialRequirement
import com.sphereon.wallet.interaction.WalletApprovalOperation
import com.sphereon.wallet.interaction.WalletCredentialSelection
import com.sphereon.wallet.interaction.WalletCredentialSelectionRequest
import com.sphereon.wallet.interaction.WalletCredentialSetRequirement
import com.sphereon.wallet.interaction.WalletCredentialSetOption
import com.sphereon.wallet.interaction.WalletDisclosureSummary
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionCompletionTransport
import com.sphereon.wallet.interaction.WalletInteractionActivityType
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletInteractionSensitiveInputPurpose
import com.sphereon.wallet.interaction.WalletNestedPresentationExecutionResult
import com.sphereon.wallet.interaction.WalletNestedPresentationRequest
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletProtocolExecutionDecision
import com.sphereon.wallet.interaction.WalletProtocolExecutionPlacement
import com.sphereon.wallet.interaction.WalletProtocolExecutionRequest
import com.sphereon.wallet.interaction.WalletProtocolExecutor
import com.sphereon.wallet.interaction.WalletProtocolMatchStrength
import com.sphereon.wallet.interaction.WalletSecurityAssurance
import com.sphereon.wallet.interaction.WalletAttendedAuthorizationRegistry
import com.sphereon.wallet.interaction.WalletSecurityChallenge
import com.sphereon.wallet.interaction.WalletSecurityChallengeKind
import com.sphereon.wallet.interaction.WalletSecurityGate
import com.sphereon.wallet.interaction.WalletSecurityGateRequest
import com.sphereon.wallet.interaction.WalletSecurityGateResult
import com.sphereon.wallet.interaction.WalletSecurityGrant
import com.sphereon.wallet.interaction.WalletSecurityOperation
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.emittedAttributeSources
import com.sphereon.wallet.interaction.WalletTrustPolicyAction
import com.sphereon.wallet.interaction.WalletTrustPolicy
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import com.sphereon.wallet.interaction.PresentationDelivery
import com.sphereon.openid.oid4vp.holder.HolderDeliveryErrorCodes
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class Oid4vpWalletInteractionProtocolAdapterTest {
    @Test
    fun trustedProtocolErrorPreservesFailedStateAndOneUsePrivateVerifierContinuation() = runTest {
        val completionUri = "https://verifier.example/complete#one-use-test-value"
        val holder = RecordingOid4vpHolderService(
            resolvedRequest = resolvedRequest().copy(authorizationError = AuthorizationErrorResponse("invalid_request", state = "state")),
            submissionResult = SubmissionResult.Success(redirectUri = completionUri),
        )
        val context = WalletInteractionContext(
            sessionId = WalletInteractionSessionId("error-continuation"), walletUnitId = "wallet",
            executionOwner = ProtocolExecutionOwner.WALLET_APP,
            trustResolver = object : WalletCounterpartyTrustResolver {
                override suspend fun resolve(input: WalletCounterpartyTrustRequest) = WalletCounterpartyTrustSummary(input.counterparty, WalletTrustStatus.TRUSTED)
            },
            trustPolicy = WalletTrustPolicy.warn,
        )
        val adapter = Oid4vpWalletInteractionProtocolAdapter(holder = holder, presentationExecutor = Oid4vpPresentationExecutor.notConfigured)
        val state = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier")).state
        assertEquals(WalletInteractionStatus.Failed, state.status)
        assertTrue(state.terminal)
        assertEquals(WalletInteractionCompletionTransport.BROWSER_REDIRECT, state.completionHandoffTransport)
        assertFalse(Json.encodeToString(state).contains("one-use-test-value"))
        val ref = requireNotNull(state.completionHandoffRef)
        assertNull(context.sensitiveInputAuthority.consume(WalletInteractionSessionId("other-session"), WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF, ref))
        assertEquals(completionUri, context.sensitiveInputAuthority.consume(state.sessionId, WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF, ref))
        assertNull(context.sensitiveInputAuthority.consume(state.sessionId, WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF, ref))
        assertEquals(1, holder.errorSubmitCalls)
    }

    @Test
    fun invalidRequestErrorRequiresValidatedClientAndTrustedAllowedCounterpartyWithoutCredentialAccess() = runTest {
        data class Case(val validClient: Boolean, val trust: WalletTrustStatus, val action: WalletTrustPolicyAction, val expectedSubmissions: Int)
        val cases = listOf(
            Case(true, WalletTrustStatus.TRUSTED, WalletTrustPolicyAction.ALLOW, 1),
            Case(false, WalletTrustStatus.TRUSTED, WalletTrustPolicyAction.ALLOW, 0),
            Case(true, WalletTrustStatus.UNKNOWN, WalletTrustPolicyAction.ALLOW, 0),
            Case(true, WalletTrustStatus.BLOCKED, WalletTrustPolicyAction.ALLOW, 0),
            Case(true, WalletTrustStatus.TRUSTED, WalletTrustPolicyAction.BLOCK, 0),
            Case(true, WalletTrustStatus.TRUSTED, WalletTrustPolicyAction.ASK_USER, 0),
        )
        for (case in cases) {
            val error = AuthorizationErrorResponse(error = "invalid_request", state = "state")
            val request = resolvedRequest().let { it.copy(authorizationError = error, verifierInfo = it.verifierInfo.copy(clientIdValid = case.validClient)) }
            val holder = RecordingOid4vpHolderService(resolvedRequest = request)
            val gate = RecordingSecurityGate()
            val adapter = Oid4vpWalletInteractionProtocolAdapter(
                presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                holder = holder,
                candidateResolver = object : Oid4vpCredentialCandidateResolver {
                    override suspend fun candidateCredentialIds(context: WalletInteractionContext, resolvedRequest: ResolvedOid4vpRequest): Map<String, List<String>> =
                        kotlin.error("Invalid requests must not discover wallet credentials")
                },
            )
            val session = adapter.start(
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("invalid-request"), walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP, securityGate = gate,
                    trustResolver = object : WalletCounterpartyTrustResolver {
                        override suspend fun resolve(input: WalletCounterpartyTrustRequest) = WalletCounterpartyTrustSummary(input.counterparty, case.trust)
                    },
                    trustPolicy = object : WalletTrustPolicy {
                        override suspend fun evaluate(summary: WalletCounterpartyTrustSummary) = WalletTrustPolicyDecision(case.action)
                    },
                ),
                WalletEntryPoint.rawQr("openid4vp://?client_id=verifier"),
            )
            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertTrue(session.state.terminal)
            assertEquals(case.expectedSubmissions, holder.errorSubmitCalls)
            assertEquals(0, holder.submitCalls)
            assertTrue(holder.createdSelectedCredentials.isEmpty())
            assertEquals(0, gate.calls)
            if (case.expectedSubmissions == 1) assertEquals(error, holder.submittedError)
        }
    }

    @Test
    fun declineWithACardSendsOneAccessDeniedWithTheRequestStateInItsResponseMode() = runTest {
        val holder = RecordingOid4vpHolderService(resolvedRequest = refusalRequest())
        val context = refusalContext("decline-with-card")
        val adapter = refusalAdapter(holder, candidates("pid-1"))
        val started = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier")).state
        assertFalse(started.terminal)

        val declined = adapter.handle(context, started, WalletInteractionAction.decline())

        assertEquals(WalletInteractionStatus.Cancelled, declined.status)
        assertTrue(declined.terminal)
        assertEquals(1, holder.errorSubmitCalls)
        assertEquals(AuthorizationErrorResponse(error = "access_denied", state = "state"), holder.submittedError)
        assertEquals(ResponseMode.DIRECT_POST_JWT.value, holder.submittedErrorRequest?.request?.responseMode)
        assertNull(holder.submittedErrorResponseMode, "the request's own response mode applies")
        assertEquals(0, holder.submitCalls)
        assertNull(declined.completionHandoffRef)
    }

    @Test
    fun declineWithNoEligibleCardSendsOneAccessDenied() = runTest {
        val holder = RecordingOid4vpHolderService(resolvedRequest = refusalRequest())
        val context = refusalContext("decline-no-card")
        val adapter = refusalAdapter(holder, Oid4vpCredentialCandidateResolver.none)
        val started = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier")).state
        assertFalse(assertNotNull(started.credentialSelection).satisfiable)

        val declined = adapter.handle(context, started, WalletInteractionAction.decline())

        assertEquals(WalletInteractionStatus.Cancelled, declined.status)
        assertEquals(1, holder.errorSubmitCalls)
        assertEquals(AuthorizationErrorResponse(error = "access_denied", state = "state"), holder.submittedError)
        assertEquals(0, holder.submitCalls)
    }

    @Test
    fun closingTheRequestSendsOneAccessDeniedAndHandsOverTheVerifierRedirect() = runTest {
        val completionUri = "https://verifier.example/declined#one-use-test-value"
        val holder = RecordingOid4vpHolderService(resolvedRequest = refusalRequest(), submissionResult = SubmissionResult.Success(redirectUri = completionUri))
        val context = refusalContext("close-request")
        val adapter = refusalAdapter(holder, candidates("pid-1"))
        val started = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier")).state

        val closed = adapter.cancel(context, started)

        assertEquals(WalletInteractionStatus.Cancelled, closed.status)
        assertTrue(closed.terminal)
        assertEquals(1, holder.errorSubmitCalls)
        assertEquals("access_denied", holder.submittedError?.error)
        assertEquals(WalletInteractionCompletionTransport.BROWSER_REDIRECT, closed.completionHandoffTransport)
        assertFalse(Json.encodeToString(closed).contains("one-use-test-value"))
        assertEquals(completionUri, context.sensitiveInputAuthority.consume(closed.sessionId, WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF, assertNotNull(closed.completionHandoffRef)))
    }

    @Test
    fun declineSendsNothingToAnUnauthenticatedBlockedOrFlaggedVerifier() = runTest {
        data class Case(val name: String, val validClient: Boolean, val trust: WalletTrustStatus, val action: WalletTrustPolicyAction, val expectedSubmissions: Int)
        val cases = listOf(
            Case("trusted", true, WalletTrustStatus.TRUSTED, WalletTrustPolicyAction.ALLOW, 1),
            Case("unknown-but-authenticated", true, WalletTrustStatus.UNKNOWN, WalletTrustPolicyAction.ASK_USER, 1),
            Case("unauthenticated-client", false, WalletTrustStatus.TRUSTED, WalletTrustPolicyAction.ALLOW, 0),
            Case("blocked-verifier", true, WalletTrustStatus.BLOCKED, WalletTrustPolicyAction.ALLOW, 0),
            Case("flagged-verifier", true, WalletTrustStatus.WARNING, WalletTrustPolicyAction.WARN, 0),
        )
        for (case in cases) {
            val holder = RecordingOid4vpHolderService(resolvedRequest = refusalRequest(clientIdValid = case.validClient))
            val context = refusalContext("decline-${case.name}", case.trust, case.action)
            val adapter = refusalAdapter(holder, candidates("pid-1"))
            val started = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier")).state

            val declined = adapter.handle(context, started, WalletInteractionAction.decline())

            assertEquals(WalletInteractionStatus.Cancelled, declined.status, case.name)
            assertEquals(case.expectedSubmissions, holder.errorSubmitCalls, case.name)
            assertEquals(0, holder.submitCalls, case.name)
        }
    }

    @Test
    fun declineSendsNothingOnceThePresentationIsOnItsWayOrTheInteractionEnded() = runTest {
        val holder = RecordingOid4vpHolderService(resolvedRequest = refusalRequest())
        val context = refusalContext("decline-after-dispatch")
        val adapter = refusalAdapter(holder, candidates("pid-1"))
        val started = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier")).state

        assertEquals(WalletInteractionStatus.Cancelled, adapter.handle(context, started.next(WalletInteractionStatus.Sharing), WalletInteractionAction.decline()).status)
        assertEquals(WalletInteractionStatus.Cancelled, adapter.cancel(context, started.next(WalletInteractionStatus.Completed, terminal = true)).status)
        val existing = context.privateSessionStore.get(context.sessionId, Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID)?.values.orEmpty()
        context.privateSessionStore.put(
            context.sessionId,
            WalletInteractionPrivateSessionData(Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID, existing + ("jwt_vp.dispatch_started" to "true")),
        )
        assertEquals(WalletInteractionStatus.Cancelled, adapter.handle(context, started, WalletInteractionAction.decline()).status)

        assertEquals(0, holder.errorSubmitCalls)
    }

    @Test
    fun aFailedRefusalResponseStillEndsTheInteraction() = runTest {
        val holder = RecordingOid4vpHolderService(resolvedRequest = refusalRequest(), submitError = IdkError.ILLEGAL_ARGUMENT_ERROR(message = "response_uri unreachable"))
        val context = refusalContext("decline-unreachable")
        val adapter = refusalAdapter(holder, candidates("pid-1"))
        val started = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier")).state

        val declined = adapter.handle(context, started, WalletInteractionAction.decline())

        assertEquals(WalletInteractionStatus.Cancelled, declined.status)
        assertTrue(declined.terminal)
        assertNull(declined.error)
        assertEquals(1, holder.errorSubmitCalls)
    }

    private fun refusalRequest(clientIdValid: Boolean = true): ResolvedOid4vpRequest =
        resolvedRequest().let {
            it.copy(
                request = it.request.copy(responseMode = ResponseMode.DIRECT_POST_JWT.value),
                verifierInfo = it.verifierInfo.copy(clientIdValid = clientIdValid),
            )
        }

    private fun refusalContext(
        sessionId: String,
        trust: WalletTrustStatus = WalletTrustStatus.TRUSTED,
        action: WalletTrustPolicyAction = WalletTrustPolicyAction.ALLOW,
    ): WalletInteractionContext =
        WalletInteractionContext(
            sessionId = WalletInteractionSessionId(sessionId),
            walletUnitId = "wallet",
            executionOwner = ProtocolExecutionOwner.WALLET_APP,
            privateSessionStore = RecordingPrivateSessionStore(),
            trustResolver = object : WalletCounterpartyTrustResolver {
                override suspend fun resolve(input: WalletCounterpartyTrustRequest) = WalletCounterpartyTrustSummary(input.counterparty, trust)
            },
            trustPolicy = object : WalletTrustPolicy {
                override suspend fun evaluate(summary: WalletCounterpartyTrustSummary) = WalletTrustPolicyDecision(action)
            },
        )

    private fun refusalAdapter(
        holder: RecordingOid4vpHolderService,
        candidateResolver: Oid4vpCredentialCandidateResolver,
    ) = Oid4vpWalletInteractionProtocolAdapter(
        presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
        holder = holder,
        candidateResolver = candidateResolver,
    )

    private fun candidates(vararg ids: String): Oid4vpCredentialCandidateResolver =
        object : Oid4vpCredentialCandidateResolver {
            override suspend fun candidateCredentialIds(context: WalletInteractionContext, resolvedRequest: ResolvedOid4vpRequest): Map<String, List<String>> =
                mapOf("pid" to ids.toList())
        }

    @Test
    fun legacyHolderSubmitOverrideRefusesPreparedRecipientBinding() = runTest {
        val holder = RecordingOid4vpHolderService()
        val request = ResolvedOid4vpRequest(
            request = AuthorizationRequest(clientId = "verifier", responseType = "vp_token", nonce = "nonce"),
            verifierInfo = VerifierInfo("verifier", ClientIdScheme.PRE_REGISTERED),
        )
        val binding = PreparedOid4vpJweRecipientBinding(
            publicJwkJson = "{}",
            rfc7638Thumbprint = "thumbprint",
            keyEncryptionAlgorithm = "ECDH-ES",
            contentEncryptionAlgorithm = "A256GCM",
            responseMode = ResponseMode.DIRECT_POST_JWT.value,
            clientId = "verifier",
            authorizationRequestNonce = "nonce",
        )

        val result = holder.submitAuthorizationResponse(
            request,
            AuthorizationResponse(code = ""),
            ResponseMode.DIRECT_POST_JWT,
            JarmOptions(issuer = "wallet"),
            binding,
        )

        assertTrue(result.isErr)
        assertEquals(0, holder.submitCalls)
    }

    private val preparedOnlyHolderBindingProvider =
        Oid4vpSdJwtHolderBindingProvider { request -> Ok(request.selectedCredentials) }

    @Test
    fun oid4vpAuthorizationRequestsAreStrongMatches() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)

            val match = adapter.canHandle(WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            assertEquals(WalletProtocolMatchStrength.STRONG, match.strength)
        }

    @Test
    fun `a self-asserted verifier display name is not promoted`() =
        runTest {
            val holder =
                RecordingOid4vpHolderService(
                    resolvedRequest =
                        resolvedRequest().copy(
                            verifierInfo =
                                VerifierInfo(
                                    clientId = "https://rp.example",
                                    clientIdScheme = ClientIdScheme.OPENID_FEDERATION,
                                    displayName = "Acme Relying Party",
                                    trustRoot = "https://ta.example",
                                ),
                        ),
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = holder,
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("self-asserted-not-promoted"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid4vp://?client_id=https://rp.example"),
                    ).state
            val counterparty = requireNotNull(state.counterparty)
            assertEquals("Acme Relying Party", counterparty.displayName)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, counterparty.displayNameSource?.kind)
            assertNull(counterparty.displayNameSource?.authority, "display metadata is the party's own claim")
            assertNull(counterparty.detail, "VerifierInfo has no DCR contacts, federation legal name, or certificate subject")
            assertEquals("OPENID_FEDERATION", counterparty.metadata["client_id_scheme"])
        }

    @Test
    fun `x509 client_id_scheme does not mint an access-certificate legal name`() =
        runTest {
            val holder =
                RecordingOid4vpHolderService(
                    resolvedRequest =
                        resolvedRequest().copy(
                            verifierInfo =
                                VerifierInfo(
                                    clientId = "rp.example.org",
                                    clientIdScheme = ClientIdScheme.X509_SAN_DNS,
                                    displayName = "Acme Relying Party",
                                ),
                        ),
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = holder,
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("x509-not-promoted"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid4vp://?client_id=rp.example.org"),
                    ).state
            val counterparty = requireNotNull(state.counterparty)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, counterparty.displayNameSource?.kind)
            assertNull(counterparty.detail)
            assertNull(counterparty.detail?.legalName)
            assertEquals("X509_SAN_DNS", counterparty.metadata["client_id_scheme"])
        }

    @Test
    fun `trust resolution receives the bare client identifier and the request object chain for x509 prefixes`() =
        runTest {
            val requests = mutableListOf<WalletCounterpartyTrustRequest>()
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder =
                        RecordingOid4vpHolderService(
                            resolvedRequest =
                                resolvedRequest().copy(
                                    verifierInfo =
                                        VerifierInfo(
                                            clientId = "x509_san_dns:rp.example.org",
                                            clientIdScheme = ClientIdScheme.X509_SAN_DNS,
                                            requestObjectCertificateChain = listOf("bGVhZg=="),
                                        ),
                                ),
                        ),
                )
            adapter.start(
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("x509-client-authentication"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    trustResolver =
                        object : WalletCounterpartyTrustResolver {
                            override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary {
                                requests += input
                                return WalletCounterpartyTrustSummary(input.counterparty, WalletTrustStatus.UNKNOWN)
                            }
                        },
                    trustPolicy = WalletTrustPolicy.allow,
                ),
                WalletEntryPoint.rawQr("openid4vp://?client_id=x509_san_dns:rp.example.org"),
            )

            val authentication = requireNotNull(requests.single().clientAuthentication)
            assertEquals("x509_san_dns", authentication.scheme)
            assertEquals("rp.example.org", authentication.identifier)
            assertEquals(listOf("bGVhZg=="), authentication.certificateChain)
        }

    @Test
    fun `pre-registered client identifier is passed without a prefix`() =
        runTest {
            val requests = mutableListOf<WalletCounterpartyTrustRequest>()
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder =
                        RecordingOid4vpHolderService(
                            resolvedRequest =
                                resolvedRequest().copy(
                                    verifierInfo = VerifierInfo(clientId = "verifier-1", clientIdScheme = ClientIdScheme.PRE_REGISTERED),
                                ),
                        ),
                )
            adapter.start(
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("pre-registered-client-authentication"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    trustResolver =
                        object : WalletCounterpartyTrustResolver {
                            override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary {
                                requests += input
                                return WalletCounterpartyTrustSummary(input.counterparty, WalletTrustStatus.UNKNOWN)
                            }
                        },
                    trustPolicy = WalletTrustPolicy.allow,
                ),
                WalletEntryPoint.rawQr("openid4vp://?client_id=verifier-1"),
            )

            val authentication = requireNotNull(requests.single().clientAuthentication)
            assertNull(authentication.scheme)
            assertEquals("verifier-1", authentication.identifier)
        }

    @Test
    fun `a DCR contact is self-asserted, not promoted by arriving on a richer protocol`() =
        runTest {
            val holder =
                RecordingOid4vpHolderService(
                    resolvedRequest =
                        resolvedRequest().copy(
                            request =
                                AuthorizationRequest(
                                    clientId = "https://rp.example",
                                    responseType = "vp_token",
                                    state = "state",
                                    additionalParameters =
                                        mapOf(
                                            "client_metadata" to
                                                buildJsonObject {
                                                    put("client_name", JsonPrimitive("Acme Relying Party"))
                                                    put("client_uri", JsonPrimitive("https://rp.example"))
                                                    put("policy_uri", JsonPrimitive("https://rp.example/privacy"))
                                                    put("contacts", JsonArray(listOf(JsonPrimitive("rp@example.com"))))
                                                },
                                        ),
                                ),
                            verifierInfo =
                                VerifierInfo(
                                    clientId = "https://rp.example",
                                    clientIdScheme = ClientIdScheme.OPENID_FEDERATION,
                                    displayName = "Acme Relying Party",
                                    trustRoot = "https://ta.example",
                                ),
                        ),
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = holder,
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("dcr-not-promoted"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid4vp://?client_id=https://rp.example"),
                    ).state
            val counterparty = requireNotNull(state.counterparty)
            val detail = requireNotNull(counterparty.detail)
            assertEquals("rp@example.com", detail.contactEmail?.value)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, detail.contactEmail!!.source.kind)
            assertNull(detail.contactEmail!!.source.authority)
            assertEquals("https://rp.example", detail.websiteUri?.value)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, detail.websiteUri?.source?.kind)
            assertEquals("https://rp.example/privacy", detail.privacyPolicyUri?.value)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, detail.privacyPolicyUri?.source?.kind)
            assertNull(detail.legalName, "federation scheme does not invent a superior-attested legal name")
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, counterparty.displayNameSource?.kind)
            assertEquals("OPENID_FEDERATION", counterparty.metadata["client_id_scheme"])
        }

    @Test
    fun `every emitted attested source names an authority`() =
        runTest {
            val holder =
                RecordingOid4vpHolderService(
                    resolvedRequest =
                        resolvedRequest().copy(
                            request =
                                AuthorizationRequest(
                                    clientId = "https://rp.example",
                                    responseType = "vp_token",
                                    state = "state",
                                    additionalParameters =
                                        mapOf(
                                            "client_metadata" to
                                                buildJsonObject {
                                                    put("contacts", JsonArray(listOf(JsonPrimitive("rp@example.com"))))
                                                    put("client_uri", JsonPrimitive("https://rp.example"))
                                                },
                                        ),
                                ),
                            verifierInfo =
                                VerifierInfo(
                                    clientId = "https://rp.example",
                                    clientIdScheme = ClientIdScheme.X509_SAN_DNS,
                                    displayName = "Acme Relying Party",
                                ),
                        ),
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = holder,
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("emitted-attested-authority"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid4vp://?client_id=rp.example.org"),
                    ).state
            val counterparty = requireNotNull(state.counterparty)
            val emitted = counterparty.emittedAttributeSources()
            assertEquals(
                setOf(WalletAttributeSourceKind.SELF_ASSERTED),
                emitted.map { it.kind }.toSet(),
                "adapters currently emit only SELF_ASSERTED; adding an attested emission is a deliberate edit of this pin, after which the offenders check below is no longer vacuous",
            )
            val offenders =
                emitted.filter {
                    it.kind != WalletAttributeSourceKind.SELF_ASSERTED && it.authority.isNullOrBlank()
                }
            assertEquals(emptyList(), offenders)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, counterparty.detail?.contactEmail?.source?.kind)
            assertNull(counterparty.detail?.legalName)
        }

    @Test
    fun `identifier fallback is not copied into legalName`() =
        runTest {
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = RecordingOid4vpHolderService(),
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("identifier-fallback"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid4vp://?client_id=verifier"),
                    ).state
            val counterparty = requireNotNull(state.counterparty)
            // The client_id is the identifier only: it is never stored as a name the verifier stated.
            assertEquals("verifier", counterparty.identifier)
            assertNull(counterparty.displayName)
            assertNull(counterparty.displayNameSource)
            assertNull(counterparty.detail)
            assertNull(counterparty.detail?.legalName)
        }

    @Test
    fun unsignedDigitalCredentialRequestIsClaimedAndParsedThroughHolder() =
        runTest {
            val holder = RecordingOid4vpHolderService()
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = holder,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vpWalletInteractionProtocolAdapter.DIGITAL_CREDENTIAL_PROTOCOL_UNSIGNED,
                    value =
                        buildJsonObject {
                            put("response_type", JsonPrimitive("vp_token"))
                            put("response_mode", JsonPrimitive("dc_api"))
                            put("dcql_query", buildJsonObject { put("credentials", JsonArray(emptyList())) })
                        },
                )

            val match = adapter.canHandle(entryPoint)
            adapter.start(
                walletContext(
                    attributes =
                        mapOf(
                            Oid4vpWalletInteractionProtocolAdapter.DIGITAL_CREDENTIAL_ORIGIN_METADATA_KEY to
                                "https://verifier.example",
                        ),
                ),
                entryPoint,
            )

            assertEquals(WalletProtocolMatchStrength.STRONG, match.strength)
            assertEquals("https://verifier.example", requireNotNull(holder.lastDigitalCredentialsRequest).origin)
            assertEquals(
                Oid4vpWalletInteractionProtocolAdapter.DIGITAL_CREDENTIAL_PROTOCOL_UNSIGNED,
                requireNotNull(holder.lastDigitalCredentialsRequest).protocol,
            )
            assertEquals("dc_api", requireNotNull(holder.lastDigitalCredentialsRequest).data["response_mode"]?.jsonPrimitive?.content)
        }

    @Test
    fun resolvedVerifierEncounterPrecedesTrustAndControlsFirstInteractionReview() =
        runTest {
            val encounterRequests = mutableListOf<WalletCounterpartyEncounterRequest>()
            val callOrder = mutableListOf<String>()
            val encounterRegistry =
                object : WalletCounterpartyEncounterRegistry {
                    override suspend fun encounter(request: WalletCounterpartyEncounterRequest): WalletCounterpartyEncounterResult {
                        callOrder += "encounter"
                        val previousCount = encounterRequests.size.toLong()
                        encounterRequests += request
                        return WalletCounterpartyEncounterResult(
                            counterparty = request.counterparty.copy(partyId = "party-verifier"),
                            resolved = true,
                            organizationCreated = false,
                            firstInteraction = previousCount == 0L,
                            previousInteractionCount = previousCount,
                            lastInteractionAtEpochSeconds = if (previousCount == 0L) null else 200L,
                        )
                    }

                    override suspend fun resolveAssociation(request: WalletCounterpartyAssociationRequest): WalletCounterpartyEncounterResult =
                        error("unexpected_counterparty_association_resolution")
                }
            val trustCounterparties = mutableListOf<String?>()
            val trustResolver =
                object : WalletCounterpartyTrustResolver {
                    override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary {
                        callOrder += "trust"
                        trustCounterparties += input.counterparty.partyId
                        return WalletCounterpartyTrustSummary(input.counterparty, WalletTrustStatus.UNKNOWN)
                    }
                }
            val holder = RecordingOid4vpHolderService()
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = holder,
                )

            val first =
                adapter.start(
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId("first"),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        counterpartyEncounterRegistry = encounterRegistry,
                        trustResolver = trustResolver,
                        trustPolicy = WalletTrustPolicy.allow,
                    ),
                    WalletEntryPoint.rawQr("openid4vp://?request_uri=https://verifier.example/first"),
                ).state
            val returning =
                adapter.start(
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId("returning"),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        counterpartyEncounterRegistry = encounterRegistry,
                        trustResolver = trustResolver,
                        trustPolicy = WalletTrustPolicy.allow,
                    ),
                    WalletEntryPoint.rawQr("openid4vp://?request_uri=https://verifier.example/returning"),
                ).state

            assertEquals(listOf("encounter", "trust", "encounter", "trust"), callOrder)
            assertEquals(2, encounterRequests.size)
            assertTrue(encounterRequests.all { it.protocol == WalletProtocol.OID4VP })
            assertTrue(encounterRequests.all { it.counterparty.metadata["request_uri"] == "https://verifier.example/request-object" })
            assertEquals(listOf<String?>("party-verifier", "party-verifier"), trustCounterparties)
            assertEquals(WalletInteractionStatus.TrustReview, first.status)
            assertEquals("party-verifier", first.counterparty?.partyId)
            assertTrue(first.counterpartyEncounter?.firstInteraction == true)
            assertEquals(WalletInteractionStatus.CredentialSelection, returning.status)
            assertEquals(1L, returning.counterpartyEncounter?.previousInteractionCount)
            assertEquals(200L, returning.counterpartyEncounter?.lastInteractionAtEpochSeconds)
        }

    @Test
    fun verifierUrlAssociationCandidateRequiresResolutionBeforeTrustAndSelection() =
        runTest {
            var associationRequest: WalletCounterpartyAssociationRequest? = null
            val encounterRegistry =
                object : WalletCounterpartyEncounterRegistry {
                    override suspend fun encounter(request: WalletCounterpartyEncounterRequest): WalletCounterpartyEncounterResult =
                        WalletCounterpartyEncounterResult(
                            counterparty = request.counterparty.copy(partyId = "party-new-verifier"),
                            resolved = true,
                            organizationCreated = true,
                            firstInteraction = true,
                            associationCandidates =
                                listOf(
                                    WalletCounterpartyAssociationCandidate(
                                        partyId = "party-existing-organization",
                                        displayName = "Existing Organization",
                                        relatedHosts = listOf("verifier.example.com", "issuer.example.com"),
                                    ),
                                ),
                        )

                    override suspend fun resolveAssociation(request: WalletCounterpartyAssociationRequest): WalletCounterpartyEncounterResult {
                        associationRequest = request
                        return request.encounter.copy(
                            counterparty =
                                request.encounter.counterparty.copy(
                                    partyId = "party-existing-organization",
                                    displayName = "Existing Organization",
                                ),
                            associationCandidates = emptyList(),
                        )
                    }
                }
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("verifier-association"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    counterpartyEncounterRegistry = encounterRegistry,
                    trustPolicy = WalletTrustPolicy.allow,
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = RecordingOid4vpHolderService(),
                )

            val started =
                adapter.start(
                    context,
                    WalletEntryPoint.rawQr("openid4vp://?request_uri=https://verifier.example/request"),
                ).state

            assertEquals(WalletInteractionStatus.CounterpartyNotice, started.status)
            assertEquals("party-new-verifier", started.counterparty?.partyId)
            assertEquals(1, started.counterpartyEncounter?.associationCandidates?.size)
            val bypassAttempt = adapter.handle(context, started, WalletInteractionAction.continueFlow())
            assertEquals(WalletInteractionStatus.CounterpartyNotice, bypassAttempt.status)
            assertEquals("oid4vp.counterparty_resolution_required", bypassAttempt.error?.code)

            val resolved =
                adapter.handle(
                    context,
                    started,
                    WalletInteractionAction.resolveCounterpartyContact(
                        WalletCounterpartyAssociationDecision.AssociateExisting("party-existing-organization"),
                    ),
                )

            assertEquals("wallet", associationRequest?.walletUnitId)
            assertEquals(WalletInteractionStatus.TrustReview, resolved.status)
            assertEquals("party-existing-organization", resolved.counterparty?.partyId)
            assertEquals("party-existing-organization", resolved.disclosure?.verifier?.partyId)
            assertEquals("party-existing-organization", resolved.activity?.counterparty?.partyId)
            assertTrue(resolved.counterpartyEncounter?.associationCandidates?.isEmpty() == true)
            assertEquals(WalletInteractionStatus.CredentialSelection, adapter.handle(context, resolved, WalletInteractionAction.continueFlow()).status)
        }

    @Test
    fun automaticallyAssociatedDidIdentityDoesNotPromptForContactDecision() =
        runTest {
            val didWithKey = "did:example:organization#verification-key-2"
            val encounterRegistry =
                object : WalletCounterpartyEncounterRegistry {
                    override suspend fun encounter(request: WalletCounterpartyEncounterRequest): WalletCounterpartyEncounterResult =
                        WalletCounterpartyEncounterResult(
                            counterparty = request.counterparty.copy(partyId = "party-existing-did-organization"),
                            resolved = true,
                            organizationCreated = false,
                            firstInteraction = true,
                        )

                    override suspend fun resolveAssociation(request: WalletCounterpartyAssociationRequest): WalletCounterpartyEncounterResult =
                        error("did_association_must_not_require_user_resolution")
                }
            val resolvedRequest =
                ResolvedOid4vpRequest(
                    request =
                        AuthorizationRequest(
                            clientId = didWithKey,
                            responseType = "vp_token",
                            state = "state",
                        ),
                    dcqlQuery =
                        DcqlQuery(
                            credentials =
                                listOf(
                                    DcqlCredentialQuery(
                                        id = "identity",
                                        format = "dc+sd-jwt",
                                        meta = sdJwtVcMeta("urn:test:identity"),
                                    ),
                                ),
                        ),
                    verifierInfo =
                        VerifierInfo(
                            clientId = didWithKey,
                            clientIdScheme = ClientIdScheme.DECENTRALIZED_IDENTIFIER,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("did-auto-associated"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    counterpartyEncounterRegistry = encounterRegistry,
                    trustPolicy = WalletTrustPolicy.allow,
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = RecordingOid4vpHolderService(resolvedRequest = resolvedRequest),
                )

            val started = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=$didWithKey")).state

            assertEquals(WalletInteractionStatus.TrustReview, started.status)
            assertEquals(false, started.counterpartyEncounter?.organizationCreated)
            assertTrue(started.counterpartyEncounter?.associationCandidates?.isEmpty() == true)
        }

    @Test
    fun haipVpFinalAuthorizationRequestsAreStrongMatches() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)

            val match =
                adapter.canHandle(
                    WalletEntryPoint.link(
                        "haip-vp://?client_id=x509_hash%3AWqugw4oG6VggvcQp94a-TFC7jx01I14_GM27MOXRv5A&" +
                            "request_uri=https%3A%2F%2Fverifier.example.test%2Fauthorize%2Frequest-id",
                    ),
                )

            assertEquals(WalletProtocolMatchStrength.STRONG, match.strength)
        }

    @Test
    fun iso18013MdocOpenid4vpAuthorizationRequestsAreNotRegularOid4vpMatches() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)

            val match =
                adapter.canHandle(
                    WalletEntryPoint.link(
                        "mdoc-openid4vp://?client_id=verifier.example&" +
                            "request_uri=https%3A%2F%2Fverifier.example%2Fauthorize%2Frequest-id",
                    ),
                )

            assertEquals(WalletProtocolMatchStrength.NONE, match.strength)
        }

    @Test
    fun regularOid4vpDoesNotClaimInlinePresentationExchangeRequests() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)

            val match =
                adapter.canHandle(
                    WalletEntryPoint.link(
                        "openid4vp://?client_id=verifier.example&response_type=vp_token&" +
                            "presentation_definition=%7B%22id%22%3A%22mDL%22%2C%22input_descriptors%22%3A%5B%5D%7D",
                    ),
                )

            assertEquals(WalletProtocolMatchStrength.NONE, match.strength)
        }

    @Test
    fun regularOid4vpFailsClosedWhenAResolvedRequestContainsPresentationExchange() =
        runTest {
            val resolved = resolvedRequest()
            val holder =
                RecordingOid4vpHolderService(
                    resolvedRequest =
                        resolved.copy(
                            request =
                                resolved.request.copy(
                                    additionalParameters =
                                        mapOf(
                                            "presentation_definition" to
                                                buildJsonObject {
                                                    put("id", JsonPrimitive("mDL"))
                                                    put("input_descriptors", JsonArray(emptyList()))
                                                },
                                        ),
                                ),
                        ),
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = holder,
                )

            val session =
                adapter.start(
                    walletContext(),
                    WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"),
                )

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("OID4VP_PRESENTATION_EXCHANGE_UNSUPPORTED", session.state.error?.arguments?.get("providerErrorCode"))
        }

    @Test
    fun expiredRequestUriIsReportedWithoutCollapsingItIntoAGenericParseFailure() =
        runTest {
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = RecordingOid4vpHolderService(parseError = IdkError.fromString("gone", code = "HTTP_410")),
                )

            val session =
                adapter.start(
                    walletContext(),
                    WalletEntryPoint.link(
                        "openid4vp://?client_id=verifier.example&request_uri=https%3A%2F%2Fverifier.example%2Fexpired",
                    ),
                )

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("oid4vp.request_uri_expired", session.state.error?.code)
            assertEquals("HTTP_410", session.state.error?.arguments?.get("providerErrorCode"))
            assertEquals(WalletFailureDisposition.TERMINAL, session.state.error?.disposition)
        }

    @Test
    fun transientRequestUriFetchFailureIsTypedAndRetryable() =
        runTest {
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = RecordingOid4vpHolderService(
                        parseError = IdkError.fromString("offline", code = "HTTP_REQUEST_FAILED"),
                    ),
                )

            val session =
                adapter.start(
                    walletContext(),
                    WalletEntryPoint.link(
                        "openid4vp://?client_id=verifier.example&request_uri=https%3A%2F%2Fverifier.example%2Frequest",
                    ),
                )

            assertEquals("oid4vp.request_uri_fetch_failed", session.state.error?.code)
            assertEquals(WalletFailureDisposition.REPEATABLE, session.state.error?.disposition)
        }

    @Test
    fun loginPurposeMetadataProjectsLoginActivityAndVerifierContext() =
        runTest {
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = RecordingOid4vpHolderService(resolvedRequest = resolvedRequest()),
                )
            val context = walletContext(attributes = mapOf("interaction_purpose" to "login"))

            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            assertEquals(WalletInteractionActivityType.LOGIN, session.state.activity?.type)
            assertEquals(WalletCounterpartyRole.VERIFIER, session.state.counterparty?.role)
            assertEquals(
                "login",
                session.state.counterparty
                    ?.metadata
                    ?.get("interaction_context")
            )
            assertEquals(
                "LOGIN",
                session.state.counterparty
                    ?.metadata
                    ?.get("activity_type")
            )
            assertEquals(
                "login",
                session.state.activity
                    ?.metadata
                    ?.get("interaction_context")
            )
        }

    @Test
    fun genericOid4vpPresentationKeepsPresentationActivity() =
        runTest {
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder = RecordingOid4vpHolderService(resolvedRequest = resolvedRequest()),
                )

            val session = adapter.start(walletContext(), WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            assertEquals(WalletInteractionActivityType.CREDENTIAL_PRESENTATION, session.state.activity?.type)
            assertEquals(
                "presentation",
                session.state.counterparty
                    ?.metadata
                    ?.get("interaction_context")
            )
        }

    @Test
    fun authorizationRequestResolutionFailureFailsClosed() =
        runTest {
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                    holder =
                        RecordingOid4vpHolderService(
                            resolveError = IdkError.ILLEGAL_ARGUMENT_ERROR(message = "invalid verifier metadata"),
                        ),
                )

            val session =
                adapter.start(
                    walletContext(),
                    WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"),
                )

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertTrue(session.state.terminal)
            assertEquals("oid4vp.request_resolve_failed", session.state.error?.code)
            assertNull(session.state.credentialSelection)
        }

    @Test
    fun dcqlQueryProjectsCredentialRequirementsWithoutClaimValues() {
        val request =
            DcqlQuery(
                credentials =
                    listOf(
                        DcqlCredentialQuery(
                            id = "identity",
                            format = "dc+sd-jwt",
                            meta = sdJwtVcMeta("urn:test:identity"),
                            multiple = true,
                            claims =
                                listOf(
                                    DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("given_name")))),
                                    DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("address"), JsonPrimitive("locality")))),
                                ),
                        ),
                    ),
            ).toCredentialSelectionRequest(candidateCredentialIds = mapOf("identity" to listOf("cred-1")))

        assertEquals(true, request.satisfiable)
        assertEquals(true, request.requirements.single().multipleAllowed)
        assertEquals(listOf(JsonPrimitive("address"), JsonPrimitive("locality")), request.requirements.single().requiredClaimPaths[1])
        assertTrue(request.requirements.single().candidateDisclosures.isEmpty(), "ids-only projection cannot compute per-candidate cost")
    }

    @Test
    fun dcqlQueryDoesNotCopyRequiredClaimPathsOntoEveryCandidateAsDisclosureCost() {
        val request =
            DcqlQuery(
                credentials =
                    listOf(
                        DcqlCredentialQuery(
                            id = "pid",
                            format = "dc+sd-jwt",
                            meta = sdJwtVcMeta("urn:test:pid"),
                            multiple = true,
                            claims =
                                listOf(
                                    DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("given_name")))),
                                    DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("family_name")))),
                                    DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("address"), JsonPrimitive("street_address")))),
                                ),
                        ),
                    ),
            ).toCredentialSelectionRequest(
                candidateCredentialIds = mapOf("pid" to listOf("lean-credential", "rich-credential")),
            )

        val projected = request.requirements.single()
        assertEquals(listOf("lean-credential", "rich-credential"), projected.candidateCredentialIds)
        assertEquals(3, projected.requiredClaimPaths.size)
        assertTrue(
            projected.candidateDisclosures.isEmpty(),
            "empty means not computed; copying requiredClaimPaths onto both candidates would hide lean vs rich",
        )
    }

    @Test
    fun dcqlCredentialSetsProjectSatisfiableOptionsFromActualCandidates() {
        val request =
            DcqlQuery(
                credentials =
                    listOf(
                        DcqlCredentialQuery(id = "pid", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:pid")),
                        DcqlCredentialQuery(id = "mdl", format = "mso_mdoc", meta = mdocMeta("org.iso.18013.5.1.mDL")),
                    ),
                credential_sets =
                    listOf(
                        DcqlCredentialSetQuery(
                            required = true,
                            options =
                                listOf(
                                    listOf("pid"),
                                    listOf("mdl"),
                                ),
                        ),
                    ),
            ).toCredentialSelectionRequest(candidateCredentialIds = mapOf("mdl" to listOf("mdl-cred-1")))

        assertEquals(true, request.satisfiable)
        assertEquals(2, request.requirements.size)
        assertEquals(emptyList(), request.requirements.single { it.id == "pid" }.candidateCredentialIds)
        assertEquals(listOf("mdl-cred-1"), request.requirements.single { it.id == "mdl" }.candidateCredentialIds)
        assertEquals(
            false,
            request.credentialSets
                .single()
                .options
                .first()
                .satisfiable
        )
        assertEquals(
            true,
            request.credentialSets
                .single()
                .options
                .last()
                .satisfiable
        )
    }

    @Test
    fun dcqlDisclosurePathMatcherHandlesArrayIndicesWildcardsAndDottedProperties() {
        val values =
            mapOf(
                "addresses" to
                    JsonArray(
                        listOf(
                            buildJsonObject { put("city", JsonPrimitive("Utrecht")) },
                            buildJsonObject { put("city", JsonPrimitive("Amsterdam")) },
                        ),
                    ),
                "a.b" to JsonPrimitive("literal dotted property"),
                "a" to buildJsonObject { put("b", JsonPrimitive("nested property")) },
            )

        assertTrue(
            values.containsDisclosurePath(
                listOf(JsonPrimitive("addresses"), JsonPrimitive(1), JsonPrimitive("city")),
            ),
        )
        assertTrue(
            values.containsDisclosurePath(
                listOf(JsonPrimitive("addresses"), JsonNull, JsonPrimitive("city")),
            ),
        )
        assertTrue(values.containsDisclosurePath(listOf(JsonPrimitive("a.b"))))
        assertTrue(
            values.containsDisclosurePath(
                listOf(JsonPrimitive("a"), JsonPrimitive("b")),
            ),
        )
        assertFalse(
            values.containsDisclosurePath(
                listOf(JsonPrimitive("a"), JsonPrimitive("c")),
            ),
        )
        assertFalse(
            mapOf("addresses" to JsonArray(listOf(buildJsonObject { put("city", JsonPrimitive("Utrecht")) }, JsonPrimitive("not-an-object"))))
                .containsDisclosurePath(listOf(JsonPrimitive("addresses"), JsonNull, JsonPrimitive("city"))),
            "a wildcard selection cannot ignore an element with an incompatible type",
        )
        assertTrue(
            mapOf("addresses" to JsonArray(listOf(buildJsonObject { put("city", JsonPrimitive("Utrecht")) }, buildJsonObject { })))
                .containsDisclosurePath(listOf(JsonPrimitive("addresses"), JsonNull, JsonPrimitive("city"))),
            "a missing property drops only that selected object",
        )
    }

    @Test
    fun dcqlRequirementsWithoutCandidateCredentialsAreUnsatisfiable() {
        val request =
            DcqlQuery(
                credentials = listOf(DcqlCredentialQuery(id = "identity", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"))),
            ).toCredentialSelectionRequest(candidateCredentialIds = emptyMap())

        assertEquals(false, request.satisfiable)
        assertEquals(emptyList(), request.requirements.single().candidateCredentialIds)
    }

    @Test
    fun securityContextUsesOnlyExplicitHolderKeyAndNeverGuessesFromCredentialRecord() = runTest {
        val base = walletCredentialRecord("pid-record", CredentialFormat.SD_JWT_VC,
            setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")))
        val second = base.instances.single().copy(id = "older-instance", holderKeyRef = KeyRef(alias = "other-holder"),
            issuedAt = kotlin.time.Instant.DISTANT_PAST)
        val resolver = WalletStoreOid4vpCredentialResolver(RecordingWalletCredentialStore(base.copy(instances = base.instances + second)))
        val state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)).copy(
            disclosure = com.sphereon.wallet.interaction.WalletDisclosureSummary(selectedCredentialIds = listOf("pid-record")),
        )
        assertNull(resolver.resolve(walletContext(), state).keyRef,
            "a selected record is not authority for choosing among its instance holder keys")
        val explicit = walletContext(attributes = mapOf(Oid4vpPresentationSecurityAttributes.KEY_REF to "trusted-key-ref"))
        assertEquals("trusted-key-ref", resolver.resolve(explicit, state).keyRef)
    }

    @Test
    fun selectionProjectsFederationOnlyAuthorityWithoutClaimingTrustOutcome() {
        val federation = com.sphereon.openid.oid4vp.dcql.DcqlTrustedAuthority("openid_federation", listOf("https://anchor.example"))
        val other = com.sphereon.openid.oid4vp.dcql.DcqlTrustedAuthority("etsi_tl", listOf("https://example.org/list.xml"))
        fun selection(authorities: List<com.sphereon.openid.oid4vp.dcql.DcqlTrustedAuthority>?) =
            DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "identity", format = "dc+sd-jwt",
                meta = sdJwtVcMeta("https://example.com/pid"), trusted_authorities = authorities)))
                .toCredentialSelectionRequest(emptyMap()).requirements.single().requiresFederationAuthority
        assertTrue(selection(listOf(federation)))
        assertFalse(selection(null))
        assertFalse(selection(listOf(federation, other)))
        assertFalse(selection(listOf(other)))
    }

    @Test
    fun trustedAuthorityIsRequiredBeforeConsentAndRecheckedOnShare() = runTest {
        val store = RecordingWalletCredentialStore(walletCredentialRecord(
            id = "pid-record", format = CredentialFormat.SD_JWT_VC,
            typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
            raw = "raw-pid",
        ))
        var admitted = true
        val resolver = WalletStoreOid4vpCredentialResolver(store, authorityMatcher = Oid4vpCredentialAuthorityMatcher { _, _, _ -> admitted })
        val query = DcqlCredentialQuery(id = "identity", format = "dc+sd-jwt",
            meta = sdJwtVcMeta("https://example.com/pid"),
            trusted_authorities = listOf(com.sphereon.openid.oid4vp.dcql.DcqlTrustedAuthority("openid_federation", listOf("https://anchor.example"))))
        val request = resolvedRequest(query)
        assertEquals(listOf("pid-record"), resolver.candidateCredentialIds(walletContext(), request)["identity"])
        admitted = false
        assertEquals(emptyList(), resolver.candidateCredentialIds(walletContext(), request)["identity"])
        kotlin.test.assertFailsWith<IllegalStateException> {
            resolver.resolveSelectedCredentials(walletContext(), credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)), request,
                mapOf("identity" to listOf("pid-record")))
        }
        val absent = WalletStoreOid4vpCredentialResolver(store)
        assertEquals(emptyList(), absent.candidateCredentialIds(walletContext(), request)["identity"])
    }

    @Test
    fun walletStoreCandidateResolverMatchesSdJwtVctWithoutOpeningBodies() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    ),
                    walletCredentialRecord(
                        id = "employee-record",
                        format = CredentialFormat.JWT_VC_JSON,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.JWT_VC_JSON, CredentialTypeRefKind.W3C_VC_TYPE, "EmployeeCredential")),
                        holderKid = "https://holder.example/jwks#key-1",
                    ),
                )
            val resolver = WalletStoreOid4vpCredentialResolver(store)
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "identity",
                        format = "dc+sd-jwt",
                        meta =
                            buildJsonObject {
                                put("vct_values", JsonArray(listOf(JsonPrimitive("https://example.com/pid"))))
                            },
                    ),
                )

            val candidates = resolver.candidateCredentialIds(context = walletContext(), resolvedRequest = resolved)

            assertEquals(mapOf("identity" to listOf("pid-record")), candidates)
            assertEquals(emptyList(), store.credentialReads)
            assertEquals(1, store.typeRefQueries.size)
        }

    @Test
    fun walletStoreCandidateResolverMatchesMdocDoctypeAfterCheckingConcreteValidity() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "mdl-record",
                        format = CredentialFormat.MSO_MDOC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.MSO_MDOC, CredentialTypeRefKind.MDOC_DOCTYPE, "org.iso.18013.5.1.mDL")),
                        raw = mdocCredential("2020-01-20T12:00:00Z", "2099-12-31T23:59:59Z"),
                    ),
                )
            val resolver = WalletStoreOid4vpCredentialResolver(store)
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "mdl",
                        format = "mso_mdoc",
                        meta =
                            buildJsonObject {
                                put("doctype_value", JsonPrimitive("org.iso.18013.5.1.mDL"))
                            },
                    ),
                )

            val candidates = resolver.candidateCredentialIds(context = walletContext(), resolvedRequest = resolved)

            assertEquals(mapOf("mdl" to listOf("mdl-record")), candidates)
            assertEquals(listOf("mdl-record"), store.credentialReads)
            assertEquals(emptyList(), store.verifiedReads)
        }

    @Test
    fun walletStoreResolverReadsOnlyThePresentedCopyVerified() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "mdl-record",
                        format = CredentialFormat.MSO_MDOC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.MSO_MDOC, CredentialTypeRefKind.MDOC_DOCTYPE, "org.iso.18013.5.1.mDL")),
                        raw = mdocCredential("2020-01-20T12:00:00Z", "2099-12-31T23:59:59Z"),
                    ),
                )
            val resolver = WalletStoreOid4vpCredentialResolver(store)
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "mdl",
                        format = "mso_mdoc",
                        meta = buildJsonObject { put("doctype_value", JsonPrimitive("org.iso.18013.5.1.mDL")) },
                    ),
                )

            // Matching opens the copy it checks with an ordinary read.
            assertEquals(mapOf("mdl" to listOf("mdl-record")), resolver.candidateCredentialIds(walletContext(), resolved))
            assertEquals(emptyList(), store.verifiedReads)

            // Repeated submission resolution reads the presented copy verified each time.
            val state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true))
            repeat(2) {
                val selected = resolver.resolveSelectedCredentials(walletContext(), state, resolved, mapOf("mdl" to listOf("mdl-record")))
                assertEquals(listOf("mdl-record-instance"), selected.map { it.credentialId })
            }
            assertEquals(listOf<Pair<String, String?>>("mdl-record" to "mdl-record-instance", "mdl-record" to "mdl-record-instance"), store.verifiedReads)
        }

    @Test
    fun walletStoreResolverRefusesThePresentationWhenTheVerifiedReadFails() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "mdl-record",
                        format = CredentialFormat.MSO_MDOC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.MSO_MDOC, CredentialTypeRefKind.MDOC_DOCTYPE, "org.iso.18013.5.1.mDL")),
                        raw = mdocCredential("2020-01-20T12:00:00Z", "2099-12-31T23:59:59Z"),
                    ),
                ).apply { failVerifiedReads = true }
            val resolver = WalletStoreOid4vpCredentialResolver(store)
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "mdl",
                        format = "mso_mdoc",
                        meta = buildJsonObject { put("doctype_value", JsonPrimitive("org.iso.18013.5.1.mDL")) },
                    ),
                )
            val state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true))

            // Matching is unaffected: it never asks for a verified read.
            assertEquals(mapOf("mdl" to listOf("mdl-record")), resolver.candidateCredentialIds(walletContext(), resolved))
            kotlin.test.assertFailsWith<IllegalStateException> {
                resolver.resolveSelectedCredentials(walletContext(), state, resolved, mapOf("mdl" to listOf("mdl-record")))
            }
            assertEquals(listOf<Pair<String, String?>>("mdl-record" to "mdl-record-instance"), store.verifiedReads)
        }

    @Test
    fun shouldPreviewSdJwtDisclosedSiblingsWithoutAnUnselectedDisclosure() =
        runTest {
            val salt = object : SaltProvider {
                override fun generateSalt(length: Int): String = "fixture-salt"
            }
            val address =
                Disclosure.objectProperty(salt, "address", buildJsonObject {
                    put("city", JsonPrimitive("Utrecht"))
                    put("street", JsonPrimitive("Test street"))
                })
            val familyName = Disclosure.objectProperty(salt, "family_name", JsonPrimitive("Example"))
            val disclosures = listOf(address, familyName)
            val payload = buildJsonObject {
                put("vct", JsonPrimitive("https://example.com/pid"))
                put(SdJwt.SD_CLAIM, JsonArray(disclosures.map { JsonPrimitive(DisclosureDigest.calculateDigest(it.encoded)) }))
            }
            val record = walletCredentialRecord(
                id = "pid-record",
                format = CredentialFormat.SD_JWT_VC,
                typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                raw = sdJwtCredential(payload) + disclosures.joinToString(separator = "~", postfix = "~") { it.encoded },
            )
            val resolver = WalletStoreOid4vpCredentialResolver(
                RecordingWalletCredentialStore(record),
                credentialClaimValuesResolver = claimValuesResolver(),
            )
            val resolved = resolvedRequest(
                DcqlCredentialQuery(
                    id = "pid",
                    format = "dc+sd-jwt",
                    meta = sdJwtVcMeta("https://example.com/pid"),
                    claims = listOf(DcqlClaimQuery(path = claimsPathPointer("address", "city"))),
                ),
            )
            val context = walletContext()

            val projected = resolver.candidateDisclosures(context, resolved, resolver.candidateCredentialIds(context, resolved))

            assertEquals(
                setOf(claimsPathPointer("address", "city").components, claimsPathPointer("address", "street").components),
                projected.getValue("pid").single().disclosedClaims.map { it.path }.toSet(),
            )
        }

    @Test
    fun shouldPreviewTheFirstSatisfiableMdocClaimSetByNamespace() =
        runTest {
            val record = walletCredentialRecord(
                id = "pid-record",
                format = CredentialFormat.MSO_MDOC,
                typeRefs = setOf(credentialTypeRef(CredentialFormat.MSO_MDOC, CredentialTypeRefKind.MDOC_DOCTYPE, "eu.europa.ec.eudi.pid.1")),
                raw = mdocCredential(
                    validFrom = "2020-01-20T12:00:00Z",
                    validUntil = "2099-12-31T23:59:59Z",
                    claims = mapOf("family_name" to "Lindgren", "given_name" to "Anna"),
                ),
            )
            val resolver = WalletStoreOid4vpCredentialResolver(
                RecordingWalletCredentialStore(record),
                credentialClaimValuesResolver = claimValuesResolver(),
            )
            val correctPath = claimsPathPointer("org.iso.18013.5.1", "given_name")
            val resolved = resolvedRequest(
                DcqlCredentialQuery(
                    id = "pid",
                    format = "mso_mdoc",
                    meta = mdocMeta("eu.europa.ec.eudi.pid.1"),
                    claims = listOf(
                        DcqlClaimQuery(id = "wrong-namespace", path = claimsPathPointer("other.namespace", "given_name")),
                        DcqlClaimQuery(id = "name", path = correctPath),
                    ),
                    claim_sets = listOf(listOf("wrong-namespace"), listOf("name")),
                ),
            )
            val context = walletContext()

            val projected = resolver.candidateDisclosures(context, resolved, resolver.candidateCredentialIds(context, resolved))

            assertEquals(listOf(correctPath.components), projected.getValue("pid").single().disclosedClaims.map { it.path })
        }

    @Test
    fun walletStoreCandidateResolverExcludesMdocMissingAnyRequiredClaim() =
        runTest {
            val record =
                walletCredentialRecord(
                    id = "pid-record",
                    format = CredentialFormat.MSO_MDOC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.MSO_MDOC, CredentialTypeRefKind.MDOC_DOCTYPE, "eu.europa.ec.eudi.pid.1")),
                    raw = mdocCredential(
                        validFrom = "2020-01-20T12:00:00Z",
                        validUntil = "2099-12-31T23:59:59Z",
                        claims = mapOf("family_name" to "Lindgren"),
                    ),
                )
            val store = RecordingWalletCredentialStore(record)
            val resolver = WalletStoreOid4vpCredentialResolver(store, credentialClaimValuesResolver = claimValuesResolver())
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "pid",
                        format = "mso_mdoc",
                        meta = mdocMeta("eu.europa.ec.eudi.pid.1"),
                        claims =
                            listOf(
                                DcqlClaimQuery(path = claimsPathPointer("org.iso.18013.5.1", "family_name")),
                                DcqlClaimQuery(path = claimsPathPointer("org.iso.18013.5.1", "age_over_18")),
                            ),
                    ),
                )

            val candidates = resolver.candidateCredentialIds(walletContext(), resolved)

            assertEquals(emptyList(), candidates.getValue("pid"))
        }

    @Test
    fun walletStoreCandidateResolverUsesFirstSatisfiableClaimSetWithoutChangingOptionOrder() =
        runTest {
            val record =
                walletCredentialRecord(
                    id = "pid-record",
                    format = CredentialFormat.MSO_MDOC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.MSO_MDOC, CredentialTypeRefKind.MDOC_DOCTYPE, "eu.europa.ec.eudi.pid.1")),
                    raw = mdocCredential(
                        validFrom = "2020-01-20T12:00:00Z",
                        validUntil = "2099-12-31T23:59:59Z",
                        claims = mapOf("family_name" to "Lindgren"),
                    ),
                )
            val store = RecordingWalletCredentialStore(record)
            val resolver = WalletStoreOid4vpCredentialResolver(store, credentialClaimValuesResolver = claimValuesResolver())
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "pid",
                        format = "mso_mdoc",
                        meta = mdocMeta("eu.europa.ec.eudi.pid.1"),
                        claims =
                            listOf(
                                DcqlClaimQuery(path = claimsPathPointer("org.iso.18013.5.1", "age_over_18"), id = "age"),
                                DcqlClaimQuery(path = claimsPathPointer("org.iso.18013.5.1", "family_name"), id = "name"),
                            ),
                        claim_sets = listOf(listOf("age"), listOf("name")),
                    ),
                )

            val candidates = resolver.candidateCredentialIds(walletContext(), resolved)

            assertEquals(listOf("pid-record"), candidates.getValue("pid"))
            assertEquals(
                listOf(
                    listOf(listOf(JsonPrimitive("org.iso.18013.5.1"), JsonPrimitive("age_over_18"))),
                    listOf(listOf(JsonPrimitive("org.iso.18013.5.1"), JsonPrimitive("family_name"))),
                ),
                resolved.credentialDisclosurePathOptions("pid"),
            )
        }

    @Test
    fun walletStoreCandidateResolverDoesNotConflateMdocNamespaceAndElementBoundaries() =
        runTest {
            val record =
                walletCredentialRecord(
                    id = "pid-record",
                    format = CredentialFormat.MSO_MDOC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.MSO_MDOC, CredentialTypeRefKind.MDOC_DOCTYPE, "eu.europa.ec.eudi.pid.1")),
                    raw =
                        mdocCredential(
                            validFrom = "2020-01-20T12:00:00Z",
                            validUntil = "2099-12-31T23:59:59Z",
                            additionalNamespaces = mapOf("a" to mapOf("b.c" to "present")),
                        ),
                )
            val store = RecordingWalletCredentialStore(record)
            val resolver = WalletStoreOid4vpCredentialResolver(store, credentialClaimValuesResolver = claimValuesResolver())
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "pid",
                        format = "mso_mdoc",
                        meta = mdocMeta("eu.europa.ec.eudi.pid.1"),
                        claims = listOf(DcqlClaimQuery(path = claimsPathPointer("a.b", "c"))),
                    ),
                )

            val candidates = resolver.candidateCredentialIds(walletContext(), resolved)

            assertEquals(emptyList(), candidates.getValue("pid"))
        }

    @Test
    fun walletStoreCandidateResolverUsesStructuredParsedSdJwtClaims() =
        runTest {
            val validCredential =
                sdJwtCredential(
                    buildJsonObject {
                        put("vct", JsonPrimitive("https://example.com/pid"))
                        put("address", buildJsonObject { put("city", JsonPrimitive("Utrecht")) })
                        put(
                            "addresses",
                            JsonArray(
                                listOf(
                                    buildJsonObject { put("city", JsonPrimitive("Utrecht")) },
                                    buildJsonObject { put("city", JsonPrimitive("Amsterdam")) },
                                ),
                            ),
                        )
                    },
                )
            val mixedTypeCredential =
                sdJwtCredential(
                    buildJsonObject {
                        put("vct", JsonPrimitive("https://example.com/pid"))
                        put(
                            "addresses",
                            JsonArray(
                                listOf(
                                    buildJsonObject { put("city", JsonPrimitive("Utrecht")) },
                                    JsonPrimitive("not-an-object"),
                                ),
                            ),
                        )
                    },
                )
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "valid-pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                        raw = validCredential,
                    ),
                    walletCredentialRecord(
                        id = "mixed-pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                        raw = mixedTypeCredential,
                    ),
                )
            val resolver = WalletStoreOid4vpCredentialResolver(store, credentialClaimValuesResolver = claimValuesResolver())
            val nestedClaimRequest =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "nested-address",
                        format = "dc+sd-jwt",
                        meta = sdJwtVcMeta("https://example.com/pid"),
                        claims = listOf(DcqlClaimQuery(path = claimsPathPointer("address", "city"))),
                    ),
                )
            val arrayWildcardRequest =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "address-cities",
                        format = "dc+sd-jwt",
                        meta = sdJwtVcMeta("https://example.com/pid"),
                        claims =
                            listOf(
                                DcqlClaimQuery(
                                    path = ClaimsPathPointer(listOf(JsonPrimitive("addresses"), JsonNull, JsonPrimitive("city"))),
                                ),
                            ),
                    ),
                )
            val arrayIndexRequest =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "first-address-city",
                        format = "dc+sd-jwt",
                        meta = sdJwtVcMeta("https://example.com/pid"),
                        claims =
                            listOf(
                                DcqlClaimQuery(
                                    path = ClaimsPathPointer(listOf(JsonPrimitive("addresses"), JsonPrimitive(0), JsonPrimitive("city"))),
                                ),
                            ),
                    ),
                )

            assertEquals(listOf("valid-pid-record"), resolver.candidateCredentialIds(walletContext(), nestedClaimRequest).getValue("nested-address"))
            assertEquals(listOf("valid-pid-record"), resolver.candidateCredentialIds(walletContext(), arrayWildcardRequest).getValue("address-cities"))
            assertEquals(listOf("valid-pid-record", "mixed-pid-record"), resolver.candidateCredentialIds(walletContext(), arrayIndexRequest).getValue("first-address-city"))
        }

    @Test
    fun walletStoreCandidateResolverMatchesW3cTypeValuesOnTheExpandedTypes() =
        runTest {
            // type_values carry the types after @context is applied (OpenID4VP 1.0 B.1.1), so the holder opens the body
            // to expand the credential's own types: VerifiableCredential becomes its VCDM IRI, and EmployeeCredential,
            // which the VCDM 1.1 context does not define, stays as written.
            val vc =
                """{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],""" +
                    """"issuer":"https://issuer.example","credentialSubject":{"id":"https://holder.example/id"}}"""
            val header = """{"alg":"ES256","typ":"JWT"}""".encodeToByteArray().encodeToBase64Url()
            val payload = """{"vc":$vc}""".encodeToByteArray().encodeToBase64Url()
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "employee-record",
                        format = CredentialFormat.JWT_VC_JSON,
                        typeRefs =
                            setOf(
                                credentialTypeRef(CredentialFormat.JWT_VC_JSON, CredentialTypeRefKind.W3C_VC_TYPE, "VerifiableCredential"),
                                credentialTypeRef(CredentialFormat.JWT_VC_JSON, CredentialTypeRefKind.W3C_VC_TYPE, "EmployeeCredential"),
                            ),
                        raw = "$header.$payload.signature",
                    ),
                )
            val resolver = WalletStoreOid4vpCredentialResolver(store)
            val expanded =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "employee",
                        format = "jwt_vc_json",
                        meta = w3cVcMeta(listOf("https://www.w3.org/2018/credentials#VerifiableCredential", "EmployeeCredential")),
                    ),
                )
            val compact =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "employee",
                        format = "jwt_vc_json",
                        meta = w3cVcMeta(listOf("VerifiableCredential", "EmployeeCredential")),
                    ),
                )

            assertEquals(mapOf("employee" to listOf("employee-record")), resolver.candidateCredentialIds(walletContext(), expanded))
            assertEquals(listOf("employee-record"), store.credentialReads)
            assertEquals(mapOf("employee" to emptyList()), resolver.candidateCredentialIds(walletContext(), compact))
        }

    /**
     * Type expansion opens the credential inside the holder's own wallet, which is not a disclosure: matching a W3C
     * query with `type_values` and a claim sends nothing anywhere. Every `@context` comes from the bundled loader, so
     * the network-facing loader behind it is never asked, and no context IRI the loader sees carries a claim value.
     */
    @Test
    fun walletStoreCandidateMatchingSendsNoClaimValueAndFetchesNothing() =
        runTest {
            val claimValue = "claim-value-7f3a9c"
            val vc =
                """{"@context":["https://www.w3.org/ns/credentials/v2","https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"],""" +
                    """"type":["VerifiableCredential","OpenBadgeCredential"],"issuer":"https://issuer.example",""" +
                    """"credentialSubject":{"id":"https://holder.example/id","name":"$claimValue","contact":[{"email":"synthetic@example.test"}]}}"""
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "badge-record",
                        format = CredentialFormat.VC,
                        typeRefs =
                            setOf(
                                credentialTypeRef(CredentialFormat.VC, CredentialTypeRefKind.W3C_VC_TYPE, "VerifiableCredential"),
                                credentialTypeRef(CredentialFormat.VC, CredentialTypeRefKind.W3C_VC_TYPE, "OpenBadgeCredential"),
                            ),
                        raw = vc,
                    ),
                )
            val network = mutableListOf<String>()
            val outbound = LinkedDataDocumentLoader { iri ->
                network += iri
                Err(JsonLdError.LoadingDocumentFailed(iri, "network access is not allowed in this test"))
            }
            val requested = mutableListOf<String>()
            val bundled = BuiltInContextLinkedDataDocumentLoader(DefaultBuiltInContextRegistry(), next = outbound)
            val recordingLoader = LinkedDataDocumentLoader { iri ->
                requested += iri
                bundled.loadDocument(iri)
            }
            val claimResolvers: Set<com.sphereon.credential.claims.mapper.api.resolver.CredentialClaimResolver> = setOf(W3cVcClaimResolver())
            val resolver =
                WalletStoreOid4vpCredentialResolver(
                    credentialStore = store,
                    credentialClaimValuesResolver =
                        WalletCredentialClaimValuesResolver(
                            claimsMappingService = ClaimsMappingServiceImpl(claimResolvers),
                            credentialClaimResolvers = claimResolvers,
                        ),
                    w3cTypeContextLoader = recordingLoader,
                )
            val query =
                DcqlCredentialQuery(
                    id = "badge",
                    format = "vc",
                    meta =
                        w3cVcMeta(
                            listOf(
                                "https://www.w3.org/2018/credentials#VerifiableCredential",
                                "https://purl.imsglobal.org/spec/vc/ob/vocab.html#OpenBadgeCredential",
                            ),
                        ),
                    claims = listOf(
                        DcqlClaimQuery(path = claimsPathPointer("credentialSubject", "name")),
                        DcqlClaimQuery(path = ClaimsPathPointer(listOf(JsonPrimitive("credentialSubject"), JsonPrimitive("contact"), JsonPrimitive(0), JsonPrimitive("email")))),
                    ),
                )

            val candidates = resolver.candidateCredentialIds(walletContext(), resolvedRequest(query))

            assertEquals(mapOf("badge" to listOf("badge-record")), candidates)
            for (index in listOf(JsonNull, JsonPrimitive(1), JsonPrimitive("0"))) {
                val path = ClaimsPathPointer(listOf(JsonPrimitive("credentialSubject"), JsonPrimitive("contact"), index, JsonPrimitive("email")))
                val candidateIds = resolver.candidateCredentialIds(
                    walletContext(),
                    resolvedRequest(query.copy(claims = listOf(DcqlClaimQuery(path = path)))),
                )
                assertEquals(mapOf("badge" to if (index == JsonNull) listOf("badge-record") else emptyList()), candidateIds)
            }
            assertEquals(emptyList(), network, "every context must come from the bundled loader")
            assertTrue(requested.isNotEmpty(), "the holder expands the credential's types through its contexts")
            assertTrue(requested.none { claimValue in it }, "no context request may carry a claim value: $requested")
        }

    @Test
    fun walletStoreSelectedResolverOpensOnlySelectedCredentialRecords() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                        raw = "raw-pid",
                    ),
                    walletCredentialRecord(
                        id = "other-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                        raw = "raw-other",
                    ),
                )
            val resolver = WalletStoreOid4vpCredentialResolver(store)

            val selected =
                resolver.resolveSelectedCredentials(
                    context = walletContext(),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                    resolvedRequest = resolvedRequest(DcqlCredentialQuery(id = "identity", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"))),
                    selectedCredentialIdsByRequirement = mapOf("identity" to listOf("pid-record")),
                )

            assertEquals(listOf("pid-record"), store.credentialReads)
            assertEquals("identity", selected.single().credentialQueryId)
            assertEquals("pid-record-instance", selected.single().credentialId)
            assertEquals(JsonPrimitive("raw-pid"), selected.single().presentation)
            assertEquals("holder-pid-record", selected.single().holderKeyRef)
        }

    @Test
    fun walletStoreSelectedResolverRefusesACredentialTheSessionNeverPreviewed() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                        raw = "raw-pid",
                    ),
                )
            val previewedOther =
                WalletCredentialRequirement(
                    id = "identity",
                    candidateCredentialIds = listOf("pid-record", "other-record"),
                    candidateDisclosures = listOf(WalletCandidateDisclosure(credentialId = "other-record")),
                )

            kotlin.test.assertFailsWith<Oid4vpDisclosurePreviewMismatchException> {
                WalletStoreOid4vpCredentialResolver(store).resolveSelectedCredentials(
                    context = walletContext(),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(listOf(previewedOther), satisfiable = true)),
                    resolvedRequest = resolvedRequest(DcqlCredentialQuery(id = "identity", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:identity"))),
                    selectedCredentialIdsByRequirement = mapOf("identity" to listOf("pid-record")),
                )
            }
        }

    @Test
    fun walletStoreSelectedResolverCarriesExplicitHolderIdentityForVcdmCredential() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "employee-record",
                        format = CredentialFormat.JWT_VC_JSON,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.JWT_VC_JSON, CredentialTypeRefKind.W3C_VC_TYPE, "EmployeeCredential")),
                        holderKid = "https://holder.example/jwks#key-1",
                    ),
                )
            val resolver =
                WalletStoreOid4vpCredentialResolver(
                    credentialStore = store,
                    holderIdentityResolver =
                        WalletHolderIdentityResolver { walletUnitId, holderKeyRef ->
                            assertEquals("wallet", walletUnitId)
                            assertEquals("holder-employee-record", holderKeyRef.alias)
                            "did:example:wallet-holder"
                        },
                    holderVerificationMethodResolver =
                        WalletHolderVerificationMethodResolver { _, _ ->
                            WalletHolderVerificationMethod(
                                value = "https://holder.example/jwks#key-1",
                                controller = "did:example:wallet-holder",
                                kind = WalletHolderIdentifierKind.JWKS_KID,
                                signingAlgorithm = SignatureAlgorithm.ED25519,
                            )
                        },
                )

            val selected =
                resolver.resolveSelectedCredentials(
                    context = walletContext(),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                    resolvedRequest = resolvedRequest(DcqlCredentialQuery(id = "employee", format = "jwt_vc_json", meta = w3cVcMeta(listOf("EmployeeCredential")))),
                    selectedCredentialIdsByRequirement = mapOf("employee" to listOf("employee-record")),
                )

            assertEquals("did:example:wallet-holder", selected.single().holderId)
            assertEquals(SignatureAlgorithm.ED25519, selected.single().holderSigningAlgorithm)
        }

    @Test
    fun walletStoreResolverOffersAndSelectsAVcCoseCredentialForAVcCoseQuery() =
        runTest {
            val verificationMethod = "did:example:wallet-holder#key-1"
            val document =
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],""" +
                    """"issuer":"https://issuer.example","credentialSubject":{"id":"did:example:wallet-holder","name":"Alice"}}"""
            val raw = vcCoseWireValue(document)
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "employee-cose-record",
                        format = CredentialFormat.VC_COSE,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.VC_COSE, CredentialTypeRefKind.W3C_VC_TYPE, "EmployeeCredential")),
                        raw = raw,
                        holderKid = verificationMethod,
                    ),
                    walletCredentialRecord(
                        id = "employee-jwt-record",
                        format = CredentialFormat.VC_JWT,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.VC_JWT, CredentialTypeRefKind.W3C_VC_TYPE, "EmployeeCredential")),
                        holderKid = verificationMethod,
                    ),
                )
            val claimResolvers: Set<com.sphereon.credential.claims.mapper.api.resolver.CredentialClaimResolver> = setOf(W3cVcClaimResolver())
            val resolver =
                WalletStoreOid4vpCredentialResolver(
                    credentialStore = store,
                    holderIdentityResolver = WalletHolderIdentityResolver { _, _ -> "did:example:wallet-holder" },
                    holderVerificationMethodResolver =
                        WalletHolderVerificationMethodResolver { _, _ ->
                            WalletHolderVerificationMethod(
                                value = verificationMethod,
                                controller = "did:example:wallet-holder",
                                kind = WalletHolderIdentifierKind.DID_VERIFICATION_METHOD,
                                signingAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                            )
                        },
                    credentialClaimValuesResolver =
                        WalletCredentialClaimValuesResolver(
                            claimsMappingService = ClaimsMappingServiceImpl(claimResolvers),
                            credentialClaimResolvers = claimResolvers,
                        ),
                )
            val query =
                DcqlCredentialQuery(
                    id = "employee",
                    format = "vc+cose",
                    meta = w3cVcMeta(listOf("https://www.w3.org/2018/credentials#VerifiableCredential")),
                    claims = listOf(DcqlClaimQuery(path = claimsPathPointer("credentialSubject", "name"))),
                )

            assertEquals(mapOf("employee" to listOf("employee-cose-record")), resolver.candidateCredentialIds(walletContext(), resolvedRequest(query)))
            val missingClaim = query.copy(claims = listOf(DcqlClaimQuery(path = claimsPathPointer("credentialSubject", "degree"))))
            assertEquals(mapOf("employee" to emptyList()), resolver.candidateCredentialIds(walletContext(), resolvedRequest(missingClaim)))

            val selected =
                resolver.resolveSelectedCredentials(
                    context = walletContext(),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                    resolvedRequest = resolvedRequest(query),
                    selectedCredentialIdsByRequirement = mapOf("employee" to listOf("employee-cose-record")),
                ).single()

            assertEquals(CredentialFormat.VC_COSE, selected.credentialFormat)
            assertEquals(JsonPrimitive(raw), selected.presentation, "the stored COSE_Sign1 wire value is handed to the holder unchanged")
            assertEquals("did:example:wallet-holder", selected.holderId)
            assertEquals(verificationMethod, selected.holderVerificationMethod)
            assertEquals(SignatureAlgorithm.ECDSA_SHA256, selected.holderSigningAlgorithm)
            assertEquals(
                com.sphereon.openid.oid4vp.holder.HolderJwtVpSigningIdentifier.DidVerificationMethod(verificationMethod),
                selected.holderJwtVpSigningIdentifier,
            )
        }

    private fun vcCoseWireValue(document: String): String {
        val cose =
            com.sphereon.crypto.core.cose.CoseSign1<Any>(
                protectedHeader =
                    com.sphereon.crypto.core.cose.CoseHeaderCbor(
                        alg = com.sphereon.crypto.core.cose.CoseAlgorithm.ES256,
                        contentType = com.sphereon.cbor.CborString(com.sphereon.openid.oid4vc.common.vcdm.VcCose.CONTENT_TYPE),
                        kid = com.sphereon.cbor.CborByteString("https://issuer.example#key-1".encodeToByteArray()),
                        typ = com.sphereon.cbor.CborString(com.sphereon.openid.oid4vc.common.vcdm.VcCose.MEDIA_TYPE),
                    ),
                unprotectedHeader = null,
                payload = com.sphereon.cbor.CborByteString(document.encodeToByteArray()),
                signature = com.sphereon.cbor.CborByteString(ByteArray(64) { 3 }),
            )
        val bytes = com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl().encode(cose)
        assertTrue(bytes.isOk)
        return com.sphereon.openid.oid4vc.common.vcdm.VcCose.wireValue(bytes.value)
    }

    @Test
    fun walletStoreSelectedResolverChoosesDataIntegritySuiteFromExactKeyAlgorithmAndVerifierMetadata() =
        runTest {
            val verificationMethod = "https://holder.example/jwks#p256"
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "employee-ldp-record",
                        format = CredentialFormat.VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.VC, CredentialTypeRefKind.W3C_VC_TYPE, "EmployeeCredential")),
                        raw = """{"@context":"https://www.w3.org/ns/credentials/v2","type":["VerifiableCredential","EmployeeCredential"],"issuer":"https://issuer.example","credentialSubject":{"id":"https://holder.example/id"}}""",
                        holderKid = verificationMethod,
                    ),
                )
            val resolver =
                WalletStoreOid4vpCredentialResolver(
                    credentialStore = store,
                    holderIdentityResolver = WalletHolderIdentityResolver { _, _ -> "https://holder.example/id" },
                    holderVerificationMethodResolver =
                        WalletHolderVerificationMethodResolver { _, _ ->
                            WalletHolderVerificationMethod(
                                value = verificationMethod,
                                controller = "https://holder.example/id",
                                kind = WalletHolderIdentifierKind.JWKS_KID,
                                signingAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                            )
                        },
                )
            val request =
                resolvedRequest(DcqlCredentialQuery(id = "employee", format = "vc", meta = w3cVcMeta(listOf("EmployeeCredential"))))
                    .copy(
                        clientMetadata =
                            ClientMetadata(
                                vpFormatsSupported =
                                    mapOf(
                                        "vc" to
                                            VpFormatInfo(
                                                proofTypeValues = listOf("DataIntegrityProof"),
                                                cryptosuiteValues = listOf("eddsa-rdfc-2022", "ecdsa-rdfc-2019"),
                                            ),
                                    ),
                            ),
                    )

            val selected =
                resolver.resolveSelectedCredentials(
                    context = walletContext(),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                    resolvedRequest = request,
                    selectedCredentialIdsByRequirement = mapOf("employee" to listOf("employee-ldp-record")),
                ).single()

            assertEquals("ecdsa-rdfc-2019", selected.dataIntegrityCryptosuite)
            assertEquals(SignatureAlgorithm.ECDSA_SHA256, selected.holderSigningAlgorithm)
            assertEquals(verificationMethod, selected.holderVerificationMethod)
        }

    @Test
    fun walletStoreSelectedResolverFailsClosedWhenVcdmHolderIdentityIsAbsent() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "employee-record",
                        format = CredentialFormat.JWT_VC_JSON_LD,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.JWT_VC_JSON_LD, CredentialTypeRefKind.W3C_VC_TYPE, "EmployeeCredential")),
                        holderKid = "https://holder.example/jwks#key-1",
                    ),
                )

            val failure =
                assertFailsWith<IllegalStateException> {
                    WalletStoreOid4vpCredentialResolver(
                        credentialStore = store,
                        holderVerificationMethodResolver =
                            WalletHolderVerificationMethodResolver { _, _ ->
                                WalletHolderVerificationMethod(
                                    value = "https://holder.example/jwks#key-1",
                                    controller = "https://holder.example/id",
                                    kind = WalletHolderIdentifierKind.JWKS_KID,
                                    signingAlgorithm = SignatureAlgorithm.ED25519,
                                )
                            },
                    ).resolveSelectedCredentials(
                        context = walletContext(),
                        state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                        resolvedRequest = resolvedRequest(DcqlCredentialQuery(id = "employee", format = "jwt_vc_json-ld", meta = w3cVcMeta(listOf("EmployeeCredential")))),
                        selectedCredentialIdsByRequirement = mapOf("employee" to listOf("employee-record")),
                    )
                }

            assertTrue(failure.message.orEmpty().contains("holder identifier is missing"))
        }

    @Test
    fun walletStoreCandidateResolverExcludesSuspendedRecordsBeforeOpeningCredentialBodies() =
        runTest {
            // A SUSPENDED-lifecycle record sharing the same credentialTypeRef as an ACTIVE one
            // must never surface as a candidate, and its body must never be opened (getCredential)
            // while resolving the selection.
            val inactiveRecord =
                walletCredentialRecord(
                    id = "doc-inactive",
                    format = CredentialFormat.SD_JWT_VC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    lifecycleState = CredentialLifecycleState.SUSPENDED,
                )
            val activeRecord =
                walletCredentialRecord(
                    id = "doc-active",
                    format = CredentialFormat.SD_JWT_VC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                )
            val store = RecordingWalletCredentialStore(inactiveRecord, activeRecord)
            val resolver = WalletStoreOid4vpCredentialResolver(store)
            val resolved =
                resolvedRequest(
                    DcqlCredentialQuery(
                        id = "identity",
                        format = "dc+sd-jwt",
                        meta =
                            buildJsonObject {
                                put("vct_values", JsonArray(listOf(JsonPrimitive("https://example.com/pid"))))
                            },
                    ),
                )

            val candidates = resolver.candidateCredentialIds(context = walletContext(), resolvedRequest = resolved)
            assertEquals(mapOf("identity" to listOf("doc-active")), candidates, "the SUSPENDED record must not be a candidate")
            assertEquals(emptyList(), store.credentialReads, "candidate resolution must not open credential bodies")

            val selected =
                resolver.resolveSelectedCredentials(
                    context = walletContext(),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                    resolvedRequest = resolved,
                    selectedCredentialIdsByRequirement = candidates,
                )
            assertEquals(listOf("doc-active"), store.credentialReads, "only the active record's body should be opened")
            assertEquals(JsonPrimitive("raw-doc-active"), selected.single().presentation)
        }

    @Test
    fun walletStoreBackedAdapterPreviewsMetadataMatchedCandidates() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                        raw = sdJwtCredential(buildJsonObject {
                            put("vct", JsonPrimitive("https://example.com/pid"))
                            put("given_name", JsonPrimitive("Test"))
                        }),
                    ),
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter.walletStoreBacked(
                    sdJwtHolderBindingProvider = preparedOnlyHolderBindingProvider,
                    holder =
                        RecordingOid4vpHolderService(
                            resolvedRequest =
                                resolvedRequest(
                                    DcqlCredentialQuery(
                                        id = "identity",
                                        format = "dc+sd-jwt",
                                        meta =
                                            buildJsonObject {
                                                put("vct_values", JsonArray(listOf(JsonPrimitive("https://example.com/pid"))))
                                            },
                                    ),
                                ),
                        ),
                    credentialStore = store,
                )

            val session =
                adapter.start(
                    context = walletContext(),
                    entryPoint = WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"),
                )

            assertEquals(WalletInteractionStatus.CredentialSelection, session.state.status)
            val requirement = assertNotNull(session.state.credentialSelection).requirements.single()
            assertEquals(listOf("pid-record"), requirement.candidateCredentialIds)
            val disclosure = requirement.candidateDisclosures.single()
            assertEquals("pid-record", disclosure.credentialId)
            assertTrue(disclosure.satisfiesFully)
            assertEquals(listOf(claimsPathPointer("given_name").components), disclosure.disclosedClaims.map { it.path })
            assertEquals(listOf("pid-record"), store.credentialReads)
        }

    @Test
    fun walletStoreBackedAdapterLeavesACandidateWithoutAPreviewWhenItCannotBeOpened() =
        runTest {
            val pid = { id: String ->
                walletCredentialRecord(
                    id = id,
                    format = CredentialFormat.SD_JWT_VC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    raw = sdJwtCredential(buildJsonObject {
                        put("vct", JsonPrimitive("https://example.com/pid"))
                        put("given_name", JsonPrimitive("Test"))
                    }),
                )
            }
            val store = RecordingWalletCredentialStore(pid("pid-ok"), pid("pid-broken")).apply { failEnvelopeReads += "pid-broken" }
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter.walletStoreBacked(
                    sdJwtHolderBindingProvider = preparedOnlyHolderBindingProvider,
                    holder =
                        RecordingOid4vpHolderService(
                            resolvedRequest =
                                resolvedRequest(
                                    DcqlCredentialQuery(
                                        id = "identity",
                                        format = "dc+sd-jwt",
                                        meta =
                                            buildJsonObject {
                                                put("vct_values", JsonArray(listOf(JsonPrimitive("https://example.com/pid"))))
                                            },
                                    ),
                                ),
                        ),
                    credentialStore = store,
                )

            val session =
                adapter.start(
                    context = walletContext(),
                    entryPoint = WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"),
                )

            assertEquals(WalletInteractionStatus.CredentialSelection, session.state.status)
            val disclosures = assertNotNull(session.state.credentialSelection).requirements.single().candidateDisclosures.associateBy { it.credentialId }
            assertTrue(assertNotNull(disclosures["pid-ok"]).satisfiesFully)
            val broken = assertNotNull(disclosures["pid-broken"])
            assertFalse(broken.satisfiesFully)
            assertTrue(broken.disclosedClaims.isEmpty())
        }

    @Test
    fun walletStoreBackedAdapterAddsSelectedHolderKeyAndWalletUnitMetadataToSecurityRequest() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                        raw = sdJwtCredential(buildJsonObject { put("vct", JsonPrimitive("https://example.com/pid")) }),
                    ),
                )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter.walletStoreBacked(
                    sdJwtHolderBindingProvider = preparedOnlyHolderBindingProvider,
                    holder =
                        RecordingOid4vpHolderService(
                            resolvedRequest =
                                resolvedRequest(
                                    DcqlCredentialQuery(
                                        id = "identity",
                                        format = "dc+sd-jwt",
                                        meta =
                                            buildJsonObject {
                                                put("vct_values", JsonArray(listOf(JsonPrimitive("https://example.com/pid"))))
                                            },
                                    ),
                                ),
                        ),
                    credentialStore = store,
                )
            val privateStore = RecordingPrivateSessionStore()
            val protocolExecutor = RecordingProtocolExecutor(ProtocolExecutionOwner.WALLET_APP)
            val securityGate = RecordingSecurityGate()
            val context =
                walletContext(
                    privateSessionStore = privateStore,
                    protocolExecutor = protocolExecutor,
                    securityGate = securityGate,
                    attributes =
                        mapOf(
                            Oid4vpPresentationSecurityAttributes.WALLET_UNIT_ID to "unit-1",
                            Oid4vpPresentationSecurityAttributes.WALLET_ACCOUNT_ID to "account-1",
                            Oid4vpPresentationSecurityAttributes.ACTIVATION_DECISION_ID to "activation-1",
                            Oid4vpPresentationSecurityAttributes.OPERATION_TYPE to "wallet.sign",
                            Oid4vpPresentationSecurityAttributes.OPERATION_HASH to "hash-1",
                            Oid4vpPresentationSecurityAttributes.NONCE to "nonce-1",
                        ),
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next =
                adapter.handle(
                    context,
                    session.state,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("pid-record"))),
                    ),
                )

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals("holder-pid-record", protocolExecutor.lastRequest?.keyRef)
            assertEquals("unit-1", protocolExecutor.lastRequest?.walletUnitId)
            assertEquals("account-1", protocolExecutor.lastRequest?.walletAccountId)
            assertEquals("activation-1", protocolExecutor.lastRequest?.activationDecisionId)
            assertEquals("wallet.sign", protocolExecutor.lastRequest?.operationType)
            assertEquals("hash-1", protocolExecutor.lastRequest?.operationHash)
            assertEquals("nonce-1", protocolExecutor.lastRequest?.nonce)
            assertEquals("holder-pid-record", securityGate.lastRequest?.keyRef)
            assertEquals("unit-1", securityGate.lastRequest?.walletUnitId)
            assertEquals("account-1", securityGate.lastRequest?.walletAccountId)
            assertEquals("activation-1", securityGate.lastRequest?.activationDecisionId)
            assertEquals("wallet.sign", securityGate.lastRequest?.operationType)
            assertEquals("hash-1", securityGate.lastRequest?.operationHash)
            assertEquals("nonce-1", securityGate.lastRequest?.nonce)
        }

    @Test
    fun presentationRefusesAsTerminalWhenTheSelectedCredentialWasNeverPreviewed() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    ),
                )
            val privateStore = RecordingPrivateSessionStore()
            val context = walletContext(privateSessionStore = privateStore)
            privateStore.put(
                context.sessionId,
                WalletInteractionPrivateSessionData(
                    namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    values =
                        mapOf(
                            "entry_point.raw" to "openid4vp://?client_id=verifier&response_type=vp_token",
                            "selected_credential_ids_by_requirement" to
                                Oid4vpWalletInteractionProtocolAdapter.json.encodeToString(mapOf("identity" to listOf("pid-record"))),
                        ),
                ),
            )
            val holder = RecordingOid4vpHolderService()
            val executor = Oid4vpHolderPresentationExecutor(holder, WalletStoreOid4vpCredentialResolver(store), preparedOnlyHolderBindingProvider)
            val previewedOther =
                WalletCredentialRequirement(
                    id = "identity",
                    candidateCredentialIds = listOf("pid-record", "other-record"),
                    candidateDisclosures = listOf(WalletCandidateDisclosure(credentialId = "other-record")),
                )
            val state = credentialSelectionState(WalletCredentialSelectionRequest(listOf(previewedOther), satisfiable = true))

            val preparation = executor.preparePresentation(context, state)
            assertTrue(preparation is Oid4vpPresentationPreparation.Failed)
            assertEquals(WalletInteractionFailureCodes.OID4VP_DISCLOSURE_PREVIEW_MISMATCH, preparation.code)
            assertEquals(false, preparation.retryable)

            val submission = executor.submitPresentation(context, state)
            assertTrue(submission is Oid4vpPresentationExecutionResult.Failed)
            assertEquals(WalletInteractionFailureCodes.OID4VP_DISCLOSURE_PREVIEW_MISMATCH, submission.code)
            assertEquals(false, submission.retryable)
            assertEquals(0, holder.submitCalls)
        }

    @Test
    fun presentationPreparesOnAnOrdinaryReadAndRefusesWhenFinalVerificationFails() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    ),
                ).apply { failVerifiedReads = true }
            val privateStore = RecordingPrivateSessionStore()
            val context = walletContext(privateSessionStore = privateStore)
            privateStore.put(
                context.sessionId,
                WalletInteractionPrivateSessionData(
                    namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    values =
                        mapOf(
                            "entry_point.raw" to "openid4vp://?client_id=verifier&response_type=vp_token",
                            "selected_credential_ids_by_requirement" to
                                Oid4vpWalletInteractionProtocolAdapter.json.encodeToString(mapOf("identity" to listOf("pid-record"))),
                        ),
                ),
            )
            val holder = RecordingOid4vpHolderService()
            val executor = Oid4vpHolderPresentationExecutor(holder, WalletStoreOid4vpCredentialResolver(store), preparedOnlyHolderBindingProvider)
            val state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true))

            assertTrue(executor.preparePresentation(context, state) is Oid4vpPresentationPreparation.Ready)
            assertEquals(listOf("pid-record"), store.credentialReads)
            assertTrue(store.verifiedReads.isEmpty())
            assertEquals(0, holder.submitCalls)

            val submission = executor.submitPresentation(context, state)
            assertTrue(submission is Oid4vpPresentationExecutionResult.Failed)
            assertEquals(WalletInteractionFailureCodes.OID4VP_CREDENTIAL_RESOLUTION_FAILED, submission.code)
            assertEquals(listOf<Pair<String, String?>>("pid-record" to "pid-record-instance"), store.verifiedReads)
            assertEquals(0, holder.submitCalls)
        }

    @Test
    fun shouldAccountForRefusedAndAmbiguousSubmissionsOnlyOnce() = runTest {
        verifySubmission(RecordingOid4vpHolderService(SubmissionResult.Error("invalid_request", protocolRefusal = true)), PresentationDelivery.REFUSED)
        verifySubmission(RecordingOid4vpHolderService(SubmissionResult.Error("http_error_502")), PresentationDelivery.UNCONFIRMED)
        verifySubmission(RecordingOid4vpHolderService(submitError = IdkError.fromString(message = "lost reply", code = "SUBMISSION_FAILED")), PresentationDelivery.UNCONFIRMED)
        verifySubmission(RecordingOid4vpHolderService(submitError = IdkError.fromString(message = "preflight", code = "OID4VP_NOT_SENT")), PresentationDelivery.NOT_SENT)
        val preparationError = HolderDeliveryErrorCodes.notSent(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "JARM failed"))
        verifySubmission(RecordingOid4vpHolderService(submitError = preparationError), PresentationDelivery.NOT_SENT)
        verifySubmission(RecordingOid4vpHolderService(), PresentationDelivery.DELIVERED, failBinding = true)
    }

    private suspend fun verifySubmission(
        holder: RecordingOid4vpHolderService,
        expected: PresentationDelivery,
        failBinding: Boolean = false,
    ) {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    ),
                )
            val privateStore = RecordingPrivateSessionStore()
            privateStore.put(
                WalletInteractionSessionId("s1"),
                WalletInteractionPrivateSessionData(
                    namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    values =
                        mapOf(
                            "entry_point.raw" to "openid4vp://?client_id=verifier&response_type=vp_token",
                            "selected_credential_ids_by_requirement" to
                                Oid4vpWalletInteractionProtocolAdapter.json.encodeToString(mapOf("identity" to listOf("pid-record"))),
                        ),
                ),
            )
            store.failBinding = failBinding
            val executor =
                Oid4vpHolderPresentationExecutor(
                    holder = holder,
                    selectedCredentialResolver = WalletStoreOid4vpCredentialResolver(store),
                    sdJwtHolderBindingProvider = preparedOnlyHolderBindingProvider,
                )
            val result = executor.submitPresentation(
                context = walletContext(privateSessionStore = privateStore),
                state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
            )
            assertTrue(result is Oid4vpPresentationExecutionResult.Failed)
            assertEquals(expected, result.submission?.delivery)
            assertEquals(1, holder.submitCalls)
            val bindings = store.records.getValue("pid-record").instances.single().bindingRefs
            assertEquals(if (expected == PresentationDelivery.NOT_SENT || failBinding) 0 else 1, bindings.size)
    }

    @Test
    fun holderPresentationExecutorPropagatesProviderErrorDetailsOnSubmissionFailure() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    ),
                )
            val privateStore = RecordingPrivateSessionStore()
            privateStore.put(
                WalletInteractionSessionId("s1"),
                WalletInteractionPrivateSessionData(
                    namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    values =
                        mapOf(
                            "entry_point.raw" to "openid4vp://?client_id=verifier&response_type=vp_token",
                            "selected_credential_ids_by_requirement" to
                                Oid4vpWalletInteractionProtocolAdapter.json.encodeToString(mapOf("identity" to listOf("pid-record"))),
                        ),
                ),
            )
            val executor =
                Oid4vpHolderPresentationExecutor(
                    holder =
                        RecordingOid4vpHolderService(
                            submitError = IdkError.ILLEGAL_ARGUMENT_ERROR(message = "jarmOptions is required for direct_post.jwt response mode"),
                        ),
                    selectedCredentialResolver = WalletStoreOid4vpCredentialResolver(store),
                    sdJwtHolderBindingProvider = preparedOnlyHolderBindingProvider,
                )

            val result =
                executor.submitPresentation(
                    context = walletContext(privateSessionStore = privateStore),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                )

            assertTrue(result is Oid4vpPresentationExecutionResult.Failed)
            assertEquals("oid4vp.response_submission_failed", result.code)
            assertEquals("ILLEGAL_ARGUMENT_ERROR", result.arguments["providerErrorCode"])
            assertEquals("jarmOptions is required for direct_post.jwt response mode", result.arguments["providerErrorMessage"])
        }

    @Test
    fun defaultJarmOptionsProviderIssuesWalletUnitIssuer() =
        runTest {
            val options =
                Oid4vpJarmOptionsProvider.walletUnitIssuer.jarmOptions(
                    context = walletContext(),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                    resolvedRequest = resolvedRequest(),
                )

            assertEquals(JarmOptions(issuer = "wallet"), options)
        }

    @Test
    fun walletStoreResolverRecordsBindingAfterSuccessfulVerifierSubmission() =
        runTest {
            val store =
                RecordingWalletCredentialStore(
                    walletCredentialRecord(
                        id = "pid-record",
                        format = CredentialFormat.SD_JWT_VC,
                        typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                    ),
                )
            val privateStore = RecordingPrivateSessionStore()
            privateStore.put(
                WalletInteractionSessionId("s1"),
                WalletInteractionPrivateSessionData(
                    namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    values =
                        mapOf(
                            "entry_point.raw" to "openid4vp://?client_id=verifier&response_type=vp_token",
                            "selected_credential_ids_by_requirement" to
                                Oid4vpWalletInteractionProtocolAdapter.json.encodeToString(mapOf("identity" to listOf("pid-record"))),
                        ),
                ),
            )
            val executor =
                Oid4vpHolderPresentationExecutor(
                    holder = RecordingOid4vpHolderService(),
                    selectedCredentialResolver = WalletStoreOid4vpCredentialResolver(store),
                    sdJwtHolderBindingProvider = preparedOnlyHolderBindingProvider,
                )

            val result =
                executor.submitPresentation(
                    context = walletContext(privateSessionStore = privateStore),
                    state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                )

            assertTrue(result is Oid4vpPresentationExecutionResult.Submitted)
            val binding =
                store.records
                    .getValue("pid-record")
                    .instances
                    .single()
                    .bindingRefs
                    .single()
            assertEquals("verifier", binding.verifierRef.value)
            assertEquals("identity", binding.presentationId)
        }

    @Test
    fun walletStoreResolverDoesNotUpdateRecordsOutsideRequirementSelection() =
        runTest {
            val selectedRecord =
                walletCredentialRecord(
                    id = "selected-record",
                    format = CredentialFormat.SD_JWT_VC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/pid")),
                )
            val otherRecord =
                walletCredentialRecord(
                    id = "other-record",
                    format = CredentialFormat.SD_JWT_VC,
                    typeRefs = setOf(credentialTypeRef(CredentialFormat.SD_JWT_VC, CredentialTypeRefKind.SD_JWT_VCT, "https://example.com/other")),
                )
            val store = RecordingWalletCredentialStore(selectedRecord, otherRecord)
            val resolver = WalletStoreOid4vpCredentialResolver(store)

            resolver.recordPresentationSubmitted(
                context = walletContext(),
                state = credentialSelectionState(WalletCredentialSelectionRequest(emptyList(), satisfiable = true)),
                resolvedRequest = resolvedRequest(),
                selectedCredentialIdsByRequirement = mapOf("identity" to listOf("other-record")),
                selectedCredentials =
                    listOf(
                        SelectedCredential(
                            credentialQueryId = "identity",
                            credentialId = selectedRecord.instances.single().id,
                            presentation = JsonPrimitive("presentation"),
                            credentialFormat = CredentialFormat.SD_JWT_VC,
                        ),
                    ),
            )

            assertTrue(store.putRecords.isEmpty())
            assertTrue(store.records.values.all { record -> record.instances.all { it.bindingRefs.isEmpty() } })
        }

    @Test
    fun blockedVerifierTrustFailsWithoutExposingProtocolRequest() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)
            val session =
                adapter.start(
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId("s1"),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        trustResolver =
                            object : WalletCounterpartyTrustResolver {
                                override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary =
                                    WalletCounterpartyTrustSummary(
                                        counterparty = input.counterparty,
                                        status = WalletTrustStatus.BLOCKED,
                                        policyAction = WalletTrustPolicyAction.BLOCK,
                                    )
                            },
                        trustPolicy = WalletTrustPolicy.warn,
                    ),
                    WalletEntryPoint.rawQr("openid4vp://?client_id=blocked&response_type=vp_token"),
                )

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals(true, session.state.terminal)
            assertEquals("oid4vp.verifier_blocked", session.state.error?.code)
        }

    @Test
    fun presentationSharingUsesConfiguredSecurityGate() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    securityGate =
                        object : WalletSecurityGate {
                            override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult =
                                WalletSecurityGateResult.ChallengeRequired(
                                    WalletSecurityChallenge(
                                        challengeId = request.operationId,
                                        kind = WalletSecurityChallengeKind.BIOMETRIC,
                                        reasonKey = "wallet.interaction.security.test",
                                    ),
                                )
                        },
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next = adapter.handle(context, session.state, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.SecurityUnlockRequired, next.status)
            assertEquals("wallet.interaction.security.test", next.securityChallenge?.reasonKey)
        }

    @Test
    fun optionalUnavailableCredentialSetDoesNotBlockRequiredSelection() = runTest {
        assertCredentialSetSelection(
            sets = listOf(set("required", true, listOf("identity")), set("optional", false, listOf("missing"))),
            selections = mapOf("identity" to listOf("cred-1")),
            expectedError = null,
        )
    }

    @Test
    fun requiredAlternativeCanOmitAnUnavailableQuery() = runTest {
        assertCredentialSetSelection(
            sets = listOf(set("required", true, listOf("missing"), listOf("identity"))),
            selections = mapOf("identity" to listOf("cred-1")),
            expectedError = null,
        )
    }

    @Test
    fun incompleteRequiredCompoundDoesNotReachSecurityGate() = runTest {
        assertCredentialSetSelection(
            sets = listOf(set("required", true, listOf("identity", "other"))),
            selections = mapOf("identity" to listOf("cred-1")),
            expectedError = "oid4vp.selection_missing_requirement",
        )
    }

    @Test
    fun partialOptionalSetCannotIntroduceAnExtraCredential() = runTest {
        assertCredentialSetSelection(
            sets = listOf(set("required", true, listOf("identity")), set("optional", false, listOf("other", "missing"))),
            selections = mapOf("identity" to listOf("cred-1"), "other" to listOf("cred-2")),
            expectedError = "oid4vp.selection_unsatisfiable",
        )
    }

    @Test
    fun overlappingOptionalSetDoesNotBlockRequiredSelection() = runTest {
        assertCredentialSetSelection(
            sets = listOf(set("required", true, listOf("identity")), set("optional", false, listOf("identity", "missing"))),
            selections = mapOf("identity" to listOf("cred-1")),
            expectedError = null,
        )
    }

    @Test
    fun emptyCandidateListDoesNotPermitAnInjectedRecord() = runTest {
        assertCredentialSetSelection(
            sets = listOf(set("required", true, listOf("missing"))),
            selections = mapOf("missing" to listOf("injected")),
            expectedError = "oid4vp.selection_credential_not_candidate",
        )
    }

    @Test
    fun unknownCredentialSetReferenceDoesNotReachSecurityGate() = runTest {
        assertCredentialSetSelection(
            sets = listOf(set("required", true, listOf("unknown"))),
            selections = mapOf("identity" to listOf("cred-1")),
            expectedError = "oid4vp.selection_unsatisfiable",
        )
    }

    private fun set(id: String, required: Boolean, vararg options: List<String>) = WalletCredentialSetRequirement(
        id = id,
        required = required,
        options = options.map { WalletCredentialSetOption(requirementIds = it, satisfiable = true) },
    )

    private suspend fun assertCredentialSetSelection(
        sets: List<WalletCredentialSetRequirement>,
        selections: Map<String, List<String>>,
        expectedError: String?,
    ) {
        val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)
        val gate = RecordingSecurityGate()
        val state = credentialSelectionState(WalletCredentialSelectionRequest(
            requirements = listOf(
                WalletCredentialRequirement(id = "identity", candidateCredentialIds = listOf("cred-1")),
                WalletCredentialRequirement(id = "other", candidateCredentialIds = listOf("cred-2")),
                WalletCredentialRequirement(id = "missing", candidateCredentialIds = emptyList()),
            ),
            satisfiable = true,
            credentialSets = sets,
        ))
        val next = adapter.handle(context(gate), state, WalletInteractionAction.selectCredentials(WalletCredentialSelection(selections)))
        assertEquals(if (expectedError == null) 1 else 0, gate.calls)
        if (expectedError != null) {
            assertEquals(WalletInteractionStatus.CredentialSelection, next.status)
            assertEquals(expectedError, next.error?.code)
        }
    }

    @Test
    fun unsatisfiedDcqlSelectionStaysInCredentialSelectionWithoutSecurityGate() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)
            val securityGate = RecordingSecurityGate()
            val context = context(securityGate)
            val state =
                credentialSelectionState(
                    request =
                        WalletCredentialSelectionRequest(
                            requirements =
                                listOf(
                                    WalletCredentialRequirement(
                                        id = "identity",
                                        candidateCredentialIds = emptyList(),
                                    ),
                                ),
                            satisfiable = false,
                        ),
                )

            val next =
                adapter.handle(
                    context,
                    state,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("cred-1"))),
                    ),
                )

            assertEquals(WalletInteractionStatus.CredentialSelection, next.status)
            assertEquals("oid4vp.selection_unsatisfiable", next.error?.code)
            assertEquals(WalletFailureDisposition.RESUMABLE, next.error?.disposition)
            assertEquals(0, securityGate.calls)
        }

    @Test
    fun invalidDcqlMultipleSelectionStaysInCredentialSelectionWithoutSecurityGate() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)
            val securityGate = RecordingSecurityGate()
            val context = context(securityGate)
            val state =
                credentialSelectionState(
                    request =
                        WalletCredentialSelectionRequest(
                            requirements =
                                listOf(
                                    WalletCredentialRequirement(
                                        id = "identity",
                                        multipleAllowed = false,
                                        candidateCredentialIds = listOf("cred-1", "cred-2"),
                                    ),
                                ),
                            satisfiable = true,
                        ),
                )

            val next =
                adapter.handle(
                    context,
                    state,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("cred-1", "cred-2"))),
                    ),
                )

            assertEquals(WalletInteractionStatus.CredentialSelection, next.status)
            assertEquals("oid4vp.selection_multiple_not_allowed", next.error?.code)
            assertEquals("identity", next.error?.arguments?.get("requirementId"))
            assertEquals(0, securityGate.calls)
        }

    @Test
    fun revealClaimValuesOnlyFlipsActiveUiRevealFlagWithoutPersistingValues() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)
            val state =
                WalletInteractionState(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    status = WalletInteractionStatus.DisclosureConsent,
                    flowKind = WalletInteractionFlowKind.CredentialPresent,
                    protocol = WalletProtocol.OID4VP,
                    adapterId = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    disclosure =
                        WalletDisclosureSummary(
                            requestedClaims =
                                listOf(
                                    WalletClaimDescriptor(path = listOf(JsonPrimitive("given_name")), valueAvailable = true),
                                    WalletClaimDescriptor(path = listOf(JsonPrimitive("family_name")), valueAvailable = true),
                                ),
                            claimValuesRevealed = false,
                        ),
                )

            val next = adapter.handle(context(RecordingSecurityGate()), state, WalletInteractionAction.revealClaimValues())
            val encoded = Json.encodeToString(next)

            assertEquals(true, next.disclosure?.claimValuesRevealed)
            assertEquals(
                listOf(JsonPrimitive("given_name")),
                next.disclosure
                    ?.requestedClaims
                    ?.first()
                    ?.path
            )
            assertFalse(encoded.contains("forbidden_claim_payload"))
        }

    @Test
    fun continueWithoutPresentationExecutorDoesNotPretendPresentationWasShared() =
        runTest {
            val adapter = Oid4vpWalletInteractionProtocolAdapter(Oid4vpPresentationExecutor.notConfigured)
            val securityGate = RecordingSecurityGate()
            val context = context(securityGate)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next = adapter.handle(context, session.state, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.Failed, next.status)
            assertEquals("oid4vp.execution_not_configured", next.error?.code)
            assertEquals(WalletFailureDisposition.TERMINAL, next.error?.disposition)
            assertFalse(next.terminal)
            assertEquals(1, securityGate.calls)
        }

    @Test
    fun presentationExecutorSubmittedResultCompletesAfterFinalApproval() =
        runTest {
            val executor = RecordingPresentationExecutor(Oid4vpPresentationExecutionResult.Submitted())
            val adapter = Oid4vpWalletInteractionProtocolAdapter(presentationExecutor = executor)
            val securityGate = RecordingSecurityGate()
            val context = context(securityGate)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next = adapter.handle(context, session.state, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(true, next.terminal)
            assertEquals("wallet.interaction.status.presentation_shared", next.message?.titleKey)
            assertEquals(1, executor.submitCalls)
        }

    @Test
    fun presentationSharingUsesProtocolExecutorDecisionBeforeSecurityGate() =
        runTest {
            val executor = RecordingPresentationExecutor(Oid4vpPresentationExecutionResult.Submitted())
            val adapter = Oid4vpWalletInteractionProtocolAdapter(presentationExecutor = executor)
            val securityGate = RecordingSecurityGate()
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    protocolExecutor =
                        StaticDecisionProtocolExecutor(
                            WalletProtocolExecutionDecision(
                                executionOwner = ProtocolExecutionOwner.WALLET_APP,
                                placement = WalletProtocolExecutionPlacement.WALLET_APP,
                                securityOperation = WalletSecurityOperation.LOCAL_HSM_UNLOCK,
                                requiredAssurance = WalletSecurityAssurance.HARDWARE_BACKED,
                                walletUnitId = "unit-1",
                                operationHash = "hash-1",
                            ),
                        ),
                    securityGate = securityGate,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next = adapter.handle(context, session.state, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(WalletSecurityOperation.LOCAL_HSM_UNLOCK, securityGate.lastRequest?.operation)
            assertEquals(WalletSecurityAssurance.HARDWARE_BACKED, securityGate.lastRequest?.requiredAssurance)
            assertEquals("unit-1", securityGate.lastRequest?.walletUnitId)
            assertEquals("hash-1", securityGate.lastRequest?.operationHash)
        }

    @Test
    fun approvingSecurityChallengeSubmitsPresentationWithoutLeakingGrant() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val executor = RecordingPresentationExecutor(Oid4vpPresentationExecutionResult.Submitted())
            val attendedAuthorization = RecordingAttendedAuthorizationRegistry()
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor = executor,
                    attendedAuthorizationRegistry = attendedAuthorization,
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val state =
                WalletInteractionState(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    status = WalletInteractionStatus.SecurityUnlockRequired,
                    flowKind = WalletInteractionFlowKind.CredentialPresent,
                    protocol = WalletProtocol.OID4VP,
                    adapterId = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    securityChallenge =
                        WalletSecurityChallenge(
                            "grant-secret",
                            WalletSecurityChallengeKind.PIN,
                            "wallet.interaction.security.pin",
                            arguments = mapOf("wallet_unit_id" to "wallet", "operation_binding" to "operation:s1-share"),
                        ),
                )

            val next =
                adapter.handle(
                    context,
                    state,
                    context.securityGrantAction(
                        WalletSecurityGrant(
                            grantId = "grant-secret",
                            assurance = WalletSecurityAssurance.USER_PRESENT,
                            expiresAtEpochSeconds = Long.MAX_VALUE,
                            evidence =
                                mapOf(
                                    "challenge_id" to "grant-secret",
                                    "wallet_unit_id" to "wallet",
                                    "operation_binding" to "operation:s1-share",
                                ),
                        ),
                    ),
                )
            val encoded = Json.encodeToString(next)

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals("grant-secret", privateStore.get(next.sessionId, Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID)?.values?.get("security_grant_id"))
            assertEquals("grant-secret", attendedAuthorization.grant?.grantId)
            assertEquals("wallet", attendedAuthorization.walletUnitId)
            assertEquals("operation:s1-share", attendedAuthorization.operationBinding)
            assertFalse(encoded.contains("grant-secret"))
        }

    @Test
    fun holderPresentationExecutorSubmitsViaHolderServiceUsingPrivateSelection() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder = RecordingOid4vpHolderService()
            val resolver = RecordingSelectedCredentialResolver()
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    holder = holder,
                    presentationExecutor = Oid4vpHolderPresentationExecutor(holder, resolver, preparedOnlyHolderBindingProvider),
                    candidateResolver = StaticCandidateResolver(mapOf("identity" to listOf("cred-1"))),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    securityGate = RecordingSecurityGate(),
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next =
                adapter.handle(
                    context,
                    session.state,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("cred-1"))),
                    ),
                )
            val encoded = Json.encodeToString(next)

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(true, next.terminal)
            assertEquals(mapOf("identity" to listOf("cred-1")), resolver.lastSelection)
            assertEquals(listOf("cred-1"), holder.createdSelectedCredentials.map { it.credentialId })
            assertEquals(1, holder.submitCalls)
            assertFalse(encoded.contains("presentation-cred-1"))
        }

    @Test
    fun holderPresentationExecutorMapsRedirectSubmissionToCompletedHandoff() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder = RecordingOid4vpHolderService(submissionResult = SubmissionResult.Redirect("https://verifier.example/cb#vp_token=ok"))
            val resolver = RecordingSelectedCredentialResolver()
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    holder = holder,
                    presentationExecutor =
                        Oid4vpHolderPresentationExecutor(
                            holder,
                            resolver,
                            preparedOnlyHolderBindingProvider,
                            responseMode = ResponseMode.FRAGMENT,
                        ),
                    candidateResolver = StaticCandidateResolver(mapOf("identity" to listOf("cred-1"))),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    securityGate = RecordingSecurityGate(),
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next =
                adapter.handle(
                    context,
                    session.state,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("cred-1"))),
                    ),
                )

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertTrue(next.terminal)
            assertEquals(
                "https://verifier.example/cb#vp_token=ok",
                context.sensitiveInputAuthority.consume(
                    next.sessionId,
                    WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF,
                    requireNotNull(next.completionHandoffRef),
                ),
            )
            assertEquals(ResponseMode.FRAGMENT, holder.submittedResponseMode)
        }

    @Test
    fun digitalCredentialResponseBecomesOneUseProtocolCompletionHandoff() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            privateStore.put(
                WalletInteractionSessionId("s1"),
                WalletInteractionPrivateSessionData(
                    namespace = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                    values =
                        mapOf(
                            Oid4vpWalletInteractionProtocolAdapter.DIGITAL_CREDENTIAL_PROTOCOL_PRIVATE_KEY to
                                Oid4vpWalletInteractionProtocolAdapter.DIGITAL_CREDENTIAL_PROTOCOL_UNSIGNED,
                        ),
                ),
            )
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    presentationExecutor =
                        RecordingPresentationExecutor(
                            Oid4vpPresentationExecutionResult.DigitalCredentialResponse(
                                buildJsonObject { put("vp_token", JsonPrimitive("vp-secret")) },
                            ),
                        ),
                )
            val context = walletContext(privateSessionStore = privateStore)
            val state =
                credentialSelectionState(
                    WalletCredentialSelectionRequest(
                        requirements = listOf(WalletCredentialRequirement(id = "identity", candidateCredentialIds = listOf("cred-1"))),
                        satisfiable = true,
                    ),
                )

            val next =
                adapter.handle(
                    context,
                    state,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("cred-1"))),
                    ),
                )
            val ref = requireNotNull(next.completionHandoffRef)
            val handoff =
                context.sensitiveInputAuthority.consume(
                    next.sessionId,
                    WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF,
                    ref,
                )

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertTrue(next.terminal)
            assertEquals(
                "{\"protocol\":\"openid4vp-v1-unsigned\",\"data\":{\"vp_token\":\"vp-secret\"}}",
                handoff,
            )
            assertNull(
                context.sensitiveInputAuthority.consume(
                    next.sessionId,
                    WalletInteractionSensitiveInputPurpose.PROTOCOL_COMPLETION_HANDOFF,
                    ref,
                ),
            )
        }

    @Test
    fun holderPresentationExecutorForwardsDirectPostJwtJarmOptions() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder = RecordingOid4vpHolderService()
            val resolver = RecordingSelectedCredentialResolver()
            val jarmOptions = JarmOptions(issuer = "wallet-unit")
            val adapter =
                Oid4vpWalletInteractionProtocolAdapter(
                    holder = holder,
                    presentationExecutor =
                        Oid4vpHolderPresentationExecutor(
                            holder = holder,
                            selectedCredentialResolver = resolver,
                            sdJwtHolderBindingProvider = preparedOnlyHolderBindingProvider,
                            jarmOptionsProvider =
                                object : Oid4vpJarmOptionsProvider {
                                    override suspend fun jarmOptions(
                                        context: WalletInteractionContext,
                                        state: WalletInteractionState,
                                        resolvedRequest: ResolvedOid4vpRequest,
                                    ): JarmOptions = jarmOptions
                                },
                            responseMode = ResponseMode.DIRECT_POST_JWT,
                        ),
                    candidateResolver = StaticCandidateResolver(mapOf("identity" to listOf("cred-1"))),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    securityGate = RecordingSecurityGate(),
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=verifier&response_type=vp_token"))

            val next =
                adapter.handle(
                    context,
                    session.state,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("cred-1"))),
                    ),
                )

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(ResponseMode.DIRECT_POST_JWT, holder.submittedResponseMode)
            assertEquals(jarmOptions, holder.submittedJarmOptions)
        }

    @Test
    fun nestedPresentationExecutorParsesASignedRequestPassedByValueThroughTheVerifyingHolderParser() =
        runTest {
            val iaRequest =
                RecordingOid4vpHolderService.defaultResolvedRequest().let { resolved ->
                    resolved.copy(
                        request =
                            resolved.request.copy(
                                responseMode = "ia_post",
                                additionalParameters = mapOf("expected_origins" to JsonArray(listOf(JsonPrimitive("https://as.example")))),
                            ),
                    )
                }
            val holder = RecordingOid4vpHolderService(resolvedRequest = iaRequest)
            val executor = Oid4vpNestedPresentationExecutor(holder, RecordingSelectedCredentialResolver(), preparedOnlyHolderBindingProvider, candidateResolver = nestedCandidates("identity" to listOf("cred-1")))
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )
            val state =
                WalletInteractionState(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    status = WalletInteractionStatus.CredentialSelection,
                    flowKind = WalletInteractionFlowKind.CredentialPresent,
                    protocol = WalletProtocol.OID4VP,
                    adapterId = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                )
            val request =
                WalletNestedPresentationRequest(
                    protocol = WalletProtocol.OID4VP,
                    interactionType = "urn:openid:dcp:ia:openid4vp_presentation",
                    requestObject = buildJsonObject { put("request", JsonPrimitive("eyJhbGciOiJFUzI1NiJ9.e30.c2ln")) },
                    interactiveAuthorizationEndpoint = "https://as.example/tenant/iae",
                )

            val result = executor.preparePresentation(context, state, request)

            assertTrue(result is WalletNestedPresentationExecutionResult.Success)
            assertEquals("openid4vp://?request=eyJhbGciOiJFUzI1NiJ9.e30.c2ln", holder.lastParsedRequestUri)
        }

    @Test
    fun nestedPresentationSignsExactlyTheSelectionAndKeyBindingIatItsApprovalWasPreparedWith() =
        runTest {
            val iaRequest =
                RecordingOid4vpHolderService.defaultResolvedRequest().let { resolved ->
                    resolved.copy(
                        request =
                            resolved.request.copy(
                                responseMode = "ia_post",
                                additionalParameters = mapOf("expected_origins" to JsonArray(listOf(JsonPrimitive("https://as.example")))),
                            ),
                    )
                }
            val holder =
                RecordingOid4vpHolderService(
                    submissionResult = SubmissionResult.InteractiveAuthorization(buildJsonObject { put("vp_token", JsonPrimitive("vp")) }),
                    resolvedRequest = iaRequest,
                )
            val prepared = mutableListOf<Long?>()
            val applied = mutableListOf<Long?>()
            val operations = listOf(WalletApprovalOperation(keyRef = "holder-key", operationHash = "sha256:kb-jwt"))
            val binding =
                object : Oid4vpSdJwtHolderBindingProvider {
                    override suspend fun prepareHolderBinding(request: Oid4vpSdJwtHolderBindingRequest): IdkResult<List<WalletApprovalOperation>, IdkError> {
                        prepared += request.issuedAtEpochSeconds
                        return Ok(operations)
                    }

                    override suspend fun applyHolderBinding(request: Oid4vpSdJwtHolderBindingRequest): IdkResult<List<SelectedCredential>, IdkError> {
                        applied += request.issuedAtEpochSeconds
                        return Ok(request.selectedCredentials)
                    }
                }
            val resolver = RecordingSelectedCredentialResolver()
            val executor = Oid4vpNestedPresentationExecutor(holder, resolver, binding, candidateResolver = nestedCandidates("identity" to listOf("cred-1")))
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_BACKEND,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )
            val state =
                WalletInteractionState(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    status = WalletInteractionStatus.CredentialSelection,
                    flowKind = WalletInteractionFlowKind.CredentialPresent,
                    protocol = WalletProtocol.OID4VP,
                    adapterId = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                )
            val request =
                WalletNestedPresentationRequest(
                    protocol = WalletProtocol.OID4VP,
                    interactionType = "urn:openid:dcp:ia:openid4vp_presentation",
                    requestObject =
                        buildJsonObject {
                            put("client_id", JsonPrimitive("verifier"))
                            put("response_type", JsonPrimitive("vp_token"))
                            put("response_mode", JsonPrimitive("ia_post"))
                        },
                    interactiveAuthorizationEndpoint = "https://as.example/tenant/iae",
                )
            assertTrue(executor.preparePresentation(context, state, request) is WalletNestedPresentationExecutionResult.Success)

            val approval =
                executor.preparePresentationApproval(context, state, WalletInteractionAction.selectCredentials(WalletCredentialSelection(mapOf("identity" to listOf("cred-1")))))

            assertTrue(approval is WalletNestedPresentationExecutionResult.Success)
            assertEquals(operations, approval.value)
            val iat = assertNotNull(prepared.single())

            // The approval action carries no selection; the kept selection and iat are used.
            resolver.lastSelection = emptyMap()
            val response = executor.createPresentationResponse(context, state, WalletInteractionAction.continueFlow())

            assertTrue(response is WalletNestedPresentationExecutionResult.Success)
            assertEquals(listOf<Long?>(iat), applied)
            assertEquals(mapOf("identity" to listOf("cred-1")), resolver.lastSelection)
        }

    @Test
    fun nestedPresentationExecutorCreatesIaeResponseWithoutSubmittingToVerifier() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val endpoint = "https://as.example/tenant/iae"
            val iaRequest =
                RecordingOid4vpHolderService.defaultResolvedRequest().let { resolved ->
                    resolved.copy(
                        request =
                            resolved.request.copy(
                                responseMode = "ia_post",
                                additionalParameters = mapOf("expected_origins" to JsonArray(listOf(JsonPrimitive("https://as.example")))),
                            ),
                    )
                }
            val holder =
                RecordingOid4vpHolderService(
                    submissionResult =
                        SubmissionResult.InteractiveAuthorization(
                            buildJsonObject {
                                put("vp_token", JsonPrimitive("vp-token-secret"))
                                put("state", JsonPrimitive("state"))
                            },
                        ),
                    resolvedRequest = iaRequest,
                )
            val resolver = RecordingSelectedCredentialResolver()
            val executor = Oid4vpNestedPresentationExecutor(holder, resolver, preparedOnlyHolderBindingProvider, candidateResolver = nestedCandidates("identity" to listOf("cred-1")))
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val state =
                WalletInteractionState(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    status = WalletInteractionStatus.CredentialSelection,
                    flowKind = WalletInteractionFlowKind.CredentialPresent,
                    protocol = WalletProtocol.OID4VP,
                    adapterId = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
                )
            val request =
                WalletNestedPresentationRequest(
                    protocol = WalletProtocol.OID4VP,
                    interactionType = "urn:openid:dcp:ia:openid4vp_presentation",
                    requestObject =
                        buildJsonObject {
                            put("client_id", JsonPrimitive("verifier"))
                            put("response_type", JsonPrimitive("vp_token"))
                            put("response_mode", JsonPrimitive("ia_post"))
                            put("state", JsonPrimitive("state"))
                        },
                    interactiveAuthorizationEndpoint = endpoint,
                )

            // Without the endpoint there is nothing to bind the presentation to.
            assertTrue(executor.preparePresentation(context, state, request.copy(interactiveAuthorizationEndpoint = null)) is WalletNestedPresentationExecutionResult.Failed)

            // A wallet that holds nothing the request asks for ends the interaction with a clear reason.
            val unmatched =
                Oid4vpNestedPresentationExecutor(holder, resolver, preparedOnlyHolderBindingProvider)
                    .preparePresentation(context, state, request)
            assertTrue(unmatched is WalletNestedPresentationExecutionResult.Failed)
            assertEquals(WalletInteractionFailureCodes.OID4VP_SELECTION_UNSATISFIABLE, unmatched.code)

            val challengeResult = executor.preparePresentation(context, state, request)

            assertTrue(challengeResult is WalletNestedPresentationExecutionResult.Success)
            assertEquals(
                "identity",
                challengeResult.value.credentialSelection
                    ?.requirements
                    ?.single()
                    ?.id
            )

            val responseResult =
                executor.createPresentationResponse(
                    context,
                    state.copy(credentialSelection = challengeResult.value.credentialSelection),
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("cred-1"))),
                    ),
                )

            assertTrue(responseResult is WalletNestedPresentationExecutionResult.Success)
            assertEquals(
                "vp-token-secret",
                responseResult.value.response["vp_token"]
                    ?.toString()
                    ?.trim('"')
            )
            assertEquals(null, responseResult.value.response["code"])
            // The holder shapes the openid4vp_response for the Interactive Authorization endpoint; it posts nothing itself.
            assertEquals(1, holder.submitCalls)
            assertEquals(endpoint, holder.submittedRequest?.interactiveAuthorizationEndpoint)
            assertEquals(mapOf("identity" to listOf("cred-1")), resolver.lastSelection)
        }

    private fun nestedCandidates(vararg byRequirement: Pair<String, List<String>>): Oid4vpCredentialCandidateResolver =
        object : Oid4vpCredentialCandidateResolver {
            override suspend fun candidateCredentialIds(context: WalletInteractionContext, resolvedRequest: ResolvedOid4vpRequest): Map<String, List<String>> =
                byRequirement.toMap()
        }

    private fun context(securityGate: WalletSecurityGate): WalletInteractionContext =
        WalletInteractionContext(
            sessionId = WalletInteractionSessionId("s1"),
            walletUnitId = "wallet",
            executionOwner = ProtocolExecutionOwner.WALLET_APP,
            securityGate = securityGate,
        )

    private fun credentialSelectionState(request: WalletCredentialSelectionRequest): WalletInteractionState =
        WalletInteractionState(
            sessionId = WalletInteractionSessionId("s1"),
            walletUnitId = "wallet",
            status = WalletInteractionStatus.CredentialSelection,
            flowKind = WalletInteractionFlowKind.CredentialPresent,
            protocol = WalletProtocol.OID4VP,
            adapterId = Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID,
            credentialSelection = request,
        )

    private fun walletContext(
        privateSessionStore: WalletInteractionPrivateSessionStore = WalletInteractionPrivateSessionStore.none,
        protocolExecutor: WalletProtocolExecutor = WalletProtocolExecutor.walletApp,
        securityGate: WalletSecurityGate = WalletSecurityGate.allow,
        attributes: Map<String, String> = emptyMap(),
    ): WalletInteractionContext =
        WalletInteractionContext(
            sessionId = WalletInteractionSessionId("s1"),
            walletUnitId = "wallet",
            executionOwner = protocolExecutor.executionOwner,
            protocolExecutor = protocolExecutor,
            securityGate = securityGate,
            privateSessionStore = privateSessionStore,
            attributes = attributes,
        )

    private fun claimValuesResolver(): WalletCredentialClaimValuesResolver {
        val resolvers: Set<CredentialClaimResolver> =
            setOf(
                SdJwtClaimResolver(),
                MdocClaimResolver(IssuerSignedCborCodecImpl()),
            )
        return WalletCredentialClaimValuesResolver(
            claimsMappingService = ClaimsMappingServiceImpl(resolvers),
            credentialClaimResolvers = resolvers,
        )
    }

    private fun sdJwtCredential(payload: JsonObject): String {
        val header = """{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteArray().encodeToBase64Url()
        val encodedPayload = payload.toString().encodeToByteArray().encodeToBase64Url()
        return "$header.$encodedPayload.issuer-signature~"
    }

    private fun resolvedRequest(vararg credentials: DcqlCredentialQuery): ResolvedOid4vpRequest =
        ResolvedOid4vpRequest(
            request =
                AuthorizationRequest(
                    clientId = "verifier",
                    responseType = "vp_token",
                    state = "state",
                ),
            dcqlQuery =
                DcqlQuery(
                    credentials =
                        credentials.toList().ifEmpty {
                            listOf(
                                DcqlCredentialQuery(
                                    id = "pid",
                                    format = "dc+sd-jwt",
                                    meta = sdJwtVcMeta("https://example.com/pid"),
                                ),
                            )
                        },
                ),
            verifierInfo =
                VerifierInfo(
                    clientId = "verifier",
                    clientIdScheme = ClientIdScheme.PRE_REGISTERED,
                ),
        )

    private fun credentialTypeRef(
        format: CredentialFormat,
        kind: CredentialTypeRefKind,
        value: String,
    ): CredentialTypeRef =
        CredentialTypeRef(
            format = format,
            kind = kind,
            value = value,
            source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
            primary = true,
        )

    private fun walletCredentialRecord(
        id: String,
        format: CredentialFormat,
        typeRefs: Set<CredentialTypeRef>,
        raw: String = "raw-$id",
        lifecycleState: CredentialLifecycleState = CredentialLifecycleState.ACTIVE,
        holderKid: String? = null,
    ): CredentialRecord {
        val now = Clock.System.now()
        return CredentialRecord(
            id = id,
            walletUnitId = "wallet",
            issuerRef = IdentifierRef(type = IdentifierType("https"), value = "https://issuer.example"),
            format = format,
            credentialTypeRefs = typeRefs,
            instances =
                listOf(
                    CredentialInstance(
                        id = "$id-instance",
                        walletUnitId = "wallet",
                        credentialRecordId = id,
                        format = format,
                        raw = raw,
                        bodyStorageRef = BodyStorageRef(kind = BodyStorageKind.WALLET_STORE, path = "wallet/$id/body"),
                        holderKeyRef = KeyRef(alias = "holder-$id", kid = holderKid),
                        lifecycleState = lifecycleState,
                        validity = CredentialValidityWindow(),
                        issuedAt = now,
                        storedAt = now,
                        updatedAt = now,
                    ),
                ),
            createdAt = now,
            updatedAt = now,
        )
    }

    private class RecordingWalletCredentialStore(
        initialRecords: List<CredentialRecord>,
    ) : WalletCredentialStore {
        constructor(vararg initialRecords: CredentialRecord) : this(initialRecords.toList())

        val records: MutableMap<String, CredentialRecord> = initialRecords.associateBy { it.id }.toMutableMap()
        val metadataQueries: MutableList<CredentialMetadataFilter> = mutableListOf()
        val typeRefQueries: MutableList<CredentialTypeRef> = mutableListOf()
        val credentialReads: MutableList<String> = mutableListOf()
        val envelopeReads: MutableList<String> = mutableListOf()
        var failBinding = false
        val putRecords: MutableList<CredentialRecord> = mutableListOf()

        override suspend fun putCredential(
            walletUnitId: String,
            record: CredentialRecord,
        ): IdkResult<CredentialRecord, IdkError> {
            if (failBinding) {
                return Err(IdkError.INVALID_STATE(message = "binding write failed"))
            }
            records[record.id] = record
            putRecords += record
            return Ok(record).asResult()
        }

        override suspend fun getCredential(
            walletUnitId: String,
            credentialRecordId: String,
        ): IdkResult<CredentialRecord?, IdkError> {
            credentialReads += credentialRecordId
            return Ok(records[credentialRecordId]?.takeIf { it.walletUnitId == walletUnitId }).asResult()
        }

        /** Records whose envelope read fails, as an unavailable store would. */
        val failEnvelopeReads: MutableSet<String> = mutableSetOf()

        /** Opens no body, so it is not a credential read. */
        override suspend fun getCredentialEnvelope(
            walletUnitId: String,
            credentialRecordId: String,
        ): IdkResult<CredentialRecord?, IdkError> {
            envelopeReads += credentialRecordId
            if (credentialRecordId in failEnvelopeReads) {
                return com.sphereon.core.api.Err(IdkError.fromString(message = "store unavailable", code = "STORE_UNAVAILABLE"))
            }
            return Ok(records[credentialRecordId]?.takeIf { it.walletUnitId == walletUnitId }?.let { record -> record.copy(instances = record.instances.map { it.withoutRaw() }) }).asResult()
        }

        /** Opens one body, so it counts as one credential read. */
        override suspend fun getCredentialWithInstanceBody(
            walletUnitId: String,
            credentialRecordId: String,
            credentialInstanceId: String?,
        ): IdkResult<CredentialRecord?, IdkError> {
            credentialReads += credentialRecordId
            return Ok(records[credentialRecordId]?.takeIf { it.walletUnitId == walletUnitId }?.keepingOnlyBodyOf(credentialInstanceId)).asResult()
        }

        /** The copies read with every store check, by record and copy; [failVerifiedReads] fails such a read as a failed check would. */
        val verifiedReads: MutableList<Pair<String, String?>> = mutableListOf()
        var failVerifiedReads: Boolean = false

        override suspend fun getVerifiedCredentialWithInstanceBody(
            walletUnitId: String,
            credentialRecordId: String,
            credentialInstanceId: String?,
        ): IdkResult<CredentialRecord?, IdkError> {
            verifiedReads += credentialRecordId to credentialInstanceId
            if (failVerifiedReads) return com.sphereon.core.api.Err(IdkError.fromString(message = "content MAC mismatch", code = "INTEGRITY_FAILURE"))
            return getCredentialWithInstanceBody(walletUnitId, credentialRecordId, credentialInstanceId)
        }

        override suspend fun getMetadata(
            walletUnitId: String,
            credentialRecordId: String,
        ): IdkResult<CredentialMetadata?, IdkError> = Ok(records[credentialRecordId]?.takeIf { it.walletUnitId == walletUnitId }?.metadata(Clock.System.now())).asResult()

        override suspend fun listMetadata(
            walletUnitId: String,
            filter: CredentialMetadataFilter,
        ): IdkResult<List<CredentialMetadata>, IdkError> {
            metadataQueries += filter
            return Ok(metadata(walletUnitId).filter { it.matches(filter) }).asResult()
        }

        override suspend fun findByCredentialTypeRef(
            walletUnitId: String,
            ref: CredentialTypeRef,
        ): IdkResult<List<CredentialMetadata>, IdkError> {
            typeRefQueries += ref
            return Ok(metadata(walletUnitId).filter { it.hasTypeRef(ref) && !it.lifecycleSummary.tombstone }).asResult()
        }

        override suspend fun deleteCredential(
            walletUnitId: String,
            credentialRecordId: String,
        ): IdkResult<Boolean, IdkError> = Ok(records.remove(credentialRecordId) != null).asResult()

        private fun metadata(walletUnitId: String): List<CredentialMetadata> =
            records
                .values
                .filter { it.walletUnitId == walletUnitId }
                .map { it.metadata(Clock.System.now()) }
    }

    private class RecordingSecurityGate : WalletSecurityGate {
        var calls: Int = 0
        var lastRequest: WalletSecurityGateRequest? = null

        override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult {
            calls += 1
            lastRequest = request
            return WalletSecurityGateResult.Authorized(
                WalletSecurityGrant(
                    grantId = "grant",
                    assurance = WalletSecurityAssurance.USER_PRESENT,
                ),
            )
        }
    }

    private class StaticDecisionProtocolExecutor(
        private val decision: WalletProtocolExecutionDecision,
    ) : WalletProtocolExecutor {
        override val executionOwner: ProtocolExecutionOwner = decision.executionOwner

        override suspend fun plan(request: WalletProtocolExecutionRequest): WalletProtocolExecutionDecision = decision
    }

    private class RecordingProtocolExecutor(
        override val executionOwner: ProtocolExecutionOwner,
    ) : WalletProtocolExecutor {
        var lastRequest: WalletProtocolExecutionRequest? = null

        override suspend fun plan(request: WalletProtocolExecutionRequest): WalletProtocolExecutionDecision {
            lastRequest = request
            return WalletProtocolExecutionDecision.forOwner(executionOwner, request)
        }
    }

    private class RecordingOid4vpHolderService(
        private val submissionResult: SubmissionResult = SubmissionResult.Success(),
        private val resolvedRequest: ResolvedOid4vpRequest = defaultResolvedRequest(),
        private val parseError: IdkError? = null,
        private val resolveError: IdkError? = null,
        private val submitError: IdkError? = null,
    ) : Oid4vpHolderService {
        var errorSubmitCalls: Int = 0
        var submittedError: AuthorizationErrorResponse? = null
        var submittedErrorRequest: ResolvedOid4vpRequest? = null
        var submittedErrorResponseMode: ResponseMode? = null
        var submitCalls: Int = 0
        var submittedRequest: ResolvedOid4vpRequest? = null
        var submittedResponseMode: ResponseMode? = null
        var submittedJarmOptions: JarmOptions? = null
        var createdSelectedCredentials: List<SelectedCredential> = emptyList()
        var lastParsedRequestUri: String? = null
        var lastDigitalCredentialsRequest: DigitalCredentialsAuthorizationRequest? = null

        private val authorizationRequest = resolvedRequest.request

        override suspend fun parseAuthorizationRequest(
            requestUri: String,
            walletConfig: WalletConfig?,
        ): IdkResult<AuthorizationRequest, IdkError> {
            lastParsedRequestUri = requestUri
            return parseError?.let { Err(it).asResult() } ?: Ok(authorizationRequest).asResult()
        }

        override suspend fun parseDigitalCredentialsAuthorizationRequest(
            request: DigitalCredentialsAuthorizationRequest,
            walletConfig: WalletConfig?,
        ): IdkResult<AuthorizationRequest, IdkError> {
            lastDigitalCredentialsRequest = request
            return parseError?.let { Err(it).asResult() } ?: Ok(authorizationRequest).asResult()
        }

        override suspend fun resolveAuthorizationRequest(request: AuthorizationRequest): IdkResult<ResolvedOid4vpRequest, IdkError> =
            resolveError?.let { Err(it).asResult() } ?: Ok(resolvedRequest).asResult()

        override suspend fun createAuthorizationResponse(
            request: ResolvedOid4vpRequest,
            selectedCredentials: List<SelectedCredential>,
            preparedPresentations: List<PreparedPresentation>,
        ): IdkResult<AuthorizationResponse, IdkError> {
            createdSelectedCredentials = selectedCredentials
            return Ok(
                AuthorizationResponse(
                    code = "vp-response",
                    state = "state",
                    additionalParameters = mapOf("vp_token" to JsonPrimitive("vp-token-secret")),
                ),
            ).asResult()
        }

        override suspend fun submitAuthorizationErrorResponse(
            resolvedRequest: ResolvedOid4vpRequest,
            error: AuthorizationErrorResponse,
            responseMode: ResponseMode?,
            jarmOptions: JarmOptions?,
        ): IdkResult<SubmissionResult, IdkError> {
            errorSubmitCalls++
            submittedError = error
            submittedErrorRequest = resolvedRequest
            submittedErrorResponseMode = responseMode
            return submitError?.let { Err(it).asResult() } ?: Ok(submissionResult).asResult()
        }

        override suspend fun submitAuthorizationResponse(
            resolvedRequest: ResolvedOid4vpRequest,
            response: AuthorizationResponse,
            responseMode: ResponseMode?,
            jarmOptions: JarmOptions?,
        ): IdkResult<SubmissionResult, IdkError> {
            submitCalls += 1
            submittedRequest = resolvedRequest
            submittedResponseMode = responseMode
            submittedJarmOptions = jarmOptions
            return submitError?.let { Err(it).asResult() } ?: Ok(submissionResult).asResult()
        }

        companion object {
            fun defaultResolvedRequest(): ResolvedOid4vpRequest {
                val authorizationRequest =
                    AuthorizationRequest(
                        clientId = "verifier",
                        responseType = "vp_token",
                        state = "state",
                        requestUri = "https://verifier.example/request-object",
                    )
                return ResolvedOid4vpRequest(
                    request = authorizationRequest,
                    dcqlQuery =
                        DcqlQuery(
                            credentials =
                                listOf(
                                    DcqlCredentialQuery(
                                        id = "identity",
                                        format = "dc+sd-jwt",
                                        meta = sdJwtVcMeta("urn:test:identity"),
                                    ),
                                ),
                        ),
                    verifierInfo =
                        VerifierInfo(
                            clientId = "verifier",
                            clientIdScheme = ClientIdScheme.PRE_REGISTERED,
                        ),
                )
            }
        }
    }

    private class RecordingSelectedCredentialResolver : Oid4vpSelectedCredentialResolver {
        var lastSelection: Map<String, List<String>> = emptyMap()

        override suspend fun resolveSelectedCredentials(
            context: WalletInteractionContext,
            state: WalletInteractionState,
            resolvedRequest: ResolvedOid4vpRequest,
            selectedCredentialIdsByRequirement: Map<String, List<String>>,
        ): List<SelectedCredential> {
            lastSelection = selectedCredentialIdsByRequirement
            return selectedCredentialIdsByRequirement.flatMap { (requirementId, credentialIds) ->
                credentialIds.map { credentialId ->
                    SelectedCredential(
                        credentialQueryId = requirementId,
                        credentialId = credentialId,
                        presentation = JsonPrimitive("presentation-$credentialId"),
                        credentialFormat = CredentialFormat.SD_JWT_VC,
                    )
                }
            }
        }
    }

    private class StaticCandidateResolver(
        private val candidates: Map<String, List<String>>,
    ) : Oid4vpCredentialCandidateResolver {
        override suspend fun candidateCredentialIds(
            context: WalletInteractionContext,
            resolvedRequest: ResolvedOid4vpRequest,
        ): Map<String, List<String>> = candidates
    }

    private class RecordingPresentationExecutor(
        private val result: Oid4vpPresentationExecutionResult,
    ) : Oid4vpPresentationExecutor {
        var submitCalls: Int = 0

        override suspend fun submitPresentation(
            context: WalletInteractionContext,
            state: WalletInteractionState,
        ): Oid4vpPresentationExecutionResult {
            submitCalls += 1
            return result
        }
    }

    private class RecordingPrivateSessionStore : WalletInteractionPrivateSessionStore {
        private val records = mutableMapOf<Pair<WalletInteractionSessionId, String>, WalletInteractionPrivateSessionData>()

        override suspend fun put(
            sessionId: WalletInteractionSessionId,
            data: WalletInteractionPrivateSessionData,
        ) {
            records[sessionId to data.namespace] = data
        }

        override suspend fun get(
            sessionId: WalletInteractionSessionId,
            namespace: String,
        ): WalletInteractionPrivateSessionData? = records[sessionId to namespace]

        override suspend fun remove(
            sessionId: WalletInteractionSessionId,
            namespace: String,
        ) {
            records.remove(sessionId to namespace)
        }

        override suspend fun removeSession(sessionId: WalletInteractionSessionId) {
            val keys = records.keys.filter { it.first == sessionId }
            keys.forEach { records.remove(it) }
        }
    }
}

private class RecordingAttendedAuthorizationRegistry : WalletAttendedAuthorizationRegistry {
    var walletUnitId: String? = null
    var operationBinding: String? = null
    var grant: WalletSecurityGrant? = null

    override suspend fun authorize(
        walletUnitId: String,
        operationBinding: String,
        grant: WalletSecurityGrant,
    ) {
        this.walletUnitId = walletUnitId
        this.operationBinding = operationBinding
        this.grant = grant
    }

    override suspend fun consume(
        walletUnitId: String,
        operationBinding: String,
    ): WalletSecurityGrant? = null
}
