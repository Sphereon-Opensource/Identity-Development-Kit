/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.oauth2.common.model.AuthorizationResponse
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.ResponseMode
import com.sphereon.openid.oid4vp.common.VerifierAttestation
import com.sphereon.openid.oid4vp.common.VerifierAttestationData
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.claimsPathPointer
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.holder.DigitalCredentialsAuthorizationRequest
import com.sphereon.openid.oid4vp.holder.JarmOptions
import com.sphereon.openid.oid4vp.holder.Oid4vpHolderService
import com.sphereon.openid.oid4vp.holder.Oid4vpRegistrationCertificate
import com.sphereon.openid.oid4vp.holder.PreparedPresentation
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.SelectedCredential
import com.sphereon.openid.oid4vp.holder.SubmissionResult
import com.sphereon.openid.oid4vp.holder.VerifierInfo
import com.sphereon.openid.oid4vp.holder.WalletConfig
import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletAccessCertificateEvidence
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletMultiLangString
import com.sphereon.wallet.interaction.WalletOverAskingPolicy
import com.sphereon.wallet.interaction.WalletRegisteredCredential
import com.sphereon.wallet.interaction.WalletRegistrationCertificateEvidence
import com.sphereon.wallet.interaction.WalletRegistrationCertificateRequirement
import com.sphereon.wallet.interaction.WalletRegistrationOutcome
import com.sphereon.wallet.interaction.WalletRelyingPartyCheckStatus
import com.sphereon.wallet.interaction.WalletRelyingPartyEvidence
import com.sphereon.wallet.interaction.WalletRelyingPartyPolicy
import com.sphereon.wallet.interaction.WalletTrustPolicy
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Oid4vpRelyingPartyRegistrationTest {
    private val pidVct = "urn:eudi:pid:1"

    private fun request(): ResolvedOid4vpRequest =
        ResolvedOid4vpRequest(
            request =
                AuthorizationRequest(
                    clientId = "x509_hash:leafhash",
                    responseType = "vp_token",
                    state = "state",
                    nonce = "nonce-1",
                    requestUri = "https://verifier.example/request-object",
                ),
            dcqlQuery =
                DcqlQuery(
                    credentials =
                        listOf(
                            DcqlCredentialQuery(
                                id = "pid",
                                format = "dc+sd-jwt",
                                meta = sdJwtVcMeta(pidVct),
                                claims =
                                    listOf(
                                        DcqlClaimQuery(path = claimsPathPointer("given_name")),
                                        DcqlClaimQuery(path = claimsPathPointer("birthdate")),
                                    ),
                            ),
                        ),
                ),
            verifierInfo =
                VerifierInfo(
                    clientId = "x509_hash:leafhash",
                    clientIdScheme = ClientIdScheme.X509_HASH,
                    requestObjectCertificateChain = listOf("bGVhZg==", "Y2E="),
                ),
            verifierAttestations =
                listOf(
                    VerifierAttestation(format = "registration_cert", data = VerifierAttestationData.StringData("wrprc-data")),
                    VerifierAttestation(format = "ebwoid", data = VerifierAttestationData.StringData("issuer.jwt~kb")),
                ),
            registrationCertificates = listOf(Oid4vpRegistrationCertificate(data = "wrprc-data")),
        )

    private fun registration(vararg claims: String): WalletRegistrationCertificateEvidence =
        WalletRegistrationCertificateEvidence(
            accepted = true,
            signatureValid = true,
            signerTrust = WalletRelyingPartyCheckStatus.PASSED,
            status = WalletRelyingPartyCheckStatus.PASSED,
            intendedUseIdentifier = "age-check",
            purpose = listOf(WalletMultiLangString("en", "Checking your name")),
            registryUri = "https://registrar.example",
            signerName = "Test Registration Provider",
            registeredCredentials =
                listOf(
                    WalletRegisteredCredential(
                        format = "dc+sd-jwt",
                        vctValues = listOf(pidVct),
                        claimPaths = claims.map { listOf(JsonPrimitive(it)) },
                    ),
                ),
        )

    private fun evidence(registration: WalletRegistrationCertificateEvidence?): WalletRelyingPartyEvidence =
        WalletRelyingPartyEvidence(
            accessCertificate = WalletAccessCertificateEvidence(chainTrust = WalletRelyingPartyCheckStatus.PASSED, name = "Example Shop", admittingDomain = "eu-wrpac"),
            registrationCertificates = listOfNotNull(registration),
        )

    private suspend fun start(
        policy: WalletRelyingPartyPolicy,
        relyingParty: WalletRelyingPartyEvidence?,
        requests: MutableList<WalletCounterpartyTrustRequest> = mutableListOf(),
    ): Pair<com.sphereon.wallet.interaction.WalletInteractionState, WalletInteractionContext> {
        val adapter =
            Oid4vpWalletInteractionProtocolAdapter(
                presentationExecutor = Oid4vpPresentationExecutor.notConfigured,
                holder = StaticHolder(request()),
                candidateResolver = StaticCandidates(mapOf("pid" to listOf("credential-1"))),
                relyingPartyPolicy = policy,
            )
        val context =
            WalletInteractionContext(
                sessionId = WalletInteractionSessionId("relying-party-registration"),
                walletUnitId = "wallet",
                executionOwner = ProtocolExecutionOwner.WALLET_APP,
                trustResolver =
                    object : WalletCounterpartyTrustResolver {
                        override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary {
                            requests += input
                            return WalletCounterpartyTrustSummary(input.counterparty, WalletTrustStatus.TRUSTED, relyingParty = relyingParty)
                        }
                    },
                trustPolicy = WalletTrustPolicy.allow,
                privateSessionStore = MemoryPrivateSessionStore(),
            )
        val session = adapter.start(context, WalletEntryPoint.rawQr("openid4vp://?client_id=x509_hash:leafhash&request_uri=https://verifier.example/ro"))
        return session.state to context
    }

    @Test
    fun trustResolutionReceivesTheAccessChainRegistrationCertificatesAndBusinessWalletElements() =
        runTest {
            val requests = mutableListOf<WalletCounterpartyTrustRequest>()
            start(WalletRelyingPartyPolicy.default, evidence(registration("given_name", "birthdate")), requests)

            val certificates = requireNotNull(requests.single().relyingPartyCertificates)
            assertEquals(listOf("bGVhZg==", "Y2E="), certificates.accessCertificateChain)
            assertEquals(listOf("wrprc-data"), certificates.registrationCertificates)
            assertEquals(listOf("ebwoid"), certificates.otherVerifierInfo.map { it.format })
            assertEquals("nonce-1", certificates.requestNonce)
            assertEquals("x509_hash:leafhash", certificates.requestClientId)
        }

    @Test
    fun aRequestWithinTheRegistrationCarriesTheRegisteredPurpose() =
        runTest {
            val (state, _) = start(WalletRelyingPartyPolicy.default, evidence(registration("given_name", "birthdate")))

            val selection = requireNotNull(state.credentialSelection)
            val requirement = selection.requirements.single()
            assertEquals(WalletRegistrationOutcome.WITHIN_REGISTRATION, requirement.registration?.outcome)
            assertEquals("age-check", requirement.purpose?.intendedUseIdentifier)
            assertEquals("age-check", selection.purpose?.intendedUseIdentifier)
            assertEquals(WalletOverAskingPolicy.WARN_AND_APPROVE, selection.overAskingPolicy)
            assertFalse(selection.registeredSubsetApplied)
        }

    @Test
    fun overAskingWarnsAndRequiresApprovalByDefault() =
        runTest {
            val (state, _) = start(WalletRelyingPartyPolicy.default, evidence(registration("given_name")))

            assertEquals(WalletInteractionStatus.TrustReview, state.status)
            val requirement = requireNotNull(state.credentialSelection).requirements.single()
            assertEquals(WalletRegistrationOutcome.OUTSIDE_REGISTRATION, requirement.registration?.outcome)
            assertEquals(listOf(listOf(JsonPrimitive("birthdate"))), requirement.registration?.excessClaimPaths)
            assertEquals(2, requirement.requiredClaimPaths.size)
        }

    @Test
    fun overAskingIsRefusedUnderTheRejectPolicy() =
        runTest {
            val (state, _) = start(WalletRelyingPartyPolicy(overAsking = WalletOverAskingPolicy.REJECT), evidence(registration("given_name")))

            assertEquals(WalletInteractionStatus.Failed, state.status)
            assertEquals(WalletInteractionFailureCodes.OID4VP_VERIFIER_OVER_ASKING, state.error?.code)
        }

    @Test
    fun theRegisteredSubsetPolicyNarrowsTheRequestToWhatIsRegistered() =
        runTest {
            val (state, context) =
                start(WalletRelyingPartyPolicy(overAsking = WalletOverAskingPolicy.DISCLOSE_REGISTERED_SUBSET), evidence(registration("given_name")))

            val selection = requireNotNull(state.credentialSelection)
            assertTrue(selection.registeredSubsetApplied)
            val requirement = selection.requirements.single()
            assertEquals(listOf(listOf(JsonPrimitive("given_name"))), requirement.requiredClaimPaths)
            assertEquals(WalletRegistrationOutcome.WITHIN_REGISTRATION, requirement.registration?.outcome)

            // The presentation executor narrows the re-resolved request with the stored subset.
            val stored = context.privateSessionStore.get(context.sessionId, Oid4vpWalletInteractionProtocolAdapter.ADAPTER_ID)?.values?.get(REGISTERED_SUBSET_PRIVATE_KEY)
            val narrowed = request().withRegisteredSubset(decodeRegisteredSubset(stored))
            assertEquals(listOf(listOf(JsonPrimitive("given_name"))), narrowed.dcqlQuery?.credentials?.single()?.claims?.map { it.path.components })
        }

    @Test
    fun aRequestWithoutAcceptedRegistrationIsRefusedWhenTheRegistrationIsRequired() =
        runTest {
            val invalid = registration("given_name", "birthdate").copy(accepted = false, status = WalletRelyingPartyCheckStatus.FAILED)
            val (state, _) =
                start(WalletRelyingPartyPolicy(registrationRequirement = WalletRegistrationCertificateRequirement.REQUIRED), evidence(invalid))

            assertEquals(WalletInteractionStatus.Failed, state.status)
            assertEquals(WalletInteractionFailureCodes.OID4VP_REGISTRATION_CERTIFICATE_REQUIRED, state.error?.code)
        }

    @Test
    fun anInvalidRegistrationOnlyWarnsBeforeItBecomesMandatory() =
        runTest {
            val invalid = registration("given_name", "birthdate").copy(accepted = false)
            val (state, _) = start(WalletRelyingPartyPolicy.default, evidence(invalid))

            assertEquals(WalletInteractionStatus.TrustReview, state.status)
            assertEquals(WalletRegistrationOutcome.NO_REGISTRATION, requireNotNull(state.credentialSelection).requirements.single().registration?.outcome)
        }

    @Test
    fun aVerifierWithoutRelyingPartyEvidenceKeepsItsFlow() =
        runTest {
            val (state, _) = start(WalletRelyingPartyPolicy.default, relyingParty = null)

            val selection = requireNotNull(state.credentialSelection)
            assertNull(selection.overAskingPolicy)
            assertNull(selection.requirements.single().registration)
        }

    @Test
    fun aVerifierOutsideTheEudiWalletEcosystemKeepsItsFlowEvenWhenRegistrationIsRequired() =
        runTest {
            val required = WalletRelyingPartyPolicy(registrationRequirement = WalletRegistrationCertificateRequirement.REQUIRED)
            // No relying-party certificates, and a plain X.509 chain that is not an admitted access certificate.
            val plainX509 = WalletRelyingPartyEvidence(accessCertificate = WalletAccessCertificateEvidence(chainTrust = WalletRelyingPartyCheckStatus.FAILED))
            for (relyingParty in listOf(null, plainX509)) {
                for (policy in listOf(required, WalletRelyingPartyPolicy.weBuild)) {
                    val (state, _) = start(policy, relyingParty)

                    assertNull(state.error)
                    val selection = requireNotNull(state.credentialSelection)
                    assertNull(selection.overAskingPolicy)
                    assertNull(selection.requirements.single().registration)
                }
            }
        }

    @Test
    fun aSubsetThatDropsACredentialRemovesItsQuery() {
        val base = request()
        val twoQueries =
            base.copy(
                dcqlQuery =
                    DcqlQuery(
                        credentials =
                            base.dcqlQuery!!.credentials +
                                DcqlCredentialQuery(
                                    id = "loyalty",
                                    format = "dc+sd-jwt",
                                    meta = sdJwtVcMeta("urn:example:loyalty"),
                                    claims = listOf(DcqlClaimQuery(path = claimsPathPointer("member_id"))),
                                ),
                    ),
            )

        val narrowed = twoQueries.withRegisteredSubset(mapOf("loyalty" to emptyList()))

        assertEquals(listOf("pid"), narrowed.dcqlQuery?.credentials?.map { it.id })
        assertEquals(2, narrowed.dcqlQuery?.credentials?.single()?.claims?.size)
    }

    @Test
    fun noSubsetLeavesTheRequestUnchanged() {
        assertEquals(request(), request().withRegisteredSubset(null))
        assertEquals(request(), request().withRegisteredSubset(emptyMap()))
    }

    private class MemoryPrivateSessionStore : WalletInteractionPrivateSessionStore {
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
            records.keys.filter { it.first == sessionId }.forEach { records.remove(it) }
        }
    }

    private class StaticCandidates(
        private val candidates: Map<String, List<String>>,
    ) : Oid4vpCredentialCandidateResolver {
        override suspend fun candidateCredentialIds(
            context: WalletInteractionContext,
            resolvedRequest: ResolvedOid4vpRequest,
        ): Map<String, List<String>> = candidates
    }

    private class StaticHolder(
        private val resolved: ResolvedOid4vpRequest,
    ) : Oid4vpHolderService {
        override suspend fun parseAuthorizationRequest(
            requestUri: String,
            walletConfig: WalletConfig?,
        ): IdkResult<AuthorizationRequest, IdkError> = Ok(resolved.request)

        override suspend fun parseDigitalCredentialsAuthorizationRequest(
            request: DigitalCredentialsAuthorizationRequest,
            walletConfig: WalletConfig?,
        ): IdkResult<AuthorizationRequest, IdkError> = Ok(resolved.request)

        override suspend fun resolveAuthorizationRequest(request: AuthorizationRequest): IdkResult<ResolvedOid4vpRequest, IdkError> = Ok(resolved)

        override suspend fun createAuthorizationResponse(
            request: ResolvedOid4vpRequest,
            selectedCredentials: List<SelectedCredential>,
            preparedPresentations: List<PreparedPresentation>,
        ): IdkResult<AuthorizationResponse, IdkError> = error("not used")

        override suspend fun submitAuthorizationResponse(
            resolvedRequest: ResolvedOid4vpRequest,
            response: AuthorizationResponse,
            responseMode: ResponseMode?,
            jarmOptions: JarmOptions?,
        ): IdkResult<SubmissionResult, IdkError> = error("not used")
    }
}
