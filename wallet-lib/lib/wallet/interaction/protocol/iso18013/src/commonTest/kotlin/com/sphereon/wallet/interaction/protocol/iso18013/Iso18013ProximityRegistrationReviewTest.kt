/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.iso18013

import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletAccessCertificateEvidence
import com.sphereon.wallet.interaction.WalletClaimDescriptor
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletCredentialRequirement
import com.sphereon.wallet.interaction.WalletCredentialSelection
import com.sphereon.wallet.interaction.WalletCredentialSelectionRequest
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletOverAskingPolicy
import com.sphereon.wallet.interaction.WalletRegistrationCertificateEvidence
import com.sphereon.wallet.interaction.WalletRegistrationDecision
import com.sphereon.wallet.interaction.WalletRegistrationOutcome
import com.sphereon.wallet.interaction.WalletRelyingPartyCheckStatus
import com.sphereon.wallet.interaction.WalletRelyingPartyEvidence
import com.sphereon.wallet.interaction.WalletRequirementRegistration
import com.sphereon.wallet.interaction.WalletSecurityGate
import com.sphereon.wallet.interaction.WalletTrustPolicyAction
import com.sphereon.wallet.interaction.WalletTrustStatus
import com.sphereon.wallet.interaction.impl.InMemoryWalletInteractionPrivateSessionStore
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The proximity flow reviews the reader's request before the holder is asked anything, and applies the wallet
 * provider's relying-party policy the way the OpenID4VP flow does.
 */
class Iso18013ProximityRegistrationReviewTest {
    @Test
    fun warnAndApproveOpensTheTrustReviewWithTheRequestKnown() =
        runTest {
            val executor = ReviewingExecutor(review(WalletRegistrationDecision.WARN_AND_APPROVE, overAsking = true))
            val (adapter, context) = adapterFor(executor)

            val started = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            assertEquals(WalletInteractionStatus.TrustReview, started.status)
            assertEquals(0, executor.sendCalls)
            val requirement = started.credentialSelection!!.requirements.single()
            assertEquals(WalletRegistrationOutcome.OUTSIDE_REGISTRATION, requirement.registration?.outcome)
            assertEquals(listOf(listOf(JsonPrimitive(NAMESPACE), JsonPrimitive("portrait"))), requirement.registration?.excessClaimPaths)
            assertEquals("Reader Org", started.trust?.relyingParty?.accessCertificate?.name)
            assertEquals(2, started.disclosure?.requestedClaims?.size)

            val selecting = adapter.handle(context, started, WalletInteractionAction.continueFlow())
            assertEquals(WalletInteractionStatus.CredentialSelection, selecting.status)
            assertEquals(0, executor.sendCalls)

            val shared =
                adapter.handle(
                    context,
                    selecting,
                    WalletInteractionAction.selectCredentials(WalletCredentialSelection(mapOf(MDL to listOf("mdl-1")))),
                )
            assertEquals(WalletInteractionStatus.Completed, shared.status)
            assertEquals(1, executor.sendCalls)
            assertEquals(0, executor.refuseCalls)
            assertEquals(
                "mdl-1",
                context.privateSessionStore.get(context.sessionId, Iso18013WalletInteractionProtocolAdapter.ADAPTER_ID)
                    ?.values?.get(Iso18013MdocDisclosureExecutor.SELECTED_CREDENTIAL_IDS_PRIVATE_KEY),
            )
        }

    @Test
    fun registeredSubsetGoesToTheShareStepWithOnlyTheRegisteredPart() =
        runTest {
            val executor = ReviewingExecutor(review(WalletRegistrationDecision.DISCLOSE_REGISTERED_SUBSET, overAsking = false, subsetApplied = true))
            val (adapter, context) = adapterFor(executor)

            val started = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            assertEquals(WalletInteractionStatus.CredentialSelection, started.status)
            assertTrue(started.credentialSelection!!.registeredSubsetApplied)
            assertEquals(listOf(listOf(JsonPrimitive(NAMESPACE), JsonPrimitive("family_name"))), started.credentialSelection!!.requirements.single().requiredClaimPaths)
        }

    @Test
    fun rejectStopsTheRequestAndTellsTheReader() =
        runTest {
            val executor = ReviewingExecutor(review(WalletRegistrationDecision.REJECT_OVER_ASKING, overAsking = true, policy = WalletOverAskingPolicy.REJECT))
            val (adapter, context) = adapterFor(executor)

            val started = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            assertEquals(WalletInteractionStatus.Failed, started.status)
            assertTrue(started.terminal)
            assertEquals("iso18013.reader_over_asking", started.error?.code)
            assertEquals("REJECT", started.error?.arguments?.get("policy"))
            assertEquals("true", started.error?.arguments?.get(Iso18013MdocDisclosureExecutor.READER_INFORMED_ARGUMENT))
            assertEquals(1, executor.refuseCalls)
            assertEquals(0, executor.sendCalls)
        }

    @Test
    fun missingRequiredRegistrationStopsTheRequestAndTellsTheReader() =
        runTest {
            val executor = ReviewingExecutor(review(WalletRegistrationDecision.REJECT_REGISTRATION_REQUIRED, overAsking = false))
            val (adapter, context) = adapterFor(executor)

            val started = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            assertEquals("iso18013.registration_certificate_required", started.error?.code)
            assertEquals(1, executor.refuseCalls)
        }

    @Test
    fun holderDeclineTellsTheReader() =
        runTest {
            val executor = ReviewingExecutor(review(WalletRegistrationDecision.WARN_AND_APPROVE, overAsking = true))
            val (adapter, context) = adapterFor(executor)
            val started = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            val declined = adapter.handle(context, started, WalletInteractionAction.decline())

            assertEquals(WalletInteractionStatus.Cancelled, declined.status)
            assertTrue(declined.terminal)
            assertEquals(1, executor.refuseCalls)
            assertEquals(0, executor.sendCalls)
        }

    @Test
    fun readerOutsideTheEudiEcosystemGoesStraightToTheShareStep() =
        runTest {
            val executor =
                ReviewingExecutor(
                    Iso18013RequestReview(
                        selection = WalletCredentialSelectionRequest(listOf(requirement(registration = null)), satisfiable = true),
                        requestedClaims = listOf(WalletClaimDescriptor(path = listOf(JsonPrimitive(NAMESPACE), JsonPrimitive("family_name")))),
                    ),
                )
            val (adapter, context) = adapterFor(executor)

            val started = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            assertEquals(WalletInteractionStatus.CredentialSelection, started.status)
            assertEquals(null, started.credentialSelection?.requirements?.single()?.registration)
            assertEquals(null, started.trust?.relyingParty)
        }

    private fun adapterFor(executor: Iso18013DisclosureExecutor): Pair<Iso18013WalletInteractionProtocolAdapter, WalletInteractionContext> =
        Iso18013WalletInteractionProtocolAdapter(disclosureExecutor = executor) to
            WalletInteractionContext(
                sessionId = WalletInteractionSessionId("mdoc-review"),
                walletUnitId = "wallet",
                executionOwner = ProtocolExecutionOwner.WALLET_APP,
                securityGate = WalletSecurityGate.allow,
                privateSessionStore = InMemoryWalletInteractionPrivateSessionStore(),
                sensitiveInputAuthority = Iso18013TestSensitiveInputAuthority,
            )

    private class ReviewingExecutor(
        private val review: Iso18013RequestReview,
    ) : Iso18013DisclosureExecutor {
        var sendCalls = 0
        var refuseCalls = 0

        override suspend fun receiveRequest(
            context: WalletInteractionContext,
            state: WalletInteractionState,
        ): Iso18013RequestReceiveResult = Iso18013RequestReceiveResult.Received(review)

        override suspend fun sendDeviceResponse(
            context: WalletInteractionContext,
            state: WalletInteractionState,
        ): Iso18013DisclosureExecutionResult {
            sendCalls += 1
            return Iso18013DisclosureExecutionResult.Sent()
        }

        override suspend fun refuse(
            context: WalletInteractionContext,
            state: WalletInteractionState,
        ): Iso18013RefusalOutcome {
            refuseCalls += 1
            return Iso18013RefusalOutcome.READER_INFORMED
        }
    }

    private companion object {
        const val MDL = "org.iso.18013.5.1.mDL"
        const val NAMESPACE = "org.iso.18013.5.1"

        fun requirement(
            registration: WalletRequirementRegistration?,
            paths: List<String> = listOf("family_name", "portrait"),
        ) = WalletCredentialRequirement(
            id = MDL,
            format = "mso_mdoc",
            requiredClaimPaths = paths.map { listOf(JsonPrimitive(NAMESPACE), JsonPrimitive(it)) },
            candidateCredentialIds = listOf("mdl-1"),
            registration = registration,
        )

        fun review(
            decision: WalletRegistrationDecision,
            overAsking: Boolean,
            subsetApplied: Boolean = false,
            policy: WalletOverAskingPolicy = WalletOverAskingPolicy.WARN_AND_APPROVE,
        ): Iso18013RequestReview {
            val registration =
                if (overAsking) {
                    WalletRequirementRegistration(
                        outcome = WalletRegistrationOutcome.OUTSIDE_REGISTRATION,
                        excessClaimPaths = listOf(listOf(JsonPrimitive(NAMESPACE), JsonPrimitive("portrait"))),
                    )
                } else {
                    WalletRequirementRegistration(outcome = WalletRegistrationOutcome.WITHIN_REGISTRATION)
                }
            val paths = if (subsetApplied) listOf("family_name") else listOf("family_name", "portrait")
            return Iso18013RequestReview(
                selection =
                    WalletCredentialSelectionRequest(
                        requirements = listOf(requirement(registration, paths)),
                        satisfiable = true,
                        overAskingPolicy = policy,
                        registeredSubsetApplied = subsetApplied,
                    ),
                requestedClaims = paths.map { WalletClaimDescriptor(path = listOf(JsonPrimitive(NAMESPACE), JsonPrimitive(it))) },
                trust =
                    WalletCounterpartyTrustSummary(
                        counterparty = WalletCounterpartySummary(role = WalletCounterpartyRole.MDOC_READER, identifier = "mdoc"),
                        status = WalletTrustStatus.TRUSTED,
                        policyAction = WalletTrustPolicyAction.ALLOW,
                        relyingParty =
                            WalletRelyingPartyEvidence(
                                accessCertificate = WalletAccessCertificateEvidence(chainTrust = WalletRelyingPartyCheckStatus.PASSED, name = "Reader Org"),
                                registrationCertificates = listOf(WalletRegistrationCertificateEvidence(accepted = true)),
                            ),
                    ),
                decision = decision,
            )
        }
    }
}
