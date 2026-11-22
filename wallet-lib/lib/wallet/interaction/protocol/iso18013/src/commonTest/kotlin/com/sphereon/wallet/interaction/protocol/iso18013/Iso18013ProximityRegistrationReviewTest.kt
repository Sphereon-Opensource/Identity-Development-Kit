/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.iso18013

import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletAccessCertificateEvidence
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletClaimDescriptor
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationDecision
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationRequest
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterRegistry
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterRequest
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterResult
import com.sphereon.wallet.interaction.WalletInteractionDiagnostics
import com.sphereon.wallet.interaction.WalletInteractionInput
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.impl.DefaultWalletInteractionEngine
import com.sphereon.wallet.interaction.impl.InMemoryWalletInteractionSessionStore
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

    @Test
    fun anAuthenticatedReaderIsIdentifiedByItsCertificateAndBecomesAContactFirst() =
        runTest {
            val registry = RecordingEncounterRegistry()
            val executor = ReviewingExecutor(identifiedReview(admitted = true))
            val (adapter, context) = adapterFor(executor, registry)

            val started = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            val reader = started.counterparty!!
            assertEquals(WalletInteractionStatus.CounterpartyNotice, started.status)
            assertEquals(expectedReaderIdentifier(), reader.identifier)
            assertEquals("Reader Org", reader.displayName)
            assertEquals(WalletAttributeSourceKind.ACCESS_CERTIFICATE, reader.displayNameSource?.kind)
            assertEquals("X509_HASH", reader.metadata["client_id_scheme"])
            assertEquals(WalletProtocol.ISO18013, registry.requests.single().protocol)
            assertEquals(reader.identifier, started.trust?.counterparty?.identifier)
            assertTrue(started.counterpartyEncounter!!.organizationCreated)

            // Nothing is shared from the contact step.
            val premature = adapter.handle(context, started, WalletInteractionAction.continueFlow())
            assertEquals(WalletInteractionStatus.CounterpartyNotice, premature.status)
            assertEquals("iso18013.action_counterparty_resolution_not_allowed", premature.error?.code)
            assertEquals(0, executor.sendCalls)

            val named =
                adapter.handle(
                    context,
                    started,
                    WalletInteractionAction.resolveCounterpartyContact(WalletCounterpartyAssociationDecision.KeepSeparate("Stadswacht")),
                )
            assertEquals(WalletInteractionStatus.TrustReview, named.status)
            assertEquals("Stadswacht", named.counterparty?.displayName)
            assertEquals(named.counterparty?.partyId, named.trust?.counterparty?.partyId)
        }

    @Test
    fun theSameReaderCertificateIsTheSamePartyNextTime() =
        runTest {
            val registry = RecordingEncounterRegistry()
            val first = adapterFor(ReviewingExecutor(identifiedReview(admitted = true)), registry, "first")
            val second = adapterFor(ReviewingExecutor(identifiedReview(admitted = true)), registry, "second")

            val met = first.first.start(first.second, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state
            val again = second.first.start(second.second, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state

            assertEquals(met.counterparty?.identifier, again.counterparty?.identifier)
            assertEquals(met.counterparty?.partyId, again.counterparty?.partyId)
            assertEquals(false, again.counterpartyEncounter?.organizationCreated)
            // The registration still goes beyond what was registered, so the holder confirms it.
            assertEquals(WalletInteractionStatus.TrustReview, again.status)
        }

    @Test
    fun aReaderCertificateNoTrustDomainAdmittedNamesTheReaderAsItDeclaresItself() =
        runTest {
            val (adapter, context) = adapterFor(ReviewingExecutor(identifiedReview(admitted = false)), RecordingEncounterRegistry())

            val reader = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state.counterparty!!

            assertEquals(expectedReaderIdentifier(), reader.identifier)
            assertEquals("Stadswacht BV", reader.displayName)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, reader.displayNameSource?.kind)
        }

    @Test
    fun aReaderWithoutReaderAuthenticationStaysUnidentified() =
        runTest {
            val registry = RecordingEncounterRegistry()
            val (adapter, context) = adapterFor(ReviewingExecutor(review(WalletRegistrationDecision.PROCEED, overAsking = false)), registry)

            val reader = adapter.start(context, WalletEntryPoint.rawQr("mdoc:reader-engagement")).state.counterparty!!

            assertEquals("mdoc-reader", reader.identifier)
            assertEquals(null, reader.displayName)
            assertEquals("mdoc-reader", registry.requests.single().counterparty.identifier)
        }

    @Test
    fun cancellingTheSessionTellsTheReader() =
        runTest {
            val executor = ReviewingExecutor(review(WalletRegistrationDecision.WARN_AND_APPROVE, overAsking = true))
            val engine =
                DefaultWalletInteractionEngine(
                    adapters = listOf(Iso18013WalletInteractionProtocolAdapter(disclosureExecutor = executor)),
                    securityGate = WalletSecurityGate.allow,
                    sensitiveInputAuthority = Iso18013TestSensitiveInputAuthority,
                    privateSessionStore = InMemoryWalletInteractionPrivateSessionStore(),
                    sessionStore = InMemoryWalletInteractionSessionStore(),
                    launchAuthorities = setOf(iso18013TestLaunchAuthority),
                    diagnostics = WalletInteractionDiagnostics.none,
                )
            val session = engine.start(WalletInteractionInput(walletUnitId = "wallet", entryPoint = WalletEntryPoint.rawQr("mdoc:reader-engagement")))
            assertEquals(WalletInteractionStatus.TrustReview, session.state.status)

            engine.cancel(session.sessionId)

            assertEquals(WalletInteractionStatus.Cancelled, engine.observe(session.sessionId).value.status)
            assertEquals(1, executor.refuseCalls)
            assertEquals(0, executor.sendCalls)
            // A finished session is not answered twice.
            engine.cancel(session.sessionId)
            assertEquals(1, executor.refuseCalls)
        }

    private fun adapterFor(
        executor: Iso18013DisclosureExecutor,
        registry: WalletCounterpartyEncounterRegistry = WalletCounterpartyEncounterRegistry.none,
        sessionId: String = "mdoc-review",
    ): Pair<Iso18013WalletInteractionProtocolAdapter, WalletInteractionContext> =
        Iso18013WalletInteractionProtocolAdapter(disclosureExecutor = executor) to
            WalletInteractionContext(
                sessionId = WalletInteractionSessionId(sessionId),
                walletUnitId = "wallet",
                executionOwner = ProtocolExecutionOwner.WALLET_APP,
                securityGate = WalletSecurityGate.allow,
                privateSessionStore = InMemoryWalletInteractionPrivateSessionStore(),
                sensitiveInputAuthority = Iso18013TestSensitiveInputAuthority,
                counterpartyEncounterRegistry = registry,
            )

    /** A party registry in the shape of the wallet's own: one party per primary identifier, created on first contact. */
    private class RecordingEncounterRegistry : WalletCounterpartyEncounterRegistry {
        val requests = mutableListOf<WalletCounterpartyEncounterRequest>()
        private val parties = mutableMapOf<String, String>()
        private val counts = mutableMapOf<String, Long>()

        override suspend fun encounter(request: WalletCounterpartyEncounterRequest): WalletCounterpartyEncounterResult {
            requests += request
            val key = request.counterparty.identifier
            val created = key !in parties
            val partyId = parties.getOrPut(key) { "party-${parties.size + 1}" }
            val previous = counts.getOrElse(key) { 0L }
            counts[key] = previous + 1
            return WalletCounterpartyEncounterResult(
                counterparty = request.counterparty.copy(partyId = partyId),
                resolved = true,
                organizationCreated = created,
                firstInteraction = previous == 0L,
                previousInteractionCount = previous,
                lastInteractionAtEpochSeconds = if (previous == 0L) null else 1_800_000_000L,
            )
        }

        override suspend fun resolveAssociation(request: WalletCounterpartyAssociationRequest): WalletCounterpartyEncounterResult =
            request.encounter.copy(
                counterparty =
                    request.encounter.counterparty.copy(
                        displayName = (request.decision as WalletCounterpartyAssociationDecision.KeepSeparate).displayName,
                    ),
            )
    }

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

        /** Stand-in DER bytes of a reader authentication certificate; only its hash is used. */
        const val READER_CERTIFICATE = "cmVhZGVyLWF1dGhlbnRpY2F0aW9uLWNlcnRpZmljYXRl"

        fun expectedReaderIdentifier(): String =
            "x509_hash:" + hash(READER_CERTIFICATE.decodeFromBase64(), DigestAlg.SHA256).encodeToBase64Url().trimEnd('=')

        fun identifiedReview(admitted: Boolean): Iso18013RequestReview {
            val base = review(WalletRegistrationDecision.WARN_AND_APPROVE, overAsking = true)
            val trust = base.trust!!
            val access =
                WalletAccessCertificateEvidence(
                    chainTrust = if (admitted) WalletRelyingPartyCheckStatus.PASSED else WalletRelyingPartyCheckStatus.FAILED,
                    name = "Reader Org",
                    admittingDomain = if (admitted) "eu-access-certificates" else null,
                )
            return base.copy(
                trust = trust.copy(relyingParty = trust.relyingParty!!.copy(accessCertificate = access)),
                readerCertificate = Iso18013ReaderCertificate(chain = listOf(READER_CERTIFICATE), organizationName = "Stadswacht BV", commonName = "reader-01"),
            )
        }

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
