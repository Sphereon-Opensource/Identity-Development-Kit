/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.history.WalletCardInstanceState
import com.sphereon.wallet.history.WalletCardVersionState
import com.sphereon.wallet.history.WalletCredentialStatusObservation
import com.sphereon.wallet.history.WalletCredentialStatusResolver
import com.sphereon.wallet.history.WalletCredentialStatusValue
import com.sphereon.wallet.history.WalletInteractionRecord
import com.sphereon.wallet.history.WalletInteractionRecordKind
import com.sphereon.wallet.history.WalletInteractionRecordQuery
import com.sphereon.wallet.history.WalletInteractionRecordStore
import com.sphereon.wallet.history.WalletSealedInteractionRecord
import com.sphereon.wallet.history.WalletPartyIdentifierTypes
import com.sphereon.wallet.history.WalletPartySourceKind
import com.sphereon.wallet.history.WalletRecordApprover
import com.sphereon.wallet.history.WalletRecordEntryKind
import com.sphereon.wallet.history.WalletRecordOrder
import com.sphereon.wallet.history.WalletRecordOutcome
import com.sphereon.wallet.history.WalletRecordValueCapture
import com.sphereon.wallet.interaction.WalletAttributeSource
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletAttributedString
import com.sphereon.wallet.interaction.WalletCandidateDisclosure
import com.sphereon.wallet.interaction.WalletCounterpartyClientAuthentication
import com.sphereon.wallet.interaction.WalletCounterpartyDetail
import com.sphereon.wallet.interaction.WalletCounterpartyOrganisation
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletCredentialPreview
import com.sphereon.wallet.interaction.WalletCredentialRequirement
import com.sphereon.wallet.interaction.WalletCredentialSelectionRequest
import com.sphereon.wallet.interaction.WalletDisclosureSummary
import com.sphereon.wallet.interaction.WalletEntryPointKind
import com.sphereon.wallet.interaction.WalletEntryPointSummary
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.PresentationDelivery
import com.sphereon.wallet.interaction.PresentationSubmission
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletMultiLangString
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletRegisteredPurpose
import com.sphereon.wallet.interaction.WalletRequestedClaim
import com.sphereon.wallet.interaction.WalletTrustChain
import com.sphereon.wallet.interaction.WalletTrustChainHop
import com.sphereon.wallet.interaction.WalletTrustChainHopPosition
import com.sphereon.wallet.interaction.WalletTrustChainLinks
import com.sphereon.wallet.interaction.WalletTrustSource
import com.sphereon.wallet.interaction.WalletTrustSourceType
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Instant

class DefaultWalletInteractionRecordWriterTest {
    private val clock = SteppingClock()
    private val credentials = TestCredentialStore()
    private val records = KvWalletInteractionRecordStore(memoryKv(), clock)
    private val parties = KvWalletPartySourceStore(memoryKv())
    private val snapshotter = WalletRecordCredentialSnapshotter(credentials, TestClaimValues(mapOf("adl" to ADL_VALUES)), ContextBoundTestProtector)
    private val writer = DefaultWalletInteractionRecordWriter(records, snapshotter, parties, clock = clock)

    @Test
    fun shouldReturnTheWinningSealWhenTwoRepairsAppendDifferentSnapshots() = runTest {
        val firstReady = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val delayed = object : WalletInteractionRecordStore by records {
            override suspend fun append(record: WalletInteractionRecord): IdkResult<WalletSealedInteractionRecord, IdkError> {
                firstReady.complete(Unit)
                release.await()
                return records.append(record)
            }
        }
        val state = shareState("overlap", WalletInteractionStatus.Cancelled)
        val other = DefaultWalletInteractionRecordWriter(delayed, snapshotter, clock = clock)
        val pending = async { other.interactionEnded(state).getOrThrow() }
        firstReady.await()
        clock.advance(1)
        val winner = assertNotNull(writer.interactionEnded(state).getOrThrow())
        release.complete(Unit)
        assertEquals(winner, pending.await())
        assertEquals(listOf(winner.record), records.collect(WalletInteractionRecordQuery(UNIT)).getOrThrow())
    }

    @Test
    fun shouldKeepAConflictWhenTheExistingRecordNamesAnotherSession() = runTest {
        val state = shareState("original", WalletInteractionStatus.Cancelled)
        val record = assertNotNull(writer.interactionEnded(state).getOrThrow()).record
        records.append(record.copy(recordId = interactionRecordId("other"))).getOrThrow()
        val result = writer.interactionEnded(shareState("other", WalletInteractionStatus.Cancelled))
        assertTrue(result.isErr)
        assertEquals(IdkError.ALREADY_EXISTS_ERROR().code, result.error.code)
    }

    @Test
    fun aCompletedReceiveSealsTheNewInstancesClaimsAndContact() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = (1..3).map { instance("adl", "adl-v1-$it", "receive-1") }))

            val sealed = writer.interactionEnded(receiveState("receive-1")).getOrThrow()!!
            val record = sealed.record

            assertEquals(interactionRecordId("receive-1"), record.recordId)
            assertEquals(WalletInteractionRecordKind.RECEIVED, record.kind)
            assertEquals(WalletRecordOutcome.STORED, record.outcome)
            assertEquals(WalletRecordEntryKind.LINK, record.entry?.kind)
            assertEquals("kw1c", record.partyId)
            val credential = record.credentials.single()
            assertEquals(listOf("adl-v1-1", "adl-v1-2", "adl-v1-3"), credential.instances.map { it.instanceId })
            assertEquals("ADL achievement", credential.face?.name)
            assertEquals(WalletRecordValueCapture.SEALED, credential.claims.capture)
            assertEquals(setOf("assessment_result", "level", "student_number"), credential.claims.claims.map { it.path.single() }.toSet())
            assertEquals("Assessment result", credential.claims.claims.first { it.path == listOf("assessment_result") }.label)
            assertTrue(credential.claims.sealedValues!!.isNotBlank())
            assertTrue("Passed with distinction" !in WalletRecordChainHasher.canonical(record), "claim values must not be stored in the clear")

            val opened = snapshotter.open(UNIT, record.recordId, credential).getOrThrow()
            assertEquals(ADL_VALUES, opened)
            // The envelope is bound to its record: opening it under another record fails.
            assertTrue(snapshotter.open(UNIT, "interaction:other", credential).isErr)

            val contact = parties.get(UNIT, "kw1c").getOrThrow()!!
            assertEquals(setOf(WalletCounterpartyRole.ISSUER), contact.roles)
            assertTrue(contact.sources.any { it.kind == WalletPartySourceKind.FEDERATION_ENTITY_METADATA && it.vouchedBy == "IedereenZorgt" })
            assertTrue(contact.identifiers.any { it.type == WalletPartyIdentifierTypes.FEDERATION_ENTITY && it.value == "https://kw1c.example" })

            // A second terminal save of the same session does not write a second record.
            assertEquals(sealed.seal, writer.interactionEnded(receiveState("receive-1")).getOrThrow()!!.seal)
        }

    @Test
    fun aPresentationRecordsTheInstanceDisclosedClaimsPurposeAndCertificate() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = (1..2).map { instance("adl", "adl-v1-$it", "receive-1") }))
            writer.interactionEnded(receiveState("receive-1")).getOrThrow()
            val presented = credentials.records.getValue("adl").let { record ->
                record.copy(instances = listOf(instance("adl", "adl-v1-1", "receive-1", presentedIn = "share-1"), record.instances[1]))
            }
            credentials.putCredential(UNIT, presented)
            clock.advance(60)

            val record = writer.interactionEnded(shareState("share-1", WalletInteractionStatus.Completed)).getOrThrow()!!.record

            assertEquals(WalletInteractionRecordKind.SHARED, record.kind)
            assertEquals(WalletRecordOutcome.DELIVERED, record.outcome)
            assertEquals(WalletRecordEntryKind.QR_CODE, record.entry?.kind)
            assertEquals("Recognition of prior learning", record.purpose?.text)
            assertEquals(listOf(interactionRecordId("receive-1")), record.references.previousRecordIds)
            val credential = record.credentials.single()
            assertEquals(listOf("adl-v1-1"), credential.instances.map { it.instanceId })
            assertEquals(listOf(listOf("assessment_result"), listOf("level")), credential.claims.claims.map { it.path })
            assertEquals(
                mapOf("assessment_result" to JsonPrimitive("Passed with distinction"), "level" to JsonPrimitive("Niveau 3")),
                snapshotter.open(UNIT, record.recordId, credential).getOrThrow(),
            )
            assertEquals("x509_san_dns:verifier.example", record.technical.clientId)
            assertEquals(listOf("adl"), record.technical.queryIds)

            val contact = WalletContactResolver.resolve(parties.get(UNIT, "brabantzorg").getOrThrow()!!)
            // The certificate is vouched for by its CA and wins over the self-declared client name.
            assertEquals("Sphereon ID Tech", contact.displayName?.value)
            assertEquals(WalletPartySourceKind.X509_CERTIFICATE, contact.displayName?.source)
            assertEquals("https://brabantzorg.example/privacy-wallet", contact.privacyPolicy?.value)
            assertEquals(false, contact.privacyPolicy?.vouched)
            assertEquals("Amsterdam, North Holland, NL", contact.locations.single().value)
            assertEquals("https://brabantzorg.example/logo.svg", contact.logo.uri)
            assertEquals(WalletPartySourceKind.CLIENT_METADATA, contact.logo.source)
            assertTrue(contact.identifiers.any { it.type == WalletPartyIdentifierTypes.X509 && it.value == certificateThumbprint(TEST_CERTIFICATE) })

            val card = WalletCardHistoryProjector.project(UNIT, "adl", records.collect(WalletInteractionRecordQuery(UNIT, credentialRecordId = "adl", order = WalletRecordOrder.OLDEST_FIRST, limit = 50)).getOrThrow())!!
            val version = card.versions.single()
            assertEquals(WalletCardInstanceState.USED, version.instances.first { it.instanceId == "adl-v1-1" }.state)
            assertEquals(WalletCardInstanceState.AVAILABLE, version.instances.first { it.instanceId == "adl-v1-2" }.state)
            assertEquals("brabantzorg", card.relyingParties.single().partyId)
            assertEquals("adl-v1-1", card.relyingParties.single().instanceId)
        }

    @Test
    fun shouldSealOnlyDisclosedClaimsAndCountPossibleUseWithoutSuccessfulShares() = runTest {
        credentials.putCredential(UNIT, adlRecord(instances = (1..3).map { instance("adl", "i-$it", "receive") }))
        writer.interactionEnded(receiveState("receive")).getOrThrow()
        val enabled = DefaultWalletInteractionRecordWriter(records, snapshotter, clock = clock, credentialStore = credentials, deliveryOutcomesEnabled = true)
        val cases = listOf(PresentationDelivery.REFUSED to WalletRecordOutcome.REFUSED, PresentationDelivery.UNCONFIRMED to WalletRecordOutcome.UNCONFIRMED)
        cases.forEachIndexed { index, (delivery, outcome) ->
            val id = "i-${index + 1}"
            val submission = PresentationSubmission(delivery, "verifier", mapOf("adl" to listOf("adl")), mapOf("adl" to listOf(id)))
            val state = shareState("share-$id", WalletInteractionStatus.Failed).copy(presentationSubmission = submission)
            val record = assertNotNull(enabled.interactionEnded(state).getOrThrow()).record
            assertEquals(WalletInteractionRecordKind.FAILED, record.kind)
            assertEquals(outcome, record.outcome)
            val card = record.credentials.single()
            assertEquals(id, card.instances.single().instanceId)
            assertEquals(setOf("assessment_result", "level"), snapshotter.open(UNIT, record.recordId, card).getOrThrow().keys)
            assertEquals(record, enabled.interactionEnded(state).getOrThrow()?.record)
            assertEquals(1, credentials.records.getValue("adl").instances[index].bindingRefs.size)
        }
        val events = records.collect(WalletInteractionRecordQuery(UNIT, credentialRecordId = "adl", order = WalletRecordOrder.OLDEST_FIRST, limit = 50)).getOrThrow()
        val history = assertNotNull(WalletCardHistoryProjector.project(UNIT, "adl", events))
        assertTrue(history.relyingParties.isEmpty())
        assertEquals(listOf(WalletCardInstanceState.USED, WalletCardInstanceState.USED, WalletCardInstanceState.AVAILABLE), history.versions.single().instances.map { it.state })
    }

    @Test
    fun shouldDistinguishAbsentEvidenceFromProvenNonTransmission() = runTest {
        credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "i-1", "receive"))))
        val old = assertNotNull(writer.interactionEnded(shareState("old", WalletInteractionStatus.Failed)).getOrThrow()).record
        assertEquals(WalletRecordOutcome.FAILED, old.outcome)
        val decoded = WalletRecordChainHasher.decode(WalletRecordChainHasher.canonical(old))
        assertEquals(old, decoded)
        assertTrue(!decoded.provenNotSent)
        val state = shareState("preflight", WalletInteractionStatus.Failed).copy(presentationSubmission = PresentationSubmission(PresentationDelivery.NOT_SENT))
        val record = assertNotNull(writer.interactionEnded(state).getOrThrow()).record
        assertTrue(record.provenNotSent)
        assertEquals(WalletRecordOutcome.FAILED, record.outcome)
        assertTrue(record.credentials.all { it.claims.sealedValues == null && it.instances.isEmpty() })
    }

    @Test
    fun shouldPreserveDeliveryWhileRepairingLocalBindingAndReadingCompatibleOutcomes() = runTest {
        credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "i-1", "receive"))))
        val repairing = DefaultWalletInteractionRecordWriter(records, snapshotter, clock = clock, credentialStore = credentials)
        val evidence = PresentationSubmission(PresentationDelivery.DELIVERED, "verifier", mapOf("adl" to listOf("adl")), mapOf("adl" to listOf("i-1")))
        val state = shareState("repair", WalletInteractionStatus.Failed).copy(presentationSubmission = evidence)
        val delivered = assertNotNull(repairing.interactionEnded(state).getOrThrow()).record
        assertEquals(WalletRecordOutcome.DELIVERED, delivered.outcome)
        assertEquals(WalletInteractionRecordKind.SHARED, delivered.kind)
        val uncertain = shareState("uncertain", WalletInteractionStatus.Failed).copy(presentationSubmission = evidence.copy(delivery = PresentationDelivery.UNCONFIRMED))
        val compatible = assertNotNull(repairing.interactionEnded(uncertain).getOrThrow()).record
        assertEquals(WalletRecordOutcome.FAILED, compatible.outcome)
        assertEquals(WalletRecordOutcome.UNCONFIRMED, compatible.deliveryOutcome)
    }

    @Test
    fun aDeclinedRequestKeepsWhatWasAskedButNoValues() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))

            val record = writer.interactionEnded(shareState("share-2", WalletInteractionStatus.Cancelled, selected = false)).getOrThrow()!!.record

            assertEquals(WalletInteractionRecordKind.DECLINED, record.kind)
            assertEquals(WalletRecordOutcome.DECLINED, record.outcome)
            val credential = record.credentials.single()
            assertTrue(credential.instances.isEmpty())
            assertEquals(WalletRecordValueCapture.NOT_CAPTURED, credential.claims.capture)
            assertEquals(2, credential.claims.claims.size)
        }

    @Test
    fun lifecycleEventsBuildVersionsAndInstancesAndSurviveDeletion() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = (1..2).map { instance("adl", "adl-v1-$it", "receive-1") }))
            writer.interactionEnded(receiveState("receive-1")).getOrThrow()
            clock.advance(10)
            credentials.putCredential(UNIT, credentials.records.getValue("adl").let { it.copy(instances = it.instances + instance("adl", "adl-v2-1", "refresh-1")) })
            val refresh = writer.interactionEnded(receiveState("refresh-1")).getOrThrow()!!.record
            assertEquals(WalletInteractionRecordKind.REFRESHED, refresh.kind)
            assertEquals(listOf(interactionRecordId("receive-1")), refresh.references.previousRecordIds)

            clock.advance(10)
            val statusResolver =
                object : WalletCredentialStatusResolver {
                    override suspend fun resolve(
                        record: CredentialRecord,
                        instance: CredentialInstance,
                    ): IdkResult<WalletCredentialStatusObservation?, IdkError> =
                        Ok(WalletCredentialStatusObservation(WalletCredentialStatusValue.REVOKED, "https://kw1c.example/status/1", 7))
                }
            val check = CredentialStatusScheduledCheck(credentials, statusResolver, records, writer, clock)
            val run = check.run(UNIT).getOrThrow()
            assertEquals(1, run.recordIds.size)
            // The same status is not recorded twice.
            assertTrue(check.run(UNIT).getOrThrow().recordIds.isEmpty())

            clock.advance(10)
            val envelope = credentials.getCredentialEnvelope(UNIT, "adl").getOrThrow()!!
            val deletion =
                writer.recordDeletion(envelope, WalletRecordApprover(principal = "marieke", displayName = "Marieke Bos"), clock.now().epochSeconds).getOrThrow()
            assertEquals(WalletInteractionRecordKind.DELETED, deletion.record.kind)
            assertEquals("kw1c", deletion.record.partyId)
            credentials.deleteCredential(UNIT, "adl").getOrThrow()

            val card =
                WalletCardHistoryProjector.project(
                    UNIT,
                    "adl",
                    records.collect(WalletInteractionRecordQuery(UNIT, credentialRecordId = "adl", order = WalletRecordOrder.OLDEST_FIRST, limit = 50)).getOrThrow(),
                )!!
            assertTrue(card.deleted)
            assertEquals("ADL achievement", card.face?.name)
            assertEquals(listOf(2, 1), card.versions.map { it.number })
            assertTrue(card.versions.all { it.state == WalletCardVersionState.DELETED })
            assertEquals(WalletCredentialStatusValue.REVOKED, card.versions.first().status)
            assertEquals(interactionRecordId("receive-1"), card.versions.last().versionId)
            assertEquals(interactionRecordId("refresh-1"), card.versions.last().replacedByVersionId)
            assertTrue(card.versions.flatMap { it.instances }.all { it.state == WalletCardInstanceState.DELETED })
            assertTrue(records.verify(UNIT).getOrThrow().intact)
        }

    @Test
    fun theStatusCheckRecordsExpiryOnce() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1", validUntil = Instant.fromEpochSeconds(1_793_000_050)))))
            writer.interactionEnded(receiveState("receive-1")).getOrThrow()
            clock.advance(100)
            val check = CredentialStatusScheduledCheck(credentials, noStatus, records, writer, clock)

            val first = check.run(UNIT).getOrThrow()
            val second = check.run(UNIT).getOrThrow()

            assertEquals(1, first.recordIds.size)
            assertTrue(second.recordIds.isEmpty())
            val expired = records.get(UNIT, first.recordIds.single()).getOrThrow()!!.record
            assertEquals(WalletInteractionRecordKind.EXPIRED, expired.kind)
            assertEquals(1_793_000_050, expired.occurredAtEpochSeconds)
        }

    private val noStatus =
        object : WalletCredentialStatusResolver {
            override suspend fun resolve(
                record: CredentialRecord,
                instance: CredentialInstance,
            ): IdkResult<WalletCredentialStatusObservation?, IdkError> = Ok(null)
        }

    @Test
    fun aNewVersionThatReplacedTheOldInstancesIsARefresh() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            writer.interactionEnded(receiveState("receive-1")).getOrThrow()
            clock.advance(10)
            // The store kept only the new instance of the same credential record.
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v2-1", "refresh-1"))))

            val refresh = writer.interactionEnded(receiveState("refresh-1")).getOrThrow()!!.record

            assertEquals(WalletInteractionRecordKind.REFRESHED, refresh.kind)
            assertEquals(listOf(interactionRecordId("receive-1")), refresh.references.previousRecordIds)
        }

    @Test
    fun aNewVersionUnderANewRecordLinksToTheRecordItReplaced() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            writer.interactionEnded(receiveState("receive-1")).getOrThrow()
            clock.advance(10)
            // The issuer's new version replaced the old record: same issuer, configuration and subject.
            credentials.records.remove("adl")
            credentials.putCredential(UNIT, adlRecord(id = "adl-2", instances = listOf(instance("adl-2", "adl-v2-1", "refresh-1"))))

            val refresh = writer.interactionEnded(receiveState("refresh-1", credentialId = "adl-2")).getOrThrow()!!.record

            assertEquals(WalletInteractionRecordKind.REFRESHED, refresh.kind)
            assertEquals(listOf(interactionRecordId("receive-1")), refresh.references.previousRecordIds)
            assertNotNull(refresh.credentials.single().lineage)
        }

    @Test
    fun aCardForAnotherSubjectOrAfterADeletionIsNotARefresh() =
        runTest {
            credentials.putCredential(UNIT, adlRecord(instances = listOf(instance("adl", "adl-v1-1", "receive-1"))))
            writer.interactionEnded(receiveState("receive-1")).getOrThrow()
            clock.advance(10)
            val envelope = credentials.getCredentialEnvelope(UNIT, "adl").getOrThrow()!!
            writer.recordDeletion(envelope, WalletRecordApprover(principal = "marieke"), clock.now().epochSeconds).getOrThrow()
            credentials.deleteCredential(UNIT, "adl").getOrThrow()
            clock.advance(10)
            credentials.putCredential(UNIT, adlRecord(id = "adl-2", instances = listOf(instance("adl-2", "adl-v2-1", "receive-2"))))

            val afterDeletion = writer.interactionEnded(receiveState("receive-2", credentialId = "adl-2")).getOrThrow()!!.record
            assertEquals(WalletInteractionRecordKind.RECEIVED, afterDeletion.kind)

            clock.advance(10)
            credentials.putCredential(UNIT, adlRecord(id = "adl-3", instances = listOf(instance("adl-3", "adl-v3-1", "receive-3")), subject = "did:example:other"))
            val otherSubject = writer.interactionEnded(receiveState("receive-3", credentialId = "adl-3")).getOrThrow()!!.record
            assertEquals(WalletInteractionRecordKind.RECEIVED, otherSubject.kind)
        }

    private fun receiveState(
        sessionId: String,
        credentialId: String = "adl",
    ): WalletInteractionState {
        val issuer =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.ISSUER,
                identifier = "https://kw1c.example/oid4vci",
                displayName = "KW1C",
                displayNameSource = WalletAttributeSource(WalletAttributeSourceKind.SELF_ASSERTED),
                logoUri = "https://kw1c.example/logo.svg",
                partyId = "kw1c",
            )
        return WalletInteractionState(
            sessionId = WalletInteractionSessionId(sessionId),
            walletUnitId = UNIT,
            status = WalletInteractionStatus.Completed,
            flowKind = WalletInteractionFlowKind.CredentialReceive,
            protocol = WalletProtocol.OID4VCI,
            entryPoint = WalletEntryPointSummary(WalletEntryPointKind.HTTPS_LINK, scheme = "https"),
            counterparty = issuer,
            trust =
                WalletCounterpartyTrustSummary(
                    counterparty = issuer,
                    status = WalletTrustStatus.TRUSTED,
                    sources = listOf(WalletTrustSource(WalletTrustSourceType.OPENID_FEDERATION, "https://iedereenzorgt.example")),
                    trustChain =
                        WalletTrustChain(
                            hops =
                                listOf(
                                    WalletTrustChainHop("https://kw1c.example", WalletTrustChainHopPosition.LEAF, "KW1C", assertedBy = "IedereenZorgt"),
                                    WalletTrustChainHop("https://iedereenzorgt.example", WalletTrustChainHopPosition.ANCHOR, "IedereenZorgt"),
                                ),
                            links = WalletTrustChainLinks.VERIFIED,
                            trustMarks = listOf("Erkende onderwijsinstelling"),
                        ),
                    organisation =
                        WalletCounterpartyOrganisation(
                            name = "Koning Willem I College",
                            website = "https://www.kw1c.example",
                            contacts = listOf("diplomas@kw1c.example"),
                            attestedBy = "IedereenZorgt",
                        ),
                ),
            receivedCredentialPreview = listOf(WalletCredentialPreview(id = credentialId, name = "ADL achievement")),
            terminal = true,
        )
    }

    @Test
    fun receivingAnAlreadyRevokedCredentialRecordsStatusChangeAndUpdatesStore() =
        runTest {
            val pointer =
                com.sphereon.wallet.credential.CredentialStatusPointer(
                    mechanism = com.sphereon.wallet.credential.CredentialStatusPointer.TOKEN_STATUS_LIST,
                    uri = "https://issuer.example/status/1",
                    index = 42,
                )
            val baseRecord = adlRecord(instances = listOf(instance("adl", "inst-revoked", "s-revoked").copy(statusPointers = listOf(pointer))))
            credentials.putCredential(UNIT, baseRecord)
            val revokedResolver =
                object : WalletCredentialStatusResolver {
                    override suspend fun resolve(
                        record: CredentialRecord,
                        instance: CredentialInstance,
                    ): IdkResult<WalletCredentialStatusObservation?, IdkError> =
                        Ok(WalletCredentialStatusObservation(WalletCredentialStatusValue.REVOKED, pointer.uri, pointer.index))
                }
            val writerWithStatus =
                DefaultWalletInteractionRecordWriter(
                    records = records,
                    snapshotter = snapshotter,
                    partySources = parties,
                    clock = clock,
                    statusResolver = revokedResolver,
                    credentialStore = credentials,
                )

            writerWithStatus.interactionEnded(receiveState("s-revoked")).getOrThrow()

            val listed = records.list(WalletInteractionRecordQuery(UNIT, credentialRecordId = "adl")).getOrThrow().records
            assertEquals(2, listed.size)
            assertEquals(WalletInteractionRecordKind.STATUS_CHANGED, listed.first().record.kind)
            assertEquals(WalletRecordOutcome.REVOKED, listed.first().record.outcome)
            assertEquals(WalletCredentialStatusValue.REVOKED, listed.first().record.statusChange?.to)

            val stored = credentials.getCredential(UNIT, "adl").getOrThrow()!!
            assertEquals(com.sphereon.wallet.credential.CredentialLifecycleState.REVOKED, stored.instances.single().lifecycleState)
            assertEquals("REVOKED", stored.instances.single().status?.status)
            assertEquals(pointer.uri, stored.instances.single().status?.source)
        }

    private fun shareState(
        sessionId: String,
        status: WalletInteractionStatus,
        selected: Boolean = true,
    ): WalletInteractionState {
        val verifier =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.VERIFIER,
                identifier = "x509_san_dns:verifier.example",
                displayName = "BrabantZorg verifier",
                displayNameSource = WalletAttributeSource(WalletAttributeSourceKind.SELF_ASSERTED),
                logoUri = "https://brabantzorg.example/logo.svg",
                partyId = "brabantzorg",
                metadata = mapOf("client_id_scheme" to "X509_SAN_DNS", "response_uri" to "https://brabantzorg.example/response"),
                detail =
                    WalletCounterpartyDetail(
                        privacyPolicyUri = WalletAttributedString("https://brabantzorg.example/privacy-wallet", WalletAttributeSource(WalletAttributeSourceKind.SELF_ASSERTED)),
                    ),
            )
        val claims = listOf(WalletRequestedClaim(listOf(JsonPrimitive("assessment_result"))), WalletRequestedClaim(listOf(JsonPrimitive("level"))))
        return WalletInteractionState(
            sessionId = WalletInteractionSessionId(sessionId),
            walletUnitId = UNIT,
            status = status,
            flowKind = WalletInteractionFlowKind.CredentialPresent,
            protocol = WalletProtocol.OID4VP,
            entryPoint = WalletEntryPointSummary(WalletEntryPointKind.RAW_QR, scheme = "openid4vp"),
            counterparty = verifier,
            trust =
                WalletCounterpartyTrustSummary(
                    counterparty = verifier,
                    status = WalletTrustStatus.TRUSTED,
                    sources = listOf(WalletTrustSource(WalletTrustSourceType.X509, "verifier.example")),
                    clientAuthentication =
                        WalletCounterpartyClientAuthentication(
                            scheme = WalletCounterpartyClientAuthentication.SCHEME_X509_SAN_DNS,
                            identifier = "verifier.example",
                            certificateChain = listOf(TEST_CERTIFICATE),
                        ),
                ),
            credentialSelection =
                WalletCredentialSelectionRequest(
                    requirements =
                        listOf(
                            WalletCredentialRequirement(
                                id = "adl",
                                candidateCredentialIds = listOf("adl"),
                                requestedClaims = claims,
                                candidateDisclosures = listOf(WalletCandidateDisclosure("adl", claims)),
                            ),
                        ),
                    satisfiable = true,
                    purpose =
                        WalletRegisteredPurpose(
                            intendedUseIdentifier = "rpl",
                            purpose = listOf(WalletMultiLangString("en", "Recognition of prior learning")),
                            source = WalletAttributeSource(WalletAttributeSourceKind.REGISTRAR_REGISTERED, authority = "Registrar"),
                        ),
                ),
            disclosure = WalletDisclosureSummary(verifier = verifier, selectedCredentialIds = if (selected) listOf("adl") else emptyList()),
            terminal = true,
        )
    }
}
