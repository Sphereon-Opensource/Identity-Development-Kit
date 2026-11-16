/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.fileimport

import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialReceiptChannel
import com.sphereon.wallet.credential.CredentialSealStatus
import com.sphereon.wallet.credential.CredentialValidityState
import com.sphereon.wallet.credential.ProfileValidationLevel
import com.sphereon.wallet.credential.SealChainTrust
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCredentialReceiptChannel
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletEntryPointKind
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletProfileValidationLevel
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletProtocolMatchStrength
import com.sphereon.wallet.interaction.WalletSealChainTrust
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonNull
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

class EuropassEdcImportAdapterTest {
    private val sealer = EuropassTestSealer()

    @Test
    fun canHandleOnlyTheEuropassFileEntryPoint() = runTest {
        val adapter = adapter(InMemoryCredentialStore())

        assertEquals(WalletProtocolMatchStrength.STRONG, adapter.canHandle(fileEntryPoint("{}")).strength)
        assertEquals(WalletProtocol.CUSTOM, adapter.capability.protocol)
        assertEquals(
            WalletProtocolMatchStrength.NONE,
            adapter.canHandle(WalletEntryPoint.parsed("something-else", JsonNull)).strength,
        )
        assertEquals(WalletProtocolMatchStrength.NONE, adapter.canHandle(WalletEntryPoint.rawQr("openid-credential-offer://x")).strength)
    }

    @Test
    fun sealedEuropassFileIsReviewedThenStoredWithItsReceipt() = runTest {
        val store = InMemoryCredentialStore()
        val trust = RecordingTrustResolver.admittedBy("eu-education")
        val adapter = adapter(store)
        val context = importContext("europass-import-accepted", trust)
        val fileText = sealer.seal(europassCredential())

        val review = adapter.start(context, fileEntryPoint(fileText)).state

        assertEquals(WalletInteractionStatus.CredentialPreview, review.status)
        assertEquals(WalletCounterpartyRole.ISSUER, review.counterparty?.role)
        assertEquals("did:ebsi:zTestUniversity", review.counterparty?.identifier)
        assertEquals("Master of Data Literacy", review.credentialPreview.single().name)
        assertNull(review.credentialPreview.single().receipt, "a preview never carries a receipt")
        assertTrue(store.records.isEmpty(), "nothing is stored before the holder accepts")
        val asked = trust.requests.single()
        assertEquals(sealer.x5c, asked.certificateChain, "the seal chain is what the trust resolver judges")
        assertEquals(WalletProtocol.CUSTOM, asked.protocol)
        assertEquals(WalletCounterpartyRole.ISSUER, asked.counterparty.role)

        val done = adapter.handle(context, review, WalletInteractionAction.continueFlow())

        assertEquals(WalletInteractionStatus.Completed, done.status)
        assertTrue(done.terminal)
        val record = store.records.values.single()
        val instance = record.instances.single()
        assertEquals(CredentialFormat.JADES_VC_JSON, record.format)
        assertEquals(CredentialFormat.JADES_VC_JSON, instance.format)
        assertEquals(fileText, instance.raw, "the exact file text is stored")
        assertNull(record.issuanceProvenance)
        val receipt = assertNotNull(instance.receipt)
        assertEquals(CredentialReceiptChannel.FILE_IMPORT, receipt.channel)
        assertEquals(sha256Hex(fileText), receipt.sha256)
        assertEquals("elm-edc", receipt.profile?.id)
        assertEquals("3.3", receipt.profile?.version)
        assertEquals(ProfileValidationLevel.STRUCTURAL, receipt.profile?.validation)
        assertEquals(listOf("SHACL validation not applied: http://data.europa.eu/snb/model/ap/edc-generic-full"), receipt.profile?.notes)
        val seal = assertNotNull(receipt.seal)
        assertTrue(seal.signatureValid)
        assertEquals("B-B", seal.level)
        assertEquals(SealChainTrust.TRUSTED, seal.chainTrust)
        assertEquals("eu-education", seal.trustSource)
        assertEquals(Instant.parse("2025-02-12T12:09:45Z"), seal.signingTime)

        val received = done.receivedCredentialPreview.single()
        assertEquals(record.id, received.id)
        assertEquals(CredentialFormat.JADES_VC_JSON.value, received.format)
        val shown = assertNotNull(received.receipt)
        assertEquals(WalletCredentialReceiptChannel.FILE_IMPORT, shown.channel)
        assertEquals(sha256Hex(fileText), shown.sha256)
        assertEquals(WalletProfileValidationLevel.STRUCTURAL, shown.profile?.validation)
        assertEquals(true, shown.seal?.signatureValid)
        assertEquals(WalletSealChainTrust.TRUSTED, shown.seal?.chainTrust)
        assertEquals("eu-education", shown.seal?.trustSource)
        assertEquals("B-B", shown.seal?.level)
    }

    @Test
    fun chainTrustIsReportedApartFromTheSeal() = runTest {
        val untrusted = importAndAccept(RecordingTrustResolver.notAdmitted())
        assertTrue(untrusted.signatureValid)
        assertEquals(SealChainTrust.UNTRUSTED, untrusted.chainTrust)
        assertNull(untrusted.trustSource)

        val unevaluated = importAndAccept(RecordingTrustResolver.unresolved())
        assertTrue(unevaluated.signatureValid)
        assertEquals(SealChainTrust.NOT_EVALUATED, unevaluated.chainTrust)
        assertNull(unevaluated.trustSource)

        val defaultResolver = importAndAccept(WalletCounterpartyTrustResolver.unresolved)
        assertEquals(SealChainTrust.NOT_EVALUATED, defaultResolver.chainTrust)
    }

    @Test
    fun tamperedPayloadIsRefusedAsAnInvalidSeal() = runTest {
        val sealed = sealer.seal(europassCredential())
        val tampered = sealed.replace("Master of Data Literacy", "Doctor of Data Literacy")

        assertRefused(tampered, JadesSealedCredentialImporter.RULE_SIGNATURE_INVALID)
    }

    @Test
    fun encodedPayloadIsRefused() = runTest {
        assertRefused(sealer.seal(europassCredential(), unencodedPayload = false), JadesSealedCredentialImporter.RULE_UNENCODED_PAYLOAD)
    }

    @Test
    fun fileThatIsNotAJadesGeneralSerializationIsRefused() = runTest {
        assertRefused(europassCredential(), JadesSealedCredentialImporter.RULE_SERIALIZATION)
        assertRefused("not json at all", JadesSealedCredentialImporter.RULE_SERIALIZATION)
    }

    @Test
    fun wrongPayloadContextIsRefused() = runTest {
        val credential = europassCredential(
            mapOf("@context" to """["https://www.w3.org/2018/credentials/v1","https://data.europa.eu/snb/model/context/edc-ap"]"""),
        )

        assertRefused(sealer.seal(credential), "elm.context")
    }

    @Test
    fun credentialWithoutTheEuropeanDigitalCredentialTypeIsRefused() = runTest {
        val credential = europassCredential(mapOf("type" to """["VerifiableCredential"]"""))

        assertRefused(sealer.seal(credential), JadesSealedCredentialImporter.RULE_EDC_TYPE_MISSING)
    }

    @Test
    fun accreditedCredentialImportsWithTheAccreditedShapeNamedInItsReceipt() = runTest {
        val store = InMemoryCredentialStore()
        val adapter = adapter(store)
        val context = importContext("europass-import-accredited", RecordingTrustResolver.unresolved())
        val fileText = sealer.seal(
            europassCredential(mapOf("credentialSchema" to """[{"id":"http://data.europa.eu/snb/model/ap/edc-accredited","type":"ShaclValidator2017"}]""")),
        )

        val review = adapter.start(context, fileEntryPoint(fileText)).state
        adapter.handle(context, review, WalletInteractionAction.continueFlow())

        val receipt = assertNotNull(store.records.values.single().instances.single().receipt)
        assertEquals(ProfileValidationLevel.STRUCTURAL, receipt.profile?.validation)
        assertEquals(listOf("SHACL validation not applied: http://data.europa.eu/snb/model/ap/edc-accredited"), receipt.profile?.notes)
        assertEquals(sha256Hex(fileText), receipt.sha256)
    }

    @Test
    fun credentialWithoutAnAcceptedEdcShaclSchemaIsRefused() = runTest {
        val credential = europassCredential(
            mapOf("credentialSchema" to """[{"id":"http://data.europa.eu/snb/model/ap/edc-generic-no-cv","type":"ShaclValidator2017"}]"""),
        )

        assertRefused(sealer.seal(credential), "elm.credential_schema")
    }

    @Test
    fun expiredCredentialIsStoredAndReadsAsExpired() = runTest {
        val store = InMemoryCredentialStore()
        val adapter = adapter(store)
        val context = importContext("europass-import-expired", RecordingTrustResolver.unresolved())
        val credential = europassCredential(mapOf("expirationDate" to "\"2025-06-30T00:00:00Z\""))

        val review = adapter.start(context, fileEntryPoint(sealer.seal(credential))).state
        assertEquals(WalletInteractionStatus.CredentialPreview, review.status, "an expired credential is not refused")
        val done = adapter.handle(context, review, WalletInteractionAction.continueFlow())

        assertEquals(WalletInteractionStatus.Completed, done.status)
        val record = store.records.values.single()
        val now = Clock.System.now()
        assertEquals(Instant.parse("2025-06-30T00:00:00Z"), record.instances.single().validity.validUntil)
        assertEquals(CredentialValidityState.EXPIRED, record.instances.single().validity.stateAt(now))
        assertEquals(CredentialValidityState.EXPIRED, record.metadata(now).lifecycleSummary.validityState)
        assertNull(record.presentableInstance(now), "an expired credential is never offered for presentation")
    }

    @Test
    fun declineStoresNothingAndForgetsTheFile() = runTest {
        val store = InMemoryCredentialStore()
        val privateStore = InMemoryPrivateSessionStore()
        val adapter = adapter(store)
        val context = importContext("europass-import-declined", RecordingTrustResolver.unresolved(), privateStore)

        val review = adapter.start(context, fileEntryPoint(sealer.seal(europassCredential()))).state
        val done = adapter.handle(context, review, WalletInteractionAction.decline())

        assertEquals(WalletInteractionStatus.Cancelled, done.status)
        assertTrue(store.records.isEmpty())
        assertNull(privateStore.get(context.sessionId, EuropassEdcImportAdapter.ADAPTER_ID))
    }

    @Test
    fun continueOutsideTheReviewIsNotAllowed() = runTest {
        val adapter = adapter(InMemoryCredentialStore())
        val context = importContext("europass-import-not-allowed", RecordingTrustResolver.unresolved())
        val review = adapter.start(context, fileEntryPoint(sealer.seal(europassCredential()))).state

        val rejected = adapter.handle(context, review.copy(status = WalletInteractionStatus.TrustReview), WalletInteractionAction.continueFlow())

        assertEquals(WalletInteractionFailureCodes.FILE_IMPORT_ACTION_NOT_ALLOWED, rejected.error?.code)
    }

    private suspend fun importAndAccept(trust: WalletCounterpartyTrustResolver): CredentialSealStatus {
        val store = InMemoryCredentialStore()
        val adapter = adapter(store)
        val context = importContext("europass-import-trust-${trust.hashCode()}", trust)
        val review = adapter.start(context, fileEntryPoint(sealer.seal(europassCredential()))).state
        adapter.handle(context, review, WalletInteractionAction.continueFlow())
        return assertNotNull(store.records.values.single().instances.single().receipt?.seal)
    }

    private suspend fun assertRefused(fileText: String, rule: String) {
        val store = InMemoryCredentialStore()
        val diagnostics = RecordingDiagnostics()
        val context = importContext("europass-import-refused-${rule.hashCode()}", RecordingTrustResolver.unresolved(), diagnostics = diagnostics)

        val state: WalletInteractionState = adapter(store).start(context, fileEntryPoint(fileText)).state

        assertEquals(WalletInteractionStatus.Failed, state.status)
        assertTrue(state.terminal)
        assertEquals(WalletInteractionFailureCodes.FILE_IMPORT_REJECTED, state.error?.code)
        assertEquals(rule, state.error?.arguments?.get("rule"), "refusal reason: ${state.error?.arguments?.get("reason")}")
        assertTrue(state.error?.arguments?.get("reason").orEmpty().isNotBlank())
        assertEquals(rule, diagnostics.warnings.single().second["rule"])
        assertTrue(store.records.isEmpty(), "a refused file is never stored")
    }

    private fun adapter(store: InMemoryCredentialStore) =
        EuropassEdcImportAdapter(JadesSealedCredentialImporter(productionSealVerifier(), store))

    private fun fileEntryPoint(fileText: String) =
        WalletEntryPoint(kind = WalletEntryPointKind.PARSED_OBJECT, raw = fileText, parsedType = EuropassEdcImportAdapter.PARSED_TYPE)
}
