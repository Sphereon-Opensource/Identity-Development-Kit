/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.credential.claims.mapper.api.resolver.CredentialClaimResolver
import com.sphereon.credential.claims.mapper.impl.mapper.ClaimsMappingServiceImpl
import com.sphereon.credential.claims.mapper.impl.resolver.W3cVcClaimResolver
import com.sphereon.crypto.dataintegrity.eddsardfc2022.EddsaRdfc2022Cryptosuite
import com.sphereon.crypto.dataintegrity.model.DataIntegrityProof
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.LinkedDataDocument
import com.sphereon.jsonld.loader.BuiltInContextLinkedDataDocumentLoader
import com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.jsonld.processor.JsonLdProcessor
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.ClientMetadata
import com.sphereon.openid.oid4vp.common.VpFormatInfo
import com.sphereon.openid.oid4vp.dcql.ClaimsPathPointer
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.typeValueAlternatives
import com.sphereon.openid.oid4vp.dcql.w3cVcMeta
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.SelectedCredential
import com.sphereon.openid.oid4vp.holder.VerifierInfo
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
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletProtocolExecutor
import com.sphereon.wallet.interaction.WalletSecurityGate
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * DCQL matching of an Open Badges 3.0 credential (VCDM 2.0, Data Integrity eddsa-rdfc-2022) in the wallet store, with
 * the query exactly as a verifier sent it (resources `ob3-presentation/`). Clauses of OpenID4VP 1.0 Final:
 *
 * - 6.1: `format` takes an identifier from Appendix B; Appendix B lets other specifications or deployments define
 *   identifiers for formats it does not cover. B.1.3.2.1 defines `ldp_vc` for credentials compliant to [VC_DATA], which
 *   section 17 pins to VCDM 1.1, so a VCDM 2.0 Data Integrity credential is not an `ldp_vc`; this stack queries it with
 *   the media type identifier `vc` (CredentialFormat.VC).
 * - B.1.1: `type_values` lists alternatives of fully expanded type IRIs, after applying the credential's `@context`; a
 *   credential matches when its expanded types contain every type of at least one alternative.
 * - B.1.2 and 7.1.1: claims paths start at the credential root; a string selects a key of an object, null every element
 *   of an array, a non-negative integer one element; a component that does not fit the selected value, or an empty
 *   selection, is an error, and the claim is then not available.
 * - B.1.3.2.5: the presentation proof carries `challenge` = request nonce and `domain` = client identifier.
 */
class Oid4vpOpenBadgeDcqlMatchingTest {
    private val json = Json { ignoreUnknownKeys = true }
    private val verifiableCredential = "https://www.w3.org/2018/credentials#VerifiableCredential"
    private val openBadgeCredential = "https://purl.imsglobal.org/spec/vc/ob/vocab.html#OpenBadgeCredential"
    private val outcomeMappingContextIri = "https://issuer.example/outcome-mapping/v1/context.jsonld"
    private val clientId = "decentralized_identifier:did:web:verifier.example"

    private fun resource(name: String): String =
        requireNotNull(javaClass.classLoader.getResource("ob3-presentation/$name")) { "missing test resource $name" }.readText()

    private val credentialJson: String = resource("ob3-credential.json")

    /** The query as the verifier sent it: format `vc`, one alternative with the expanded OpenBadgeCredential IRI. */
    private val queryAsSent: DcqlCredentialQuery =
        json.decodeFromString(DcqlQuery.serializer(), resource("dcql-query-as-sent.json")).credentials.single()

    /** Bundled contexts, then the issuer-published outcome mapping context; nothing else is ever fetched. */
    private val issuerContextLoader: LinkedDataDocumentLoader =
        BuiltInContextLinkedDataDocumentLoader(
            DefaultBuiltInContextRegistry(),
            next =
                LinkedDataDocumentLoader { iri ->
                    if (iri == outcomeMappingContextIri) {
                        Ok(
                            LinkedDataDocument(
                                documentUrl = iri,
                                content = json.parseToJsonElement(resource("outcome-mapping-context.jsonld")).jsonObject,
                                contentType = "application/ld+json",
                            ),
                        )
                    } else {
                        Err(JsonLdError.LoadingDocumentFailed(iri, "not served in this test"))
                    }
                },
        )

    @Test
    fun theQueryAsSentIsAValidDcqlCredentialQueryForTheVcFormat() {
        // 6.1 id, format and meta; B.1.1 type_values is a non-empty array of non-empty string arrays.
        assertEquals("ob3", queryAsSent.id)
        assertEquals("vc", queryAsSent.format)
        assertEquals(CredentialFormat.VC, CredentialFormat.fromValueLenient(queryAsSent.format))
        assertEquals(listOf(listOf(openBadgeCredential)), queryAsSent.typeValueAlternatives())
        assertEquals(
            listOf(JsonPrimitive("credentialSubject"), JsonPrimitive("achievement"), JsonPrimitive("name")),
            queryAsSent.claims!!.single().path.components,
        )
    }

    @Test
    fun theQueryAsSentFindsNoCardWhenTheWalletCanOnlyReadBundledContexts() =
        runTest {
            // The live failure: the badge cites the issuer's own outcome mapping context, which is not bundled, so its
            // types cannot be expanded (B.1.1) and matching fails closed.
            val resolver = resolver(W3cTypeValuesMatcher.bundledContextLoader())
            assertEquals(mapOf("ob3" to emptyList()), resolver.candidateCredentialIds(walletContext(), request(queryAsSent)))
        }

    @Test
    fun theQueryAsSentMatchesTheBadgeWithTheContextsTheWalletVerifiedItWith() =
        runTest {
            assertEquals(mapOf("ob3" to listOf(RECORD_ID)), resolver().candidateCredentialIds(walletContext(), request(queryAsSent)))
        }

    @Test
    fun theFullTypeSetWithVerifiableCredentialMatchesToo() =
        runTest {
            // B.1.1: an inner array is a set the expanded types must contain, regardless of order or extra types.
            val query = queryAsSent.copy(meta = w3cVcMeta(listOf(openBadgeCredential, verifiableCredential)))
            assertEquals(mapOf("ob3" to listOf(RECORD_ID)), resolver().candidateCredentialIds(walletContext(), request(query)))
        }

    @Test
    fun compactTypeNamesDoNotMatchBecauseTheContextDefinesThem() =
        runTest {
            // B.1.1: only a type no @context defines stays as written; OpenBadgeCredential and VerifiableCredential
            // are defined, so the compact names are not the expanded types.
            val query = queryAsSent.copy(meta = w3cVcMeta(listOf("VerifiableCredential", "OpenBadgeCredential")))
            assertEquals(mapOf("ob3" to emptyList()), resolver().candidateCredentialIds(walletContext(), request(query)))
        }

    @Test
    fun aTypeSetTheBadgeDoesNotCarryDoesNotMatch() =
        runTest {
            val endorsement = "https://purl.imsglobal.org/spec/vc/ob/vocab.html#EndorsementCredential"
            val query = queryAsSent.copy(meta = w3cVcMeta(listOf(verifiableCredential, endorsement)))
            assertEquals(mapOf("ob3" to emptyList()), resolver().candidateCredentialIds(walletContext(), request(query)))

            // OR between alternatives: one satisfiable alternative is enough.
            val either = queryAsSent.copy(meta = w3cVcMeta(listOf(endorsement), listOf(openBadgeCredential)))
            assertEquals(mapOf("ob3" to listOf(RECORD_ID)), resolver().candidateCredentialIds(walletContext(), request(either)))
        }

    @Test
    fun anLdpVcQueryDoesNotSelectThisVcdm2Badge() =
        runTest {
            // B.1.3.2.1 with section 17: ldp_vc is a VCDM 1.1 credential, and the badge is VCDM 2.0 (stored as vc).
            val query = queryAsSent.copy(format = "ldp_vc", meta = w3cVcMeta(listOf(verifiableCredential, openBadgeCredential)))
            assertEquals(mapOf("ob3" to emptyList()), resolver().candidateCredentialIds(walletContext(), request(query)))
        }

    @Test
    fun claimsPathsIntoArraysFollowTheClaimsPathPointerRules() =
        runTest {
            val resolver = resolver()
            fun path(vararg components: Any?): DcqlCredentialQuery =
                queryAsSent.copy(
                    claims =
                        listOf(
                            DcqlClaimQuery(
                                path =
                                    ClaimsPathPointer(
                                        components.map { component ->
                                            when (component) {
                                                null -> JsonNull
                                                is Int -> JsonPrimitive(component)
                                                else -> JsonPrimitive(component as String)
                                            }
                                        },
                                    ),
                            ),
                        ),
                )

            val matching =
                listOf(
                    path("credentialSubject", "achievement", "name"),
                    // null selects every element of the array
                    path("credentialSubject", "achievement", "alignment", null, "targetName"),
                    // a non-negative integer selects one element
                    path("credentialSubject", "achievement", "alignment", 0, "targetUrl"),
                    path("credentialSubject", "achievement", "resultDescription", null, "rubricCriterionLevel", 1, "level"),
                )
            val notMatching =
                listOf(
                    // the index does not exist, so the selection is empty
                    path("credentialSubject", "achievement", "alignment", 5, "targetName"),
                    // a string against an array is an error
                    path("credentialSubject", "achievement", "alignment", "targetName"),
                    // null against an object is an error
                    path("credentialSubject", "achievement", null),
                    // a key the credential does not have
                    path("credentialSubject", "achievement", "image"),
                )
            for (query in matching) {
                assertEquals(mapOf("ob3" to listOf(RECORD_ID)), resolver.candidateCredentialIds(walletContext(), request(query)), "${query.claims}")
            }
            for (query in notMatching) {
                assertEquals(mapOf("ob3" to emptyList()), resolver.candidateCredentialIds(walletContext(), request(query)), "${query.claims}")
            }
        }

    @Test
    fun thePresentationProofBindsTheNonceAndClientIdAndSignsTheWholeBadge() =
        runTest {
            val wsca = RecordingWsca()
            val provider =
                SecureComponentOid4vpDataIntegrityHolderBindingProvider(
                    secureComponentCryptoSurface = wsca,
                    linkedDataDocumentLoader = issuerContextLoader,
                    signingAlgorithmResolver = Oid4vpDataIntegritySigningAlgorithmResolver.strict,
                )
            val nonce = "request-nonce-3b9f"
            val selected =
                SelectedCredential(
                    credentialQueryId = "ob3",
                    credentialId = "$RECORD_ID-instance",
                    presentation = json.parseToJsonElement(credentialJson),
                    credentialFormat = CredentialFormat.VC,
                    holderKeyRef = "holder-key",
                    holderId = "did:example:holder",
                    holderVerificationMethod = "did:example:holder#key-1",
                    dataIntegrityCryptosuite = EddsaRdfc2022Cryptosuite.ID,
                )

            val result =
                provider.applyHolderBinding(
                    Oid4vpDataIntegrityHolderBindingRequest(
                        walletUnitId = "wallet",
                        operationBinding = "attended-operation",
                        request = request(queryAsSent, nonce = nonce),
                        selectedCredentials = listOf(selected),
                    ),
                )

            assertTrue(result.isOk, result.errorOrNull()?.message?.defaultMessage)
            val vp = result.value.preparedPresentations.single().presentation
            assertEquals("VerifiablePresentation", vp["type"]!!.jsonArray.single().jsonPrimitive.content)
            assertEquals(json.parseToJsonElement(credentialJson), vp["verifiableCredential"]!!.jsonArray.single())
            val proofJson = vp["proof"]!!.jsonObject
            // B.1.3.2.5: challenge is the request nonce, domain the client identifier.
            assertEquals(nonce, proofJson["challenge"]!!.jsonPrimitive.content)
            assertEquals(clientId, proofJson["domain"]!!.jsonPrimitive.content)
            assertEquals("authentication", proofJson["proofPurpose"]!!.jsonPrimitive.content)
            assertEquals(EddsaRdfc2022Cryptosuite.ID, proofJson["cryptosuite"]!!.jsonPrimitive.content)

            // The holder signed exactly the eddsa-rdfc-2022 hash of this presentation and its proof configuration, so
            // the signature covers the badge, the nonce and the client identifier; another nonce hashes differently.
            val processor = JsonLdProcessor(issuerContextLoader)
            val proof = json.decodeFromJsonElement(DataIntegrityProof.serializer(), proofJson)
            val unsecured = JsonObject(vp - "proof")
            val signed = wsca.signCalls.single().signingInput
            assertContentEquals(EddsaRdfc2022Cryptosuite.hashData(processor, unsecured, proof), signed)
            assertFalse(EddsaRdfc2022Cryptosuite.hashData(processor, unsecured, proof.copy(challenge = "another-nonce")).contentEquals(signed))
            assertFalse(EddsaRdfc2022Cryptosuite.hashData(processor, unsecured, proof.copy(domain = "x509_san_dns:other.example")).contentEquals(signed))
        }

    @Test
    fun matchingAndPreparingACardWithSeveralCopiesOpensOnlyTheCopyThatIsPresented() =
        runTest {
            // A card holds a copy per issued instance. Matching this query needs the body twice over (the expanded types
            // of B.1.1 and the claim path), and both checks apply to the copy that would be presented, so only that copy
            // is opened: the newest one, which is not the last stored.
            val issued = Clock.System.now()
            val copies =
                listOf(3, 1, 8, 2, 5, 4, 7, 6).map { age -> badgeCopy("copy-$age", issuedAt = issued - age.minutes) }
            val card = record().copy(instances = copies)
            val newest = "copy-1"
            assertEquals(newest, card.presentableOid4vpInstance(Clock.System.now(), queryAsSent)?.id, "the copy the full selection picks")
            val store = SingleRecordStore(card)
            val resolver = resolver(store = store)

            assertEquals(mapOf("ob3" to listOf(RECORD_ID)), resolver.candidateCredentialIds(walletContext(), request(queryAsSent)))
            assertEquals(listOf(newest), store.bodyOpens, "matching opens one copy")

            store.bodyOpens.clear()
            val selected =
                resolver.resolveSelectedCredentials(
                    context = walletContext(),
                    state =
                        WalletInteractionState(
                            sessionId = WalletInteractionSessionId("s1"),
                            walletUnitId = "wallet",
                            status = WalletInteractionStatus.CredentialSelection,
                            protocol = WalletProtocol.OID4VP,
                        ),
                    resolvedRequest = request(queryAsSent),
                    selectedCredentialIdsByRequirement = mapOf("ob3" to listOf(RECORD_ID)),
                ).single()
            assertEquals(listOf(newest), store.bodyOpens, "preparing opens only the presented copy")
            assertEquals(newest, selected.credentialId)
            assertEquals(json.parseToJsonElement(credentialJson), selected.presentation)
            assertEquals(0, store.fullReads, "no read opens every copy")
        }

    @Test
    fun aCardWhoseNewestCopyIsSupersededMatchesOnTheNewestActiveCopy() =
        runTest {
            // Copies that cannot be presented by their stored lifecycle are never opened; the copy chosen is the same as
            // when every body is read.
            val issued = Clock.System.now()
            val card =
                record().copy(
                    instances =
                        listOf(
                            badgeCopy("superseded", issuedAt = issued, lifecycleState = CredentialLifecycleState.SUPERSEDED),
                            badgeCopy("older", issuedAt = issued - 2.minutes),
                            badgeCopy("current", issuedAt = issued - 1.minutes),
                        ),
                )
            assertEquals("current", card.presentableOid4vpInstance(Clock.System.now(), queryAsSent)?.id)
            val store = SingleRecordStore(card)

            assertEquals(mapOf("ob3" to listOf(RECORD_ID)), resolver(store = store).candidateCredentialIds(walletContext(), request(queryAsSent)))
            assertEquals(listOf("current"), store.bodyOpens)
        }

    private fun resolver(
        loader: LinkedDataDocumentLoader = issuerContextLoader,
        store: WalletCredentialStore = SingleRecordStore(record()),
    ): WalletStoreOid4vpCredentialResolver {
        val claimResolvers: Set<CredentialClaimResolver> = setOf(W3cVcClaimResolver())
        return WalletStoreOid4vpCredentialResolver(
            credentialStore = store,
            holderIdentityResolver = WalletHolderIdentityResolver { _, _ -> "did:example:holder" },
            holderVerificationMethodResolver =
                WalletHolderVerificationMethodResolver { _, keyRef ->
                    WalletHolderVerificationMethod(
                        value = requireNotNull(keyRef.kid),
                        controller = "did:example:holder",
                        kind = WalletHolderIdentifierKind.DID_VERIFICATION_METHOD,
                        signingAlgorithm = SignatureAlgorithm.ED25519,
                    )
                },
            credentialClaimValuesResolver =
                WalletCredentialClaimValuesResolver(
                    claimsMappingService = ClaimsMappingServiceImpl(claimResolvers),
                    credentialClaimResolvers = claimResolvers,
                ),
            w3cTypeContextLoader = loader,
        )
    }

    private fun badgeCopy(
        id: String,
        issuedAt: Instant,
        lifecycleState: CredentialLifecycleState = CredentialLifecycleState.ACTIVE,
    ): CredentialInstance =
        record().instances.single().copy(id = id, lifecycleState = lifecycleState, issuedAt = issuedAt, storedAt = issuedAt, updatedAt = issuedAt)

    private fun record(): CredentialRecord {
        val now = Clock.System.now()
        // As the wallet stores a credential issued under the `vc` configuration: compact types as written.
        val typeRefs =
            listOf("VerifiableCredential", "OpenBadgeCredential").map {
                CredentialTypeRef(
                    format = CredentialFormat.VC,
                    kind = CredentialTypeRefKind.W3C_VC_TYPE,
                    value = it,
                    source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                    primary = it == "OpenBadgeCredential",
                )
            }.toSet()
        return CredentialRecord(
            id = RECORD_ID,
            walletUnitId = "wallet",
            issuerRef = IdentifierRef(type = IdentifierType("https"), value = "https://issuer.example/oid4vci/demo"),
            format = CredentialFormat.VC,
            credentialTypeRefs = typeRefs,
            instances =
                listOf(
                    CredentialInstance(
                        id = "$RECORD_ID-instance",
                        walletUnitId = "wallet",
                        credentialRecordId = RECORD_ID,
                        format = CredentialFormat.VC,
                        raw = credentialJson,
                        bodyStorageRef = BodyStorageRef(kind = BodyStorageKind.WALLET_STORE, path = "wallet/$RECORD_ID/body"),
                        holderKeyRef = KeyRef(alias = "holder-key", kid = "did:example:holder#key-1"),
                        lifecycleState = CredentialLifecycleState.ACTIVE,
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

    private fun request(
        query: DcqlCredentialQuery,
        nonce: String = "nonce",
    ): ResolvedOid4vpRequest =
        ResolvedOid4vpRequest(
            request = AuthorizationRequest(clientId = clientId, responseType = "vp_token", nonce = nonce, state = "state"),
            dcqlQuery = DcqlQuery(credentials = listOf(query)),
            verifierInfo = VerifierInfo(clientId = clientId, clientIdScheme = ClientIdScheme.DECENTRALIZED_IDENTIFIER),
            clientMetadata =
                ClientMetadata(
                    vpFormatsSupported =
                        mapOf(
                            CredentialFormat.VC.value to
                                VpFormatInfo(proofTypeValues = listOf("DataIntegrityProof"), cryptosuiteValues = listOf(EddsaRdfc2022Cryptosuite.ID)),
                        ),
                ),
        )

    private fun walletContext(): WalletInteractionContext =
        WalletInteractionContext(
            sessionId = WalletInteractionSessionId("s1"),
            walletUnitId = "wallet",
            executionOwner = WalletProtocolExecutor.walletApp.executionOwner,
            protocolExecutor = WalletProtocolExecutor.walletApp,
            securityGate = WalletSecurityGate.allow,
            privateSessionStore = WalletInteractionPrivateSessionStore.none,
            attributes = emptyMap(),
        )

    private class SingleRecordStore(
        private val record: CredentialRecord,
    ) : WalletCredentialStore {
        /** Reads that open every copy of the card. */
        var fullReads = 0

        /** The copies whose body was opened, in order. */
        val bodyOpens = mutableListOf<String>()

        override suspend fun putCredential(walletUnitId: String, record: CredentialRecord): IdkResult<CredentialRecord, IdkError> =
            error("read-only store")

        override suspend fun getCredential(walletUnitId: String, credentialRecordId: String): IdkResult<CredentialRecord?, IdkError> {
            fullReads += 1
            return Ok(stored(walletUnitId, credentialRecordId)).asResult()
        }

        override suspend fun getCredentialEnvelope(walletUnitId: String, credentialRecordId: String): IdkResult<CredentialRecord?, IdkError> =
            Ok(stored(walletUnitId, credentialRecordId)?.let { it.copy(instances = it.instances.map { instance -> instance.withoutRaw() }) }).asResult()

        override suspend fun getCredentialWithInstanceBody(
            walletUnitId: String,
            credentialRecordId: String,
            credentialInstanceId: String?,
        ): IdkResult<CredentialRecord?, IdkError> {
            val opened = stored(walletUnitId, credentialRecordId)?.keepingOnlyBodyOf(credentialInstanceId)
            opened?.instances?.filter { it.raw != null }?.forEach { bodyOpens += it.id }
            return Ok(opened).asResult()
        }

        private fun stored(walletUnitId: String, credentialRecordId: String): CredentialRecord? =
            record.takeIf { it.walletUnitId == walletUnitId && it.id == credentialRecordId }

        override suspend fun getMetadata(walletUnitId: String, credentialRecordId: String): IdkResult<CredentialMetadata?, IdkError> =
            Ok(metadata(walletUnitId).firstOrNull { it.credentialRecordId == credentialRecordId }).asResult()

        override suspend fun listMetadata(walletUnitId: String, filter: CredentialMetadataFilter): IdkResult<List<CredentialMetadata>, IdkError> =
            Ok(metadata(walletUnitId).filter { it.matches(filter) }).asResult()

        override suspend fun findByCredentialTypeRef(walletUnitId: String, ref: CredentialTypeRef): IdkResult<List<CredentialMetadata>, IdkError> =
            Ok(metadata(walletUnitId).filter { it.hasTypeRef(ref) }).asResult()

        override suspend fun deleteCredential(walletUnitId: String, credentialRecordId: String): IdkResult<Boolean, IdkError> =
            error("read-only store")

        private fun metadata(walletUnitId: String): List<CredentialMetadata> =
            listOfNotNull(record.takeIf { it.walletUnitId == walletUnitId }?.metadata(Clock.System.now()))
    }

    private companion object {
        const val RECORD_ID = "badge-record"
    }
}
