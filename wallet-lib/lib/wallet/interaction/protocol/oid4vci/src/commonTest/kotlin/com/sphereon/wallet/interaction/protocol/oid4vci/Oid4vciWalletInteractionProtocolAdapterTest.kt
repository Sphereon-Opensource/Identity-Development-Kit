/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.api.IdkResult
import com.sphereon.wallet.interaction.admitForIssuer
import com.sphereon.core.api.Ok
import com.sphereon.core.api.Err
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.jose.jws.JwsIdentifierMode
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.openid.oid4vci.common.model.AuthorizationCodeOfferGrant
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.common.model.CredentialOfferGrants
import com.sphereon.openid.oid4vci.common.model.CredentialRequestProofs
import com.sphereon.openid.oid4vci.common.model.CredentialResponse
import com.sphereon.openid.oid4vci.common.model.CredentialResponseItem
import com.sphereon.openid.oid4vci.common.model.BatchCredentialIssuance
import com.sphereon.openid.oid4vci.common.model.KeyAttestationsRequired
import com.sphereon.openid.oid4vci.common.model.NonceResponse
import com.sphereon.openid.oid4vci.holder.AttestationChallengeResponse
import com.sphereon.openid.oid4vci.common.model.PreAuthorizedCodeOfferGrant
import com.sphereon.openid.oid4vci.common.model.TxCodeConfig
import com.sphereon.openid.oid4vci.common.model.ProofTypeSupported
import com.sphereon.openid.oid4vci.common.model.RequestedCredentialResponseEncryption
import com.sphereon.openid.oid4vci.holder.AuthorizationRequestResult
import com.sphereon.openid.oid4vci.holder.CreatedProof
import com.sphereon.wallet.unit.WalletAttestedKeyRef
import com.sphereon.openid.oid4vci.holder.PreparedCredentialRequestProofBatch
import com.sphereon.openid.oid4vci.holder.PreparedCredentialRequestProof
import com.sphereon.openid.oid4vci.holder.CredentialRequestProofPreparationRequest
import com.sphereon.openid.oid4vci.holder.FollowUpIaeArgs
import com.sphereon.openid.oid4vci.holder.IaeHolderResult
import com.sphereon.openid.oid4vci.holder.InitiateIaeArgs
import com.sphereon.openid.oid4vci.holder.Oid4vciHolderService
import com.sphereon.openid.oid4vci.holder.ReceivedCredentialResponse
import com.sphereon.openid.oid4vci.holder.ResolvedAuthorizationServer
import com.sphereon.openid.oid4vci.holder.ResolvedCredentialOffer
import com.sphereon.openid.oid4vci.holder.TokenResponseWithContext
import com.sphereon.openid.oid4vc.common.DisplayProperties
import com.sphereon.openid.oid4vc.common.LogoProperties
import com.sphereon.oauth2.common.model.AuthorizationServerMetadata
import com.sphereon.oauth2.common.model.AuthorizationResponse
import com.sphereon.oauth2.common.model.ClientAssertion
import com.sphereon.oauth2.common.model.ClientAuthenticationConfig
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialMetadata
import com.sphereon.wallet.credential.CredentialMetadataFilter
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialRefreshMethod
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.IssuanceProvenance
import com.sphereon.wallet.credential.IssuanceSession
import com.sphereon.wallet.credential.IssuanceSessionStatus
import com.sphereon.wallet.credential.KeyRef
import com.sphereon.wallet.credential.RefreshPolicy
import com.sphereon.wallet.credential.RefreshState
import com.sphereon.wallet.credential.SecretRef
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.WalletIssuanceSessionStore
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletAttendedAuthorizationRegistry
import com.sphereon.wallet.interaction.emittedAttributeSources
import com.sphereon.wallet.interaction.WalletCredentialPreview
import com.sphereon.wallet.interaction.WalletCredentialReceipt
import com.sphereon.wallet.interaction.WalletCredentialReceiptChannel
import com.sphereon.wallet.interaction.WalletProfileValidationLevel
import com.sphereon.wallet.interaction.WalletRecognisedCredentialProfile
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationCandidate
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationDecision
import com.sphereon.wallet.interaction.WalletCounterpartyAssociationRequest
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterRegistry
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterRequest
import com.sphereon.wallet.interaction.WalletCounterpartyEncounterResult
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationProvenance
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationRequest
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResolver
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResult
import com.sphereon.wallet.interaction.WalletCredentialRequirement
import com.sphereon.wallet.interaction.WalletCredentialSelection
import com.sphereon.wallet.interaction.WalletCredentialSelectionRequest
import com.sphereon.wallet.interaction.WalletDisclosureSummary
import com.sphereon.wallet.interaction.WalletFailureDisposition
import com.sphereon.wallet.interaction.WalletEntryPoint
import com.sphereon.wallet.interaction.WalletInteractionAction
import com.sphereon.wallet.interaction.WalletInteractionActionType
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionDiagnostics
import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletInteractionSensitiveInputPurpose
import com.sphereon.wallet.interaction.WalletNestedPresentationChallenge
import com.sphereon.wallet.interaction.WalletNestedPresentationExecutionResult
import com.sphereon.wallet.interaction.WalletNestedPresentationExecutor
import com.sphereon.wallet.interaction.WalletNestedPresentationRequest
import com.sphereon.wallet.interaction.WalletNestedPresentationResponse
import com.sphereon.wallet.interaction.WalletProtocolMatchStrength
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletSecurityContextAttributes
import com.sphereon.wallet.interaction.WalletSecurityGate
import com.sphereon.wallet.interaction.WalletSecurityGateRequest
import com.sphereon.wallet.interaction.WalletSecurityGateResult
import com.sphereon.wallet.interaction.WalletApprovalOperation
import com.sphereon.wallet.interaction.WalletApprovalOperations
import com.sphereon.wallet.interaction.WalletSecurityChallenge
import com.sphereon.wallet.interaction.WalletSecurityChallengeKind
import com.sphereon.wallet.interaction.WalletSecurityGrant
import com.sphereon.wallet.interaction.WalletSecurityGrantValidation
import com.sphereon.wallet.interaction.validateFor
import com.sphereon.wallet.interaction.WalletSecurityOperation
import com.sphereon.wallet.interaction.WalletTrustPolicy
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.put
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import com.sphereon.openid.oid4vci.common.model.ClaimDisplay
import com.sphereon.openid.oid4vci.common.model.CredentialMetadata as IssuerCredentialMetadata
import com.sphereon.openid.oid4vci.common.model.CredentialMetadataClaim
import kotlin.test.assertEquals
import com.sphereon.wallet.interaction.WalletInteractionFailureCodes
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

class Oid4vciWalletInteractionProtocolAdapterTest {
    @Test
    fun matchingPolicyAndTrustSourcesPreserveBothIssuerIdentitiesAfterKeyNormalization() = runTest {
        val authentication = issuerAuthentication("did:example:credential-issuer")
        val keys = authentication.trustedJwks["keys"] as kotlinx.serialization.json.JsonArray
        val keyWithExtension = JsonObject((keys.single() as JsonObject) + ("fixture_annotation" to JsonPrimitive("independent-source")))
        val trust = authentication.copy(trustedJwks = buildJsonObject { put("keys", kotlinx.serialization.json.JsonArray(listOf(keyWithExtension))) })
        val normalizedPolicy = assertNotNull(authentication.admitForIssuer(authentication.issuer))
        val normalizedTrust = assertNotNull(trust.admitForIssuer(authentication.issuer))
        assertEquals(normalizedPolicy.trustedJwks, normalizedTrust.trustedJwks)
        val accepted = startWithIssuerAuthentication(trust, authentication)
        assertNotNull(accepted)
        assertEquals(authentication.issuer, accepted.issuer)
        assertEquals(authentication.credentialIssuer, accepted.credentialIssuer)
    }

    @Test
    fun conflictingCredentialIssuerOrCounterpartyOrKeysNeverMergeAcrossTrustSources() = runTest {
        val authentication = issuerAuthentication("did:example:credential-issuer")
        val keys = authentication.trustedJwks["keys"] as kotlinx.serialization.json.JsonArray
        val changedKey = JsonObject((keys.single() as JsonObject) + ("x" to JsonPrimitive("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")))
        val keyWithNullUse = JsonObject((keys.single() as JsonObject) + ("use" to kotlinx.serialization.json.JsonNull))
        val disagreements = listOf(
            authentication.copy(credentialIssuer = "did:example:other-issuer"),
            authentication.copy(issuer = "https://other-issuer.example"),
            authentication.copy(trustedJwks = buildJsonObject { put("keys", kotlinx.serialization.json.JsonArray(listOf(changedKey))) }),
            authentication.copy(credentialIssuer = authentication.issuer),
            authentication.copy(trustedJwks = buildJsonObject { put("keys", kotlinx.serialization.json.JsonArray(listOf(keyWithNullUse))) }),
        )
        for (policy in disagreements) assertNull(startWithIssuerAuthentication(authentication, policy))
    }

    @Test
    fun existingDefaultUrlBindingAndSingleAdmittedSourcesRetainTheirIdentity() = runTest {
        val default = issuerAuthentication()
        assertEquals(default.issuer, default.credentialIssuer)
        assertEquals(default.issuer, startWithIssuerAuthentication(default, default)?.credentialIssuer)
        val did = issuerAuthentication("did:example:credential-issuer")
        assertEquals(did.credentialIssuer, startWithIssuerAuthentication(did, null)?.credentialIssuer)
        assertEquals(did.credentialIssuer, startWithIssuerAuthentication(null, did)?.credentialIssuer)
    }

    private suspend fun startWithIssuerAuthentication(trust: WalletIssuerAuthenticationResult?, policy: WalletIssuerAuthenticationResult?): WalletIssuerAuthenticationResult? {
        val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = RecordingOid4vciHolderService(),
            issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured)
        val context = WalletInteractionContext(sessionId = WalletInteractionSessionId("issuer-identity-agreement"),
            walletUnitId = "wallet", executionOwner = ProtocolExecutionOwner.WALLET_APP,
            sensitiveInputAuthority = Oid4vciTestSensitiveInputAuthority,
            trustResolver = object : WalletCounterpartyTrustResolver {
                override suspend fun resolve(input: WalletCounterpartyTrustRequest) =
                    WalletCounterpartyTrustSummary(input.counterparty, WalletTrustStatus.TRUSTED, issuerAuthentication = trust)
            },
            issuerAuthenticationResolver = object : WalletIssuerAuthenticationResolver {
                override suspend fun resolve(input: WalletIssuerAuthenticationRequest) = policy
            })
        return adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=fixture")).state.issuerAuthentication
    }

    private fun issuerAuthentication(credentialIssuer: String = "https://issuer.example") = WalletIssuerAuthenticationResult(
        issuer = "https://issuer.example",
        trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","kid":"issuer-key","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}]}""") as JsonObject,
        provenance = listOf(WalletIssuerAuthenticationProvenance("host-policy", "independent-fixture")),
        credentialIssuer = credentialIssuer)

    @Test
    fun credentialOfferLinksAreStrongMatches() =
        runTest {
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured)

            val match = adapter.canHandle(WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret"))

            assertEquals(WalletProtocolMatchStrength.STRONG, match.strength)
        }

    @Test
    fun browserCredentialOfferInvocationUnwrapsNestedOfferUriBeforeHolderParsing() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val privateStore = RecordingPrivateSessionStore()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val nestedOffer = "openid-credential-offer://?credential_offer=opaque-offer"
            val browserInvocation =
                "https://wallet.example.test/wallet/?credential_offer_uri=" +
                    "openid-credential-offer%3A%2F%2F%3Fcredential_offer%3Dopaque-offer"
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("browser-credential-offer"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )

            val session = adapter.start(context, WalletEntryPoint.link(browserInvocation))

            assertEquals(WalletInteractionStatus.CredentialOfferReview, session.state.status)
            assertEquals(nestedOffer, holder.lastRawOffer)
            assertEquals(nestedOffer, privateStore.oid4vciState(session.state.sessionId).entryPointRaw)
        }

    @Test
    fun browserHttpsCredentialOfferDocumentRemainsUnwrapped() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val browserInvocation =
                "https://wallet.example.test/wallet/?credential_offer_uri=" +
                    "https%3A%2F%2Fissuer.example.test%2Fcredential-offer"
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("browser-https-credential-offer"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )

            adapter.start(context, WalletEntryPoint.link(browserInvocation))

            assertEquals(browserInvocation, holder.lastRawOffer)
        }

    @Test
    fun walletInitiatedIssuanceIsClaimedAndConvertedToAnAuthorizationCodeOffer() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.ISSUE_PARSED_TYPE,
                    value =
                        buildJsonObject {
                            put("credentialIssuer", "https://issuer.example")
                            put(
                                "credentialConfigurationIds",
                                kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive("pid"))),
                            )
                        },
                    source = "wallet",
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s-wallet-initiated"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )

            val match = adapter.canHandle(entryPoint)
            adapter.start(context, entryPoint)

            assertEquals(WalletProtocolMatchStrength.STRONG, match.strength)
            val parsedOffer = Json.decodeFromString<CredentialOffer>(requireNotNull(holder.lastRawOffer))
            assertEquals("https://issuer.example", parsedOffer.credentialIssuer)
            assertEquals(listOf("pid"), parsedOffer.credentialConfigurationIds)
            assertNotNull(parsedOffer.grants?.authorizationCode)
        }

    @Test
    fun malformedWalletInitiatedIssuanceFailsWithTypedError() =
        runTest {
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s-wallet-initiated-invalid"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.ISSUE_PARSED_TYPE,
                    value = buildJsonObject { put("credentialIssuer", "https://issuer.example") },
                    source = "wallet",
                )

            val session = adapter.start(context, entryPoint)

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("oid4vci.wallet_initiated_input_invalid", session.state.error?.code)
            assertTrue(session.state.terminal)
        }

    @Test
    fun digitalCredentialCreateRequestIsClaimedAndParsedAsCredentialOffer() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.DIGITAL_CREDENTIAL_PROTOCOL,
                    value =
                        buildJsonObject {
                            put("credential_issuer", JsonPrimitive("https://issuer.example"))
                            put("credential_configuration_ids", kotlinx.serialization.json.JsonArray(listOf(JsonPrimitive("pid"))))
                            put("credential_issuer_metadata", buildJsonObject { put("credential_issuer", JsonPrimitive("https://issuer.example")) })
                        },
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s-dc-api"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )

            val match = adapter.canHandle(entryPoint)
            adapter.start(context, entryPoint)

            assertEquals(WalletProtocolMatchStrength.STRONG, match.strength)
            assertTrue(requireNotNull(holder.lastRawOffer).startsWith("{"))
            assertTrue(requireNotNull(holder.lastRawOffer).contains("credential_issuer_metadata"))
        }

    @Test
    fun issuerDisplayMetadataProjectsLogoAndEveryLocaleIntoCounterparty() =
        runTest {
            val metadata =
                RecordingOid4vciHolderService.issuerMetadata().copy(
                    display =
                        listOf(
                            DisplayProperties(
                                name = "Example Issuer",
                                locale = "en-US",
                                logo = LogoProperties("https://issuer.example/assets/logo-en.png", "Example Issuer logo"),
                                description = "English issuer description",
                            ),
                            DisplayProperties(
                                name = "Voorbeeld-uitgever",
                                locale = "nl-NL",
                                logo = LogoProperties("https://issuer.example/assets/logo-nl.png", "Logo van de uitgever"),
                                description = "Nederlandse beschrijving",
                            ),
                        ),
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(metadata = metadata),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("issuer-branding"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )

            val state = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer")).state

            assertEquals("Example Issuer", state.counterparty?.displayName)
            assertEquals("https://issuer.example/assets/logo-en.png", state.counterparty?.logoUri)
            assertEquals(listOf("en-US", "nl-NL"), state.counterparty?.localizedBranding?.map { it.locale })
            assertEquals(listOf("Example Issuer", "Voorbeeld-uitgever"), state.counterparty?.localizedBranding?.map { it.name })
            assertEquals(
                listOf("https://issuer.example/assets/logo-en.png", "https://issuer.example/assets/logo-nl.png"),
                state.counterparty?.localizedBranding?.map { it.logoUri },
            )
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, state.counterparty?.displayNameSource?.kind)
            assertNull(state.counterparty?.displayNameSource?.authority)
            assertNull(state.counterparty?.detail)
            assertNull(state.counterparty?.detail?.legalName)
        }

    @Test
    fun claimDisplayNamesKeepEveryIssuerLocaleForTheHolderLanguage() =
        runTest {
            val metadata =
                RecordingOid4vciHolderService.issuerMetadata().copy(
                    credentialConfigurationsSupported =
                        mapOf(
                            "identity" to
                                CredentialConfigurationSupported(
                                    format = "dc+sd-jwt",
                                    scope = "identity",
                                    credentialMetadata =
                                        IssuerCredentialMetadata(
                                            claims =
                                                listOf(
                                                    CredentialMetadataClaim(
                                                        path = listOf(JsonPrimitive("given_name")),
                                                        display =
                                                            listOf(
                                                                ClaimDisplay(name = "Given name", locale = "en-US"),
                                                                ClaimDisplay(name = "Voornaam", locale = "nl-NL"),
                                                                ClaimDisplay(name = "Vorname", locale = "de"),
                                                            ),
                                                    ),
                                                ),
                                        ),
                                ),
                        ),
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(metadata = metadata),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("claim-locales"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )

            val state = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer")).state
            val info = state.credentialOffer?.branding?.single { it.credentialConfigurationId == "identity" }?.info?.single()

            assertEquals("Given name", info?.displayName)
            val localized = info?.localizedDisplayNames.orEmpty()
            assertEquals(mapOf("en-US" to "Given name", "nl-NL" to "Voornaam", "de" to "Vorname"), localized)
        }

    @Test
    fun offerTxCodeProjectsInputModeLengthAndPlainDescription() =
        runTest {
            val guidance = "Use the code from the letter. " + "x".repeat(400)
            val offer =
                RecordingOid4vciHolderService.preAuthorizedOffer().copy(
                    grants =
                        CredentialOfferGrants(
                            preAuthorizedCode =
                                PreAuthorizedCodeOfferGrant(
                                    preAuthorizedCode = "pre-authorized-secret",
                                    txCode = TxCodeConfig(inputMode = "text", length = 8, description = guidance),
                                ),
                        ),
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(offer = offer),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("tx-code-spec"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )

            val txCode = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer")).state.txCode

            assertEquals("text", txCode?.inputMode)
            assertEquals(8, txCode?.length)
            assertEquals(guidance.take(300), txCode?.arguments?.get("description"))
            assertEquals("wallet.interaction.tx_code.required", txCode?.descriptionKey)
        }

    @Test
    fun `a self-asserted issuer display name is not promoted`() =
        runTest {
            val metadata =
                RecordingOid4vciHolderService.issuerMetadata().copy(
                    display = listOf(DisplayProperties(name = "Example Issuer", locale = "en-US")),
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(metadata = metadata),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("self-asserted-issuer-display"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            privateSessionStore = RecordingPrivateSessionStore(),
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"),
                    ).state
            val counterparty = requireNotNull(state.counterparty)
            assertEquals("Example Issuer", counterparty.displayName)
            assertEquals(WalletAttributeSourceKind.SELF_ASSERTED, counterparty.displayNameSource?.kind)
            assertNull(counterparty.displayNameSource?.authority)
            assertNull(counterparty.detail)
        }

    @Test
    fun `issuer identifier fallback is not copied into legalName`() =
        runTest {
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("issuer-identifier-fallback"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            privateSessionStore = RecordingPrivateSessionStore(),
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"),
                    ).state
            val counterparty = requireNotNull(state.counterparty)
            assertEquals("https://issuer.example", counterparty.displayName)
            assertNull(counterparty.displayNameSource)
            assertNull(counterparty.detail)
            assertNull(counterparty.detail?.legalName)
        }

    @Test
    fun `every emitted attested source names an authority`() =
        runTest {
            val metadata =
                RecordingOid4vciHolderService.issuerMetadata().copy(
                    display = listOf(DisplayProperties(name = "Example Issuer", locale = "en-US")),
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(metadata = metadata),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val state =
                adapter
                    .start(
                        WalletInteractionContext(
                            sessionId = WalletInteractionSessionId("issuer-emitted-attested-authority"),
                            walletUnitId = "wallet",
                            executionOwner = ProtocolExecutionOwner.WALLET_APP,
                            privateSessionStore = RecordingPrivateSessionStore(),
                            trustPolicy = WalletTrustPolicy.allow,
                        ),
                        WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"),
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
            assertNull(counterparty.detail)
        }

    @Test
    fun resolvedIssuerEncounterPrecedesTrustAndControlsFirstInteractionReview() =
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
                            counterparty = request.counterparty.copy(partyId = "party-issuer"),
                            resolved = true,
                            organizationCreated = false,
                            firstInteraction = previousCount == 0L,
                            previousInteractionCount = previousCount,
                            lastInteractionAtEpochSeconds = if (previousCount == 0L) null else 100L,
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
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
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
                    WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=first"),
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
                    WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=returning"),
                ).state

            assertEquals(listOf("encounter", "trust", "encounter", "trust"), callOrder)
            assertEquals(2, encounterRequests.size)
            assertTrue(encounterRequests.all { it.walletUnitId == "wallet" && it.protocol == WalletProtocol.OID4VCI })
            assertEquals(listOf<String?>("party-issuer", "party-issuer"), trustCounterparties)
            assertEquals(WalletInteractionStatus.TrustReview, first.status)
            assertEquals("party-issuer", first.counterparty?.partyId)
            assertTrue(first.counterpartyEncounter?.firstInteraction == true)
            assertEquals(WalletInteractionStatus.CredentialOfferReview, returning.status)
            assertEquals(1L, returning.counterpartyEncounter?.previousInteractionCount)
            assertEquals(100L, returning.counterpartyEncounter?.lastInteractionAtEpochSeconds)
        }

    @Test
    fun issuerTrustAndPolicyMustAgreeOnTheExactDataIntegrityKeyProjection() = runTest {
        val issuer = "https://issuer.example"
        val sameJwks = Json.parseToJsonElement(
            """{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","kid":"issuer-key"}]}""",
        ).jsonObject
        val trustKey = Jwk.fromJsonObject(
            Json.parseToJsonElement(
                """{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}""",
            ).jsonObject,
        )
        val policyKey = Jwk.fromJsonObject(
            Json.parseToJsonElement(
                """{"kty":"EC","crv":"P-256","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"}""",
            ).jsonObject,
        )
        fun authentication(key: Jwk) = WalletIssuerAuthenticationResult(
            issuer = issuer,
            trustedJwks = sameJwks,
            provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain.credential-issuer", issuer)),
            credentialIssuerPublicKeys = listOf(key),
        )
        val trustAuthentication = authentication(trustKey)
        val policyAuthentication = authentication(policyKey)
        val context = WalletInteractionContext(
            sessionId = WalletInteractionSessionId("issuer-di-projection-mismatch"),
            walletUnitId = "wallet",
            executionOwner = ProtocolExecutionOwner.WALLET_APP,
            trustResolver = object : WalletCounterpartyTrustResolver {
                override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary =
                    WalletCounterpartyTrustSummary(
                        counterparty = input.counterparty,
                        status = WalletTrustStatus.UNKNOWN,
                        issuerAuthentication = trustAuthentication,
                    )
            },
            issuerAuthenticationResolver = object : WalletIssuerAuthenticationResolver {
                override suspend fun resolve(input: WalletIssuerAuthenticationRequest): WalletIssuerAuthenticationResult =
                    policyAuthentication
            },
            sensitiveInputAuthority = Oid4vciTestSensitiveInputAuthority,
        )
        val adapter = Oid4vciWalletInteractionProtocolAdapter(
            holder = RecordingOid4vciHolderService(),
            issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
        )

        val state = adapter.start(
            context,
            WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=issuer-di-projection-mismatch"),
        ).state

        assertNull(state.issuerAuthentication, "equal JOSE JWKS must not let either source lend a different CID DI key")
        assertNull(state.trust?.issuerAuthentication)
    }

    @Test
    fun issuerUrlAssociationCandidateRequiresResolutionBeforeTrustAndOfferReview() =
        runTest {
            var associationRequest: WalletCounterpartyAssociationRequest? = null
            val encounterRegistry =
                object : WalletCounterpartyEncounterRegistry {
                    override suspend fun encounter(request: WalletCounterpartyEncounterRequest): WalletCounterpartyEncounterResult =
                        WalletCounterpartyEncounterResult(
                            counterparty = request.counterparty.copy(partyId = "party-new-issuer"),
                            resolved = true,
                            organizationCreated = true,
                            firstInteraction = true,
                            associationCandidates =
                                listOf(
                                    WalletCounterpartyAssociationCandidate(
                                        partyId = "party-existing-organization",
                                        displayName = "Existing Organization",
                                        relatedHosts = listOf("issuer.example.com", "verifier.example.com"),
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
                    sessionId = WalletInteractionSessionId("issuer-association"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    counterpartyEncounterRegistry = encounterRegistry,
                    trustPolicy = WalletTrustPolicy.allow,
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )

            val started =
                adapter.start(
                    context,
                    WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=issuer-association"),
                ).state

            assertEquals(WalletInteractionStatus.CounterpartyNotice, started.status)
            assertEquals("party-new-issuer", started.counterparty?.partyId)
            assertEquals(1, started.counterpartyEncounter?.associationCandidates?.size)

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
            assertEquals("party-existing-organization", resolved.credentialOffer?.issuer?.partyId)
            assertTrue(resolved.counterpartyEncounter?.associationCandidates?.isEmpty() == true)
            assertEquals(WalletInteractionStatus.CredentialOfferReview, adapter.handle(context, resolved, WalletInteractionAction.continueFlow()).status)
        }

    @Test
    fun newlyCreatedIssuerWithoutAssociationCandidatesStillRequiresContactDecision() =
        runTest {
            val encounterRegistry =
                object : WalletCounterpartyEncounterRegistry {
                    override suspend fun encounter(request: WalletCounterpartyEncounterRequest): WalletCounterpartyEncounterResult =
                        WalletCounterpartyEncounterResult(
                            counterparty = request.counterparty.copy(partyId = "party-new-issuer"),
                            resolved = true,
                            organizationCreated = true,
                            firstInteraction = true,
                        )

                    override suspend fun resolveAssociation(request: WalletCounterpartyAssociationRequest): WalletCounterpartyEncounterResult =
                        request.encounter.copy(
                            counterparty = request.encounter.counterparty.copy(displayName = "My issuer contact"),
                        )
                }
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("new-issuer-without-candidates"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    counterpartyEncounterRegistry = encounterRegistry,
                    trustPolicy = WalletTrustPolicy.allow,
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = RecordingOid4vciHolderService(),
                    issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                )
            val started = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=new-issuer")).state

            assertEquals(WalletInteractionStatus.CounterpartyNotice, started.status)
            assertTrue(started.counterpartyEncounter?.associationCandidates?.isEmpty() == true)

            val resolved =
                adapter.handle(
                    context,
                    started,
                    WalletInteractionAction.resolveCounterpartyContact(
                        WalletCounterpartyAssociationDecision.KeepSeparate("My issuer contact"),
                    ),
                )

            assertEquals(WalletInteractionStatus.TrustReview, resolved.status)
            assertEquals("My issuer contact", resolved.counterparty?.displayName)
        }

    @Test
    fun theOfferKeepsWhetherTheIssuersRegistrationCoversWhatItOffers() =
        runTest {
            suspend fun offerWith(relyingParty: com.sphereon.wallet.interaction.WalletRelyingPartyEvidence?): com.sphereon.wallet.interaction.WalletInteractionState {
                val adapter =
                    Oid4vciWalletInteractionProtocolAdapter(
                        holder = RecordingOid4vciHolderService(),
                        issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured,
                    )
                val context =
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId("issuer-registration"),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        privateSessionStore = RecordingPrivateSessionStore(),
                        trustResolver =
                            object : WalletCounterpartyTrustResolver {
                                override suspend fun resolve(input: WalletCounterpartyTrustRequest) =
                                    WalletCounterpartyTrustSummary(input.counterparty, WalletTrustStatus.TRUSTED, relyingParty = relyingParty)
                            },
                    )
                return adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=fixture")).state
            }
            fun registeredFor(format: String) =
                com.sphereon.wallet.interaction.WalletRelyingPartyEvidence(
                    registrationCertificates =
                        listOf(
                            com.sphereon.wallet.interaction.WalletRegistrationCertificateEvidence(
                                accepted = true,
                                providesAttestations = listOf(com.sphereon.wallet.interaction.WalletRegisteredCredential(format = format)),
                            ),
                        ),
                )

            val covered = offerWith(registeredFor("dc+sd-jwt"))
            assertEquals(true, covered.credentialOffer?.registeredForOffer)

            val uncovered = offerWith(registeredFor("mso_mdoc"))
            assertEquals(false, uncovered.credentialOffer?.registeredForOffer)
            assertEquals(WalletInteractionStatus.TrustReview, uncovered.status)

            // Outside an ecosystem with registrations nothing is assessed.
            assertEquals(null, offerWith(null).credentialOffer?.registeredForOffer)
        }

    @Test
    fun startProjectsUiSafeOfferState() =
        runTest {
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured)
            val privateStore = RecordingPrivateSessionStore()
            val rawOffer = "openid-credential-offer://?credential_offer=pre-authorized_code-secret"
            val session =
                adapter.start(
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId("s1"),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        privateSessionStore = privateStore,
                    ),
                    WalletEntryPoint.rawQr(rawOffer),
                )

            val encoded = Json.encodeToString(session.state)

            assertEquals(WalletInteractionStatus.CredentialOfferReview, session.state.status)
            assertEquals(rawOffer, privateStore.oid4vciState(session.state.sessionId).entryPointRaw)
            assertFalse(encoded.contains("pre-authorized_code-secret"))
        }

    @Test
    fun explicitUnavailableIssuanceExecutorDoesNotPretendCredentialWasReceived() =
        runTest {
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Failed, next.status)
            assertEquals("oid4vci.execution_not_configured", next.error?.code)
            assertEquals(WalletFailureDisposition.TERMINAL, next.error?.disposition)
            assertFalse(next.terminal)
        }

    @Test
    fun holderApprovesThePreparedProofsOnceBeforeTheyAreSigned() =
        runTest {
            val operations = listOf(WalletApprovalOperation(keyRef = "holder-proof-key", operationHash = "sha256:holder-proof"))
            val executor =
                ApprovalSequencedIssuanceExecutor(
                    Oid4vciIssuanceExecutionResult.ProofApprovalRequired(
                        operations = operations,
                        walletAccountId = "wallet-account-a",
                        operationBinding = "operation:s1-holder-proof",
                        audience = "https://issuer.example",
                    ),
                )
            val securityGate = RecordingSecurityGate()
            val attendedAuthorization = RecordingAttendedAuthorizationRegistry()
            val privateStore = RecordingPrivateSessionStore()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    issuanceExecutor = executor,
                    attendedAuthorizationRegistry = attendedAuthorization,
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    securityGate = securityGate,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(2, executor.requestCalls, "the proofs are prepared, approved, then signed")
            assertEquals(operations, securityGate.lastRequest?.operations)
            assertEquals("wallet-account-a", securityGate.lastRequest?.walletAccountId)
            assertEquals("https://issuer.example", securityGate.lastRequest?.audience)
            assertEquals("operation:s1-holder-proof", securityGate.lastRequest?.operationBinding)
            assertEquals("wallet", attendedAuthorization.walletUnitId)
            assertEquals("operation:s1-holder-proof", attendedAuthorization.operationBinding)
            assertEquals(
                WalletApprovalOperations.encode(operations),
                attendedAuthorization.grant?.evidence?.get(WalletApprovalOperations.EVIDENCE_KEY),
                "the signer receives the approved list from the server challenge",
            )
            assertEquals(true, context.oid4vciState().pendingProofs?.approved)
        }

    @Test
    fun aChallengeForThePreparedProofsListsThem() =
        runTest {
            val operations =
                listOf(
                    WalletApprovalOperation(keyRef = "holder-proof-key-1", operationHash = "sha256:proof-1"),
                    WalletApprovalOperation(keyRef = "holder-proof-key-2", operationHash = "sha256:proof-2"),
                )
            val executor =
                ApprovalSequencedIssuanceExecutor(
                    Oid4vciIssuanceExecutionResult.ProofApprovalRequired(
                        operations = operations,
                        walletAccountId = null,
                        operationBinding = "operation:s1-holder-proof",
                        audience = "https://issuer.example",
                    ),
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = executor)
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
                                        kind = WalletSecurityChallengeKind.PASSKEY,
                                        reasonKey = "wallet.interaction.security.authorization_required",
                                    ),
                                )
                        },
                    privateSessionStore = RecordingPrivateSessionStore(),
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.SecurityUnlockRequired, next.status)
            assertEquals(operations, next.securityChallenge?.operations)
            assertEquals(1, executor.requestCalls, "nothing is signed before the holder approves")
        }

    @Test
    fun theInteractiveAuthorizationPresentationIsApprovedOnceForItsListedSignaturesBeforeAnythingIsSigned() =
        runTest {
            // A wallet whose holder keys need approval (a remote WSCD) approves the presentation an Interactive
            // Authorization asks for exactly as a direct presentation: one passkey approval listing its signatures.
            val operations = listOf(WalletApprovalOperation(keyRef = "badge-holder-key", operationHash = "sha256:key-binding-jwt"))
            val executor = NestedApprovalIssuanceExecutor(operations)
            val gateRequests = mutableListOf<WalletSecurityGateRequest>()
            val attendedAuthorization = RecordingAttendedAuthorizationRegistry()
            val privateStore = RecordingPrivateSessionStore()
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = executor, attendedAuthorizationRegistry = attendedAuthorization)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("ia1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_BACKEND,
                    securityGate =
                        object : WalletSecurityGate {
                            override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult {
                                gateRequests += request
                                return WalletSecurityGateResult.ChallengeRequired(
                                    WalletSecurityChallenge(
                                        challengeId = request.operationId,
                                        kind = WalletSecurityChallengeKind.PASSKEY,
                                        reasonKey = "wallet.interaction.security.authorization_required",
                                    ),
                                )
                            }
                        },
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))
            val existing = privateStore.get(context.sessionId, Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID)?.values.orEmpty()
            privateStore.put(
                context.sessionId,
                WalletInteractionPrivateSessionData(
                    namespace = Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID,
                    values = existing + (Oid4vciWalletInteractionProtocolAdapter.SECURITY_OPERATION_BINDING_PRIVATE_KEY to "operation:ia1-holder-proof"),
                ),
            )
            val selecting = session.state.copy(status = WalletInteractionStatus.CredentialSelection)

            val waiting =
                adapter.handle(context, selecting, WalletInteractionAction.selectCredentials(WalletCredentialSelection(mapOf("employee" to listOf("badge-1")))))

            assertEquals(WalletInteractionStatus.SecurityUnlockRequired, waiting.status)
            assertEquals(WalletSecurityChallengeKind.PASSKEY, waiting.securityChallenge?.kind)
            assertEquals(operations, waiting.securityChallenge?.operations)
            assertEquals(1, executor.prepareCalls)
            assertEquals(0, executor.requestCalls, "nothing is signed before the holder approves")
            val gateRequest = gateRequests.single()
            assertEquals(operations, gateRequest.operations)
            assertEquals(WalletSecurityOperation.PRESENT_CREDENTIALS, gateRequest.operation)
            assertEquals("operation:ia1-holder-proof", gateRequest.operationBinding)

            val challenge = requireNotNull(waiting.securityChallenge)
            val grantRef =
                context.sensitiveInputAuthority.registerSecurityGrant(
                    context.sessionId,
                    WalletSecurityGrant(
                        grantId = challenge.challengeId,
                        assurance = challenge.requiredAssurance,
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                        evidence = mapOf("challenge_id" to challenge.challengeId),
                    ),
                )

            // A state whose challenge lists other operations than the server prepared is refused, and nothing is signed.
            val forged = waiting.copy(securityChallenge = challenge.copy(operations = listOf(WalletApprovalOperation("client-chosen-key", "sha256:forged"))))
            val refused = adapter.handle(context, forged, WalletInteractionAction.approveSecurityChallenge(grantRef))
            assertEquals(WalletInteractionFailureCodes.OID4VCI_SECURITY_GRANT_REF_INVALID, refused.error?.code)
            assertEquals(0, executor.requestCalls)
            assertEquals(null, attendedAuthorization.grant)
            val retryRef =
                context.sensitiveInputAuthority.registerSecurityGrant(
                    context.sessionId,
                    WalletSecurityGrant(
                        grantId = challenge.challengeId,
                        assurance = challenge.requiredAssurance,
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                        evidence = mapOf("challenge_id" to challenge.challengeId),
                    ),
                )

            val completed = adapter.handle(context, waiting, WalletInteractionAction.approveSecurityChallenge(retryRef))

            assertEquals(WalletInteractionStatus.Completed, completed.status)
            assertEquals(1, executor.requestCalls, "the approved presentation is signed and the authorization continues")
            assertEquals("operation:ia1-holder-proof", attendedAuthorization.operationBinding)
            assertEquals(
                WalletApprovalOperations.encode(operations),
                attendedAuthorization.grant?.evidence?.get(WalletApprovalOperations.EVIDENCE_KEY),
                "the signer receives the approved list from the server challenge",
            )
        }

    @Test
    fun aClientComposedApprovalListCannotAuthorizeDifferentPendingProofs() =
        runTest {
            val preparedOperation = WalletApprovalOperation("holder-proof-key", "sha256:prepared-proof")
            val forgedOperations = listOf(
                preparedOperation.copy(keyRef = "client-chosen-key"),
                preparedOperation.copy(operationHash = "sha256:client-chosen-bytes"),
            )
            for ((index, forgedOperation) in forgedOperations.withIndex()) {
                val executor = ApprovalSequencedIssuanceExecutor(
                    Oid4vciIssuanceExecutionResult.ProofApprovalRequired(
                        operations = listOf(preparedOperation),
                        walletAccountId = "wallet-account-a",
                        operationBinding = "operation:prepared-proof-$index",
                        audience = "https://issuer.example",
                    ),
                )
                val attendedAuthorization = RecordingAttendedAuthorizationRegistry()
                val adapter = Oid4vciWalletInteractionProtocolAdapter(
                    issuanceExecutor = executor,
                    attendedAuthorizationRegistry = attendedAuthorization,
                )
                val context = WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("forged-list-$index"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                    securityGate = object : WalletSecurityGate {
                        override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult =
                            WalletSecurityGateResult.ChallengeRequired(
                                WalletSecurityChallenge(
                                    challengeId = request.operationId,
                                    kind = WalletSecurityChallengeKind.PASSKEY,
                                    reasonKey = "wallet.interaction.security.authorization_required",
                                ),
                            )
                    },
                )
                val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))
                val waiting = adapter.handle(context, session.state, session.state.acceptOfferAction())
                assertEquals(WalletInteractionStatus.SecurityUnlockRequired, waiting.status)
                val pendingBefore = requireNotNull(context.oid4vciState().pendingProofs)
                // Simulate a client-composed list reaching the challenge. The persisted server proof
                // remains authoritative even when the ordinary challenge grant is otherwise valid.
                val forgedChallenge = requireNotNull(waiting.securityChallenge).copy(operations = listOf(forgedOperation))
                val grant = WalletSecurityGrant(
                    grantId = forgedChallenge.challengeId,
                    assurance = forgedChallenge.requiredAssurance,
                    expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                    evidence = mapOf("challenge_id" to forgedChallenge.challengeId),
                )
                assertEquals(WalletSecurityGrantValidation.Valid, grant.validateFor(
                    forgedChallenge, waiting.walletUnitId, waiting.counterparty?.identifier, Clock.System.now().epochSeconds,
                ))
                val ref = context.sensitiveInputAuthority.registerSecurityGrant(context.sessionId, grant)
                val rejected = adapter.handle(
                    context,
                    waiting.copy(securityChallenge = forgedChallenge),
                    WalletInteractionAction.approveSecurityChallenge(ref),
                )
                assertEquals(WalletInteractionFailureCodes.OID4VCI_SECURITY_GRANT_REF_INVALID, rejected.error?.code)
                assertEquals(1, executor.requestCalls, "the signing continuation must not run")
                assertEquals(0, executor.signingContinuations)
                assertEquals(pendingBefore, context.oid4vciState().pendingProofs, "unapproved prepared bytes remain unchanged")
                assertNull(attendedAuthorization.grant, "no attended signing authorization is registered")
                assertNull(attendedAuthorization.operationBinding)
                assertNull(attendedAuthorization.walletUnitId)
            }
        }

    @Test
    fun issuanceExecutorReceivedResultProjectsReviewWithoutLeakingTxCode() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val acceptedPreview = WalletCredentialPreview(id = "stored-credential-1", name = "Stored credential")
            val executor = RecordingIssuanceExecutor(Oid4vciIssuanceExecutionResult.Received(listOf(acceptedPreview)))
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())
            val encoded = Json.encodeToString(next)

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(1, executor.requestCalls)
            assertEquals(listOf(acceptedPreview), next.receivedCredentialPreview)
            assertEquals(null, privateStore.oid4vciState(next.sessionId).txCode)
            assertFalse(encoded.contains("tx-secret"))
        }

    @Test
    fun receiptIsCarriedOnTheReceivedPreviewOnlyAndSerializesAsTheReceiptContract() =
        runTest {
            val receipt =
                WalletCredentialReceipt(
                    sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    channel = WalletCredentialReceiptChannel.OID4VCI,
                    credentialConfigurationId = "OpenBadgeCredential_ldp_vc",
                    profile = WalletRecognisedCredentialProfile("ob3", "3.0.3", WalletProfileValidationLevel.FULL),
                    receivedAt = kotlin.time.Instant.parse("2026-11-06T10:00:00Z"),
                )
            val acceptedPreview = WalletCredentialPreview(id = "stored-credential-1", name = "Stored credential", receipt = receipt)
            val executor = RecordingIssuanceExecutor(Oid4vciIssuanceExecutionResult.Received(listOf(acceptedPreview)))
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s-receipt"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))
            assertTrue(session.state.credentialPreview.all { it.receipt == null }, "offer previews never carry a receipt")

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(receipt, next.receivedCredentialPreview.single().receipt)
            assertTrue(next.credentialPreview.all { it.receipt == null }, "the credential preview stays receipt-free")
            val state = Json.parseToJsonElement(Json.encodeToString(next)) as JsonObject
            val received = (state["receivedCredentialPreview"] as JsonArray).single() as JsonObject
            val receiptJson = received["receipt"] as JsonObject
            assertEquals(setOf("sha256", "channel", "credentialConfigurationId", "profile", "receivedAt"), receiptJson.keys)
            assertEquals("OID4VCI", (receiptJson["channel"] as JsonPrimitive).content)
            assertEquals("2026-11-06T10:00:00Z", (receiptJson["receivedAt"] as JsonPrimitive).content)
            assertEquals("FULL", ((receiptJson["profile"] as JsonObject)["validation"] as JsonPrimitive).content)
        }

    @Test
    fun issuanceExecutorDeferredResultProjectsDeferredRetrievalState() =
        runTest {
            val executor =
                RecordingIssuanceExecutor(
                    Oid4vciIssuanceExecutionResult.Deferred(
                        intervalSeconds = 5,
                        attempt = 1,
                    ),
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=x"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.DeferredRetrievalPending, next.status)
            assertEquals(5, next.deferred?.intervalSeconds)
            assertTrue(next.deferred?.resumable == true)
        }

    @Test
    fun holderIssuanceExecutorRequestsCredentialAndKeepsSecretsPrivate() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val dpopProofsProvider = RecordingDeferredDpopProofsProvider()
            val holder = RecordingOid4vciHolderService(notificationEndpointDpopNonceChallenge = "notification-dpop-nonce")
            val receiver = RecordingCredentialResponseReceiver()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                            tokenEndpointProofsProvider = dpopProofsProvider,
                            notificationDispatcher = testNotificationDispatcher(),
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())
            val encoded = Json.encodeToString(next)
            // The notification runs after the step returned.
            advanceUntilIdle()

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(null, holder.exchangedTxCode)
            assertEquals("access-token-secret", holder.requestedAccessToken)
            assertNull(holder.receivedCredentialProofClientId, "anonymous exchange must not assert the configured wallet client")
            assertEquals(CredentialNotificationEvent.CREDENTIAL_ACCEPTED, holder.notificationEvent)
            assertEquals(
                listOf<String?>("notification-dpop-initial", "notification-dpop-nonce-notification-dpop-nonce"),
                holder.notificationDpopProofJwtHistory,
            )
            assertEquals("https://issuer.example/notification", dpopProofsProvider.requestedUrls.last())
            assertEquals("notification-dpop-nonce", dpopProofsProvider.requestedNonces.last())
            assertEquals("credential-secret", receiver.receivedCredentialValue)
            assertEquals(RECORDED_CREDENTIAL_RESPONSE_BODY, receiver.receivedCredentialResponseText, "the executor hands the exact response text to the receiver")
            assertFalse(encoded.contains("tx-secret"))
            assertFalse(encoded.contains("access-token-secret"))
            assertFalse(encoded.contains("proof-secret"))
            assertFalse(encoded.contains("credential-secret"))
        }

    @Test
    fun oneInteractionReadsItsOfferAndIssuerMetadataOnceAcrossPreviewAndIssuance() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = RecordingCredentialResponseReceiver(),
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                            tokenEndpointProofsProvider = RecordingDeferredDpopProofsProvider(),
                        ),
                )
            val privateStore = RecordingPrivateSessionStore()
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("offer-once"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )

            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(1, holder.parseOfferCalls, "the offer is fetched once per interaction")
            assertEquals(1, holder.resolveOfferCalls, "the issuer metadata is fetched once per interaction")

            // Another interaction for the same offer reads it itself.
            val other =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("offer-once-other"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            adapter.start(other, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            assertEquals(2, holder.resolveOfferCalls)
        }

    /**
     * OID4VCI 1.0 Section 11: notifications are optional and the issuer cannot rely on them. A stored credential is a
     * completed receipt whether the credential_accepted notification went through, failed, or was never possible.
     */
    @Test
    fun aStoredCredentialCompletesTheReceiptWhetherOrNotTheAcceptedNotificationGoesThrough() =
        runTest {
            val outcomes =
                listOf(
                    // the issuer refuses the notification
                    RecordingOid4vciHolderService(notificationEndpointError = "server_error") to CredentialNotificationEvent.CREDENTIAL_ACCEPTED,
                    // the response carried no notification_id, so nothing is sent
                    RecordingOid4vciHolderService(
                        credentialResponse = CredentialResponse(credentials = listOf(CredentialResponseItem(JsonPrimitive("credential-secret")))),
                    ) to null,
                )
            for ((holder, event) in outcomes) {
                val adapter =
                    Oid4vciWalletInteractionProtocolAdapter(
                        holder = holder,
                        issuanceExecutor =
                            Oid4vciHolderIssuanceExecutor(
                                holder = holder,
                                credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                                optionsProvider = StaticIssuanceOptionsProvider(),
                                credentialReceiver = RecordingCredentialResponseReceiver(),
                                nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                                credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                                issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                                refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                                keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                                tokenEndpointProofsProvider = RecordingDeferredDpopProofsProvider(),
                                notificationDispatcher = testNotificationDispatcher(),
                            ),
                    )
                val context =
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId("s1"),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        privateSessionStore = RecordingPrivateSessionStore(),
                    )
                val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

                val next = adapter.handle(context, session.state, session.state.acceptOfferAction())
                advanceUntilIdle()

                assertEquals(WalletInteractionStatus.Completed, next.status, "notification event $event")
                assertNull(next.error)
                assertEquals(event, holder.notificationEvent)
            }
        }

    @Test
    fun aCredentialTheWalletCannotStoreIsReportedToTheIssuerAsCredentialFailure() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = RefusingCredentialResponseReceiver(),
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                            tokenEndpointProofsProvider = RecordingDeferredDpopProofsProvider(),
                            notificationDispatcher = testNotificationDispatcher(),
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())
            // The failure report runs after the step returned, like the accepted one.
            advanceUntilIdle()

            assertEquals(WalletInteractionStatus.Failed, next.status)
            assertEquals(WalletInteractionFailureCodes.OID4VCI_CREDENTIAL_RECEIVER_FAILED, next.error?.code)
            assertEquals(CredentialNotificationEvent.CREDENTIAL_FAILURE, holder.notificationEvent)
            assertEquals("credential_receive_failed", holder.notificationEventDescription)
        }

    @Test
    fun theIssuanceStepReturnsBeforeAHeldOpenAcceptedNotificationCompletes() =
        runTest {
            val gate = CompletableDeferred<Unit>()
            val holder = RecordingOid4vciHolderService(notificationGate = gate)
            val receiver = RecordingCredentialResponseReceiver()
            val adapter = notificationTestAdapter(holder, receiver, testNotificationDispatcher())
            val context = notificationTestContext()
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            // The issuer has not answered the notification, and never will until the gate opens.
            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertNull(next.error)
            assertEquals("credential-secret", receiver.receivedCredentialValue)
            runCurrent()
            assertEquals("notification-secret", holder.notificationId, "the notification started after the step returned")
            assertEquals(0, holder.notificationsAnswered, "the step returned while the notification was still open")

            gate.complete(Unit)
            advanceUntilIdle()

            assertEquals(1, holder.notificationsAnswered)
            assertEquals("https://issuer.example/notification", holder.notificationEndpointCalled)
            assertEquals("notification-secret", holder.notificationId)
            assertEquals(CredentialNotificationEvent.CREDENTIAL_ACCEPTED, holder.notificationEvent)
            assertNull(holder.notificationEventDescription)
        }

    /**
     * The step runs the way a service runs a command: as a child of a session whose coroutine scope is cancelled as
     * soon as the step returns (what destroying a session scope does), with the dispatcher a composition root gets
     * when it supplies none (its own scope on [Dispatchers.Default], not a test scope). The issuer holds the
     * notification open. The step must return and the session must close while the notification is still open, and
     * the notification must still arrive once the issuer answers. A send that the step joins, or that runs in the
     * session's scope, fails this test: the first never returns within the bound, the second is cancelled with the
     * session and never answered.
     */
    @Test
    fun theAcceptStepReturnsAndItsSessionClosesWhileTheAcceptedNotificationIsStillOpen() =
        runTest {
            val gate = CompletableDeferred<Unit>()
            val started = CompletableDeferred<Unit>()
            val answered = CompletableDeferred<Unit>()
            val holder = RecordingOid4vciHolderService(notificationGate = gate, notificationStarted = started, notificationAnswered = answered)
            val receiver = RecordingCredentialResponseReceiver()
            val adapter = notificationTestAdapter(holder, receiver, Oid4vciIssuerNotificationDispatcher())
            val context = notificationTestContext()
            val interaction = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val commandSession = CoroutineScope(SupervisorJob() + Dispatchers.Default)

            withContext(Dispatchers.Default) {
                val next =
                    withTimeout(5.seconds) {
                        commandSession.async { adapter.handle(context, interaction.state, interaction.state.acceptOfferAction()) }.await()
                    }
                assertEquals(WalletInteractionStatus.Completed, next.status)
                assertNull(next.error)
                assertEquals("credential-secret", receiver.receivedCredentialValue)

                // The command has returned; its session is destroyed while the issuer still holds the notification.
                commandSession.coroutineContext.job.cancelAndJoin()
                assertTrue(commandSession.coroutineContext.job.isCancelled)
                withTimeout(5.seconds) { started.await() }
                assertFalse(answered.isCompleted, "the session closed while the notification was still open")

                gate.complete(Unit)
                withTimeout(5.seconds) { answered.await() }
            }

            assertEquals(1, holder.notificationsAnswered)
            assertEquals("https://issuer.example/notification", holder.notificationEndpointCalled)
            assertEquals("notification-secret", holder.notificationId)
            assertEquals(CredentialNotificationEvent.CREDENTIAL_ACCEPTED, holder.notificationEvent)
        }

    @Test
    fun aFailingOrHangingAcceptedNotificationLeavesTheResultAndTheStoredCredentialUnchanged() =
        runTest {
            val baselineHolder =
                RecordingOid4vciHolderService(
                    credentialResponse = CredentialResponse(credentials = listOf(CredentialResponseItem(JsonPrimitive("credential-secret")))),
                )
            val baselineReceiver = RecordingCredentialResponseReceiver()
            val baselineAdapter = notificationTestAdapter(baselineHolder, baselineReceiver, testNotificationDispatcher())
            val baselineContext = notificationTestContext()
            val baselineSession = baselineAdapter.start(baselineContext, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val baseline = baselineAdapter.handle(baselineContext, baselineSession.state, baselineSession.state.acceptOfferAction())
            advanceUntilIdle()
            assertNull(baselineHolder.notificationId)

            val outcomes =
                listOf(
                    RecordingOid4vciHolderService(notificationEndpointError = "server_error") to "server_error",
                    RecordingOid4vciHolderService(notificationGate = CompletableDeferred()) to "notification_timeout",
                )
            for ((holder, providerErrorCode) in outcomes) {
                val receiver = RecordingCredentialResponseReceiver()
                val diagnostics = RecordingDiagnostics()
                val adapter = notificationTestAdapter(holder, receiver, testNotificationDispatcher())
                val context = notificationTestContext(diagnostics)
                val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

                val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

                assertEquals(baseline.status, next.status, providerErrorCode)
                assertEquals(baseline.terminal, next.terminal, providerErrorCode)
                assertEquals(baseline.error, next.error, providerErrorCode)
                assertEquals(baseline.message, next.message, providerErrorCode)
                assertEquals(baseline.credentialPreview, next.credentialPreview, providerErrorCode)
                assertEquals(baseline.receivedCredentialPreview, next.receivedCredentialPreview, providerErrorCode)
                assertEquals(baselineReceiver.receivedCredentialValue, receiver.receivedCredentialValue, providerErrorCode)

                // Let the notification fail, or run into its timeout.
                advanceUntilIdle()

                assertEquals("notification-secret", holder.notificationId, providerErrorCode)
                assertEquals("credential-secret", receiver.receivedCredentialValue, providerErrorCode)
                val failure = diagnostics.events.single { it.event == "oid4vci.credential_accepted_notification.failed" }
                assertEquals(WalletInteractionFailureCodes.OID4VCI_NOTIFICATION_FAILED, failure.details["code"])
                assertEquals(providerErrorCode, failure.details["providerErrorCode"])
                assertFalse(diagnostics.events.toString().contains("access-token-secret"), "diagnostics never carry the access token")
            }
        }

    @Test
    fun noNotificationIsSentWhenTheIssuerGaveNoNotificationId() =
        runTest {
            val holder =
                RecordingOid4vciHolderService(
                    credentialResponse = CredentialResponse(credentials = listOf(CredentialResponseItem(JsonPrimitive("credential-secret")))),
                )
            val diagnostics = RecordingDiagnostics()
            val adapter = notificationTestAdapter(holder, RecordingCredentialResponseReceiver(), testNotificationDispatcher())
            val context = notificationTestContext(diagnostics)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())
            advanceUntilIdle()

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertNull(holder.notificationId)
            assertNull(holder.notificationEvent)
            assertEquals(0, holder.notificationsAnswered)
            assertTrue(diagnostics.events.none { it.event.endsWith("_notification.failed") })
        }

    private fun notificationTestAdapter(
        holder: RecordingOid4vciHolderService,
        receiver: RecordingCredentialResponseReceiver,
        dispatcher: Oid4vciIssuerNotificationDispatcher,
    ): Oid4vciWalletInteractionProtocolAdapter =
        Oid4vciWalletInteractionProtocolAdapter(
            holder = holder,
            issuanceExecutor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = receiver,
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                    issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                    refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                    tokenEndpointProofsProvider = RecordingDeferredDpopProofsProvider(),
                    notificationDispatcher = dispatcher,
                ),
        )

    private fun notificationTestContext(diagnostics: WalletInteractionDiagnostics = WalletInteractionDiagnostics.none): WalletInteractionContext =
        WalletInteractionContext(
            sessionId = WalletInteractionSessionId("s1"),
            walletUnitId = "wallet",
            executionOwner = ProtocolExecutionOwner.WALLET_APP,
            privateSessionStore = RecordingPrivateSessionStore(),
            diagnostics = diagnostics,
        )

    @Test
    fun wrongTransactionCodeReturnsToTheCodeStepAndTheRetryIssues() =
        runTest {
            val holder = RecordingOid4vciHolderService(offer = txCodeOffer(), tokenEndpointErrors = mutableListOf("invalid_grant", "invalid_grant"))
            val privateStore = RecordingPrivateSessionStore()
            val adapter = txCodeAdapter(holder)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("tx-wrong"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val codeStep = adapter.handle(context, session.state, session.state.acceptOfferAction())
            assertEquals(WalletInteractionStatus.TxCodeRequired, codeStep.status)
            assertFalse(codeStep.txCode?.rejected == true)

            val rejected = adapter.handle(context, codeStep, context.txCodeAction("000000"))

            assertEquals(WalletInteractionStatus.TxCodeRequired, rejected.status)
            assertTrue(rejected.txCode?.rejected == true)
            assertFalse(rejected.txCode?.possiblyExpired == true)
            assertTrue(rejected.revision > codeStep.revision)
            assertEquals(6, rejected.txCode?.length)
            assertNull(rejected.error)
            assertFalse(rejected.terminal)
            assertEquals("000000", holder.exchangedTxCode)
            assertEquals(null, privateStore.oid4vciState(rejected.sessionId).txCode)

            val again = adapter.handle(context, rejected, context.txCodeAction("111111"))
            assertEquals(WalletInteractionStatus.TxCodeRequired, again.status)
            assertTrue(again.txCode?.possiblyExpired == true)
            assertEquals(2, privateStore.oid4vciState(again.sessionId).txCodeRejections)

            val issued = adapter.handle(context, again, context.txCodeAction("123456"))

            assertEquals(WalletInteractionStatus.Completed, issued.status)
            assertEquals("123456", holder.exchangedTxCode)
            assertEquals(0, privateStore.oid4vciState(issued.sessionId).txCodeRejections)
        }

    @Test
    fun invalidGrantWithoutATransactionCodeStillFails() =
        runTest {
            val holder = RecordingOid4vciHolderService(tokenEndpointErrors = mutableListOf("invalid_grant"))
            val adapter = txCodeAdapter(holder)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("no-tx"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Failed, failed.status)
            assertEquals(WalletInteractionFailureCodes.OID4VCI_TOKEN_EXCHANGE_FAILED, failed.error?.code)
        }

    @Test
    fun holderKeysExistBeforeTheGrantIsRedeemedEvenWhenTheExchangeFails() =
        runTest {
            val holder = RecordingOid4vciHolderService(tokenEndpointErrors = mutableListOf("invalid_grant"))
            val provider = LazyHolderKeyOptionsProvider()
            var exchangesWhenProvisioned: Int? = null
            provider.beforeProvisioning = { exchangesWhenProvisioned = holder.exchangedDpopProofJwtHistory.size }
            val adapter = lazyKeyAdapter(holder, provider)
            val context = lazyKeyContext("key-before-token-failure")
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionFailureCodes.OID4VCI_TOKEN_EXCHANGE_FAILED, failed.error?.code)
            assertEquals(1, provider.optionsCalls)
            assertEquals(1, provider.holderKeyCalls)
            assertEquals(0, exchangesWhenProvisioned, "the keys are provisioned before the grant is sent to the token endpoint")
        }

    @Test
    fun authorizationServerDiscoveryOverlapsHolderKeyProvisioningBeforeRedemption() =
        runTest {
            val keysStarted = CompletableDeferred<Unit>()
            val discoveryStarted = CompletableDeferred<Unit>()
            val finishKeys = CompletableDeferred<Unit>()
            val finishDiscovery = CompletableDeferred<Unit>()
            val holder = RecordingOid4vciHolderService()
            val provider = LazyHolderKeyOptionsProvider()
            val adapter = lazyKeyAdapter(holder, provider)
            val context = lazyKeyContext("key-and-discovery")
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            provider.beforeProvisioning = {
                keysStarted.complete(Unit)
                finishKeys.await()
            }
            holder.beforeAuthorizationServerSelection = {
                discoveryStarted.complete(Unit)
                finishDiscovery.await()
            }
            val issuance = async { adapter.handle(context, session.state, session.state.acceptOfferAction()) }

            try {
                runCurrent()
                assertTrue(keysStarted.isCompleted, "key provisioning started")
                assertTrue(discoveryStarted.isCompleted, "discovery started while provisioning was suspended")
                assertTrue(holder.exchangedDpopProofJwtHistory.isEmpty())

                finishKeys.complete(Unit)
                runCurrent()
                assertTrue(holder.exchangedDpopProofJwtHistory.isEmpty(), "the grant is unspent while discovery is suspended")

                finishDiscovery.complete(Unit)
                assertEquals(WalletInteractionStatus.Completed, issuance.await().status)
                assertEquals(1, holder.exchangedDpopProofJwtHistory.size)
            } finally {
                issuance.cancelAndJoin()
            }
        }

    @Test
    fun holderKeysAreProvisionedBeforeTheTokenExchangeAndSignTheProof() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val provider = LazyHolderKeyOptionsProvider()
            var exchangesWhenProvisioned: Int? = null
            provider.beforeProvisioning = { exchangesWhenProvisioned = holder.exchangedDpopProofJwtHistory.size }
            val adapter = lazyKeyAdapter(holder, provider)
            val context = lazyKeyContext("key-before-token")
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val issued = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Completed, issued.status)
            assertEquals(1, provider.holderKeyCalls)
            assertEquals(0, exchangesWhenProvisioned)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size)
            assertEquals(listOf(listOf("lazy-key-1")), holder.requestedCredentialProofKeyIds)
            assertEquals("access-token-secret", holder.requestedAccessToken)
        }

    @Test
    fun expiredAccessTokenIsRefreshedBeforePendingProofApprovalContinues() =
        runTest {
            val holder = RecordingOid4vciHolderService(tokenRefreshToken = "refresh-token-secret", tokenExpiresInSeconds = 900)
            val refreshProvider =
                FixedOid4vciRefreshTokenGrantProvider(
                    Ok(
                        TokenResponseWithContext(
                            accessToken = "refreshed-access-token-secret",
                            tokenType = "DPoP",
                            expiresIn = 900,
                            refreshToken = "rotated-refresh-token-secret",
                            cNonce = "nonce",
                        ),
                    ),
                )
            val privateStore = RecordingPrivateSessionStore()
            val adapter = lazyKeyAdapter(holder, LazyHolderKeyOptionsProvider(), refreshProvider)
            var securityChallengeCount = 0
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("expired-issued-token"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                    securityGate = object : WalletSecurityGate {
                        override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult {
                            securityChallengeCount += 1
                            return WalletSecurityGateResult.ChallengeRequired(
                                WalletSecurityChallenge(
                                    challengeId = "${request.operationId}-$securityChallengeCount",
                                    kind = WalletSecurityChallengeKind.PASSKEY,
                                    reasonKey = "wallet.interaction.security.authorization_required",
                                ),
                            )
                        }
                    },
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val waiting = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.SecurityUnlockRequired, waiting.status)
            assertEquals("access-token-secret", context.oid4vciState().tokens?.accessToken)
            assertEquals(null, refreshProvider.lastRequest)
            context.updateOid4vciState {
                it.copy(tokens = it.tokens?.copy(accessTokenReceivedAtEpochSeconds = Clock.System.now().epochSeconds - 901))
            }
            val challenge = requireNotNull(waiting.securityChallenge)
            val firstProofAliases = context.oid4vciState().pendingProofs?.holderKeyAliases
            val grantRef =
                context.sensitiveInputAuthority.registerSecurityGrant(
                    context.sessionId,
                    WalletSecurityGrant(
                        grantId = challenge.challengeId,
                        assurance = challenge.requiredAssurance,
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                        evidence = mapOf("challenge_id" to challenge.challengeId),
                    ),
                )

            val resumed = adapter.handle(context, waiting, WalletInteractionAction.approveSecurityChallenge(grantRef))

            assertEquals(WalletInteractionStatus.SecurityUnlockRequired, resumed.status)
            assertEquals("refresh-token-secret", refreshProvider.lastRequest?.refreshToken)
            assertEquals(1, refreshProvider.callCount)
            assertEquals(null, holder.requestedAccessToken, "a proof approved before refresh must not be signed with the refreshed token")
            assertEquals(0, holder.finalizeProofCallCount, "proof finalization waits for approval of the refreshed batch")
            assertEquals(false, context.oid4vciState().pendingProofs?.approved, "refresh requires a fresh proof approval")
            assertEquals(2, securityChallengeCount, "the refreshed proof batch gets its own authorization challenge")
            assertEquals(firstProofAliases, context.oid4vciState().pendingProofs?.holderKeyAliases, "refresh preserves the selected holder keys")
            assertEquals("refreshed-access-token-secret", context.oid4vciState().tokens?.accessToken)
            assertEquals("rotated-refresh-token-secret", context.oid4vciState().tokens?.refreshToken)
            val refreshedChallenge = requireNotNull(resumed.securityChallenge)
            val refreshedGrantRef =
                context.sensitiveInputAuthority.registerSecurityGrant(
                    context.sessionId,
                    WalletSecurityGrant(
                        grantId = refreshedChallenge.challengeId,
                        assurance = refreshedChallenge.requiredAssurance,
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                        evidence = mapOf("challenge_id" to refreshedChallenge.challengeId),
                    ),
                )

            val completed = adapter.handle(context, resumed, WalletInteractionAction.approveSecurityChallenge(refreshedGrantRef))

            assertEquals(WalletInteractionStatus.Completed, completed.status)
            assertEquals(1, refreshProvider.callCount)
            assertEquals("refreshed-access-token-secret", holder.requestedAccessToken)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size, "the consumed pre-authorized code is not replayed")
        }

    @Test
    fun legacyTokenWithoutLifetimeMetadataRefreshesOnceBeforeFreshApproval() =
        runTest {
            val holder = RecordingOid4vciHolderService(tokenRefreshToken = "legacy-refresh-token", tokenExpiresInSeconds = 900)
            val refreshProvider =
                FixedOid4vciRefreshTokenGrantProvider(
                    Ok(
                        TokenResponseWithContext(
                            accessToken = "legacy-refreshed-access",
                            tokenType = "DPoP",
                            expiresIn = 900,
                            refreshToken = null,
                            cNonce = "nonce",
                        ),
                    ),
                )
            val privateStore = RecordingPrivateSessionStore()
            val adapter = lazyKeyAdapter(holder, LazyHolderKeyOptionsProvider(), refreshProvider)
            var challengeCount = 0
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("legacy-issued-token"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                    securityGate = object : WalletSecurityGate {
                        override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult {
                            challengeCount += 1
                            return WalletSecurityGateResult.ChallengeRequired(
                                WalletSecurityChallenge(
                                    challengeId = "${request.operationId}-$challengeCount",
                                    kind = WalletSecurityChallengeKind.PASSKEY,
                                    reasonKey = "wallet.interaction.security.authorization_required",
                                ),
                            )
                        }
                    },
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val waiting = adapter.handle(context, session.state, session.state.acceptOfferAction())

            context.updateOid4vciState {
                it.copy(tokens = it.tokens?.copy(accessTokenReceivedAtEpochSeconds = null, accessTokenExpiresInSeconds = null))
            }
            holder.failProofPreparationOnce = true
            val firstChallenge = requireNotNull(waiting.securityChallenge)
            val firstGrant =
                context.sensitiveInputAuthority.registerSecurityGrant(
                    context.sessionId,
                    WalletSecurityGrant(
                        grantId = firstChallenge.challengeId,
                        assurance = firstChallenge.requiredAssurance,
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                        evidence = mapOf("challenge_id" to firstChallenge.challengeId),
                    ),
                )

            val prepareFailed = adapter.handle(context, waiting, WalletInteractionAction.approveSecurityChallenge(firstGrant))

            assertEquals(WalletInteractionStatus.Failed, prepareFailed.status)
            // The grant was redeemed before this failure: the offer is spent and only this session continues.
            assertEquals(WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED_AFTER_REDEMPTION, prepareFailed.error?.code)
            assertEquals(WalletFailureDisposition.RESUMABLE, prepareFailed.error?.disposition)
            assertFalse(prepareFailed.terminal)
            assertEquals(1, refreshProvider.callCount)
            assertEquals("legacy-refresh-token", refreshProvider.lastRequest?.refreshToken)
            assertEquals("legacy-refreshed-access", context.oid4vciState().tokens?.accessToken)
            assertEquals("legacy-refresh-token", context.oid4vciState().tokens?.refreshToken, "an omitted replacement token retains the stored refresh token")
            assertEquals(false, context.oid4vciState().pendingProofs?.approved)
            assertEquals(true, context.oid4vciState().pendingProofs?.requiresRepreparation)
            assertEquals(0, holder.finalizeProofCallCount)
            assertEquals(null, holder.requestedAccessToken)

            val refreshedApproval = adapter.handle(context, prepareFailed, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.SecurityUnlockRequired, refreshedApproval.status)
            assertEquals(false, context.oid4vciState().pendingProofs?.requiresRepreparation)
            assertEquals(false, context.oid4vciState().pendingProofs?.approved)
            assertEquals(1, refreshProvider.callCount, "retry reuses the refreshed token")
            assertEquals(listOf(listOf("lazy-key-1"), listOf("lazy-key-1")), holder.requestedCredentialProofKeyIds)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size, "retry does not replay the consumed pre-authorized grant")

            val secondChallenge = requireNotNull(refreshedApproval.securityChallenge)
            val secondGrant =
                context.sensitiveInputAuthority.registerSecurityGrant(
                    context.sessionId,
                    WalletSecurityGrant(
                        grantId = secondChallenge.challengeId,
                        assurance = secondChallenge.requiredAssurance,
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                        evidence = mapOf("challenge_id" to secondChallenge.challengeId),
                    ),
                )
            val completed = adapter.handle(context, refreshedApproval, WalletInteractionAction.approveSecurityChallenge(secondGrant))

            assertEquals(WalletInteractionStatus.Completed, completed.status)
            assertEquals("legacy-refreshed-access", holder.requestedAccessToken)
            assertEquals(1, refreshProvider.callCount)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size, "the spent issuance grant is not replayed")
        }

    @Test
    fun expiredTokenRefreshRefusalNeverFinalizesProofsOrRequestsCredential() =
        runTest {
            suspend fun assertRefused(
                sessionId: String,
                refreshToken: String?,
                response: IdkResult<TokenResponseWithContext, IdkError>,
                expectedCode: String,
                expectedRefreshCalls: Int,
            ) {
                val holder = RecordingOid4vciHolderService(tokenRefreshToken = refreshToken, tokenExpiresInSeconds = 0)
                val refreshProvider = FixedOid4vciRefreshTokenGrantProvider(response)
                val adapter = lazyKeyAdapter(holder, LazyHolderKeyOptionsProvider(), refreshProvider)
                val context =
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId(sessionId),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        privateSessionStore = RecordingPrivateSessionStore(),
                        securityGate = object : WalletSecurityGate {
                            override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult =
                                WalletSecurityGateResult.ChallengeRequired(
                                    WalletSecurityChallenge(
                                        challengeId = request.operationId,
                                        kind = WalletSecurityChallengeKind.PASSKEY,
                                        reasonKey = "wallet.interaction.security.authorization_required",
                                    ),
                                )
                        },
                    )
                val started = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
                val waiting = adapter.handle(context, started.state, started.state.acceptOfferAction())
                val challenge = requireNotNull(waiting.securityChallenge)
                val grantRef =
                    context.sensitiveInputAuthority.registerSecurityGrant(
                        context.sessionId,
                        WalletSecurityGrant(
                            grantId = challenge.challengeId,
                            assurance = challenge.requiredAssurance,
                            expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                            evidence = mapOf("challenge_id" to challenge.challengeId),
                        ),
                    )

                val refused = adapter.handle(context, waiting, WalletInteractionAction.approveSecurityChallenge(grantRef))

                assertEquals(WalletInteractionStatus.Failed, refused.status)
                assertEquals(expectedCode, refused.error?.code)
                assertEquals(expectedRefreshCalls, refreshProvider.callCount)
                assertEquals(0, holder.finalizeProofCallCount, "proof finalization is unreachable when refresh is refused")
                assertEquals(null, holder.requestedAccessToken, "credential request is unreachable when refresh is refused")
            }

            assertRefused(
                sessionId = "expired-token-without-refresh-token",
                refreshToken = null,
                response = Ok(TokenResponseWithContext(accessToken = "unused", tokenType = "DPoP")),
                expectedCode = WalletInteractionFailureCodes.OID4VCI_REFRESH_TOKEN_MISSING,
                expectedRefreshCalls = 0,
            )
            assertRefused(
                sessionId = "expired-token-refresh-fails",
                refreshToken = "refresh-token-secret",
                response = Err(IdkError.fromString(code = "test.refresh_denied", message = "refresh refused")),
                expectedCode = WalletInteractionFailureCodes.OID4VCI_REFRESH_TOKEN_EXCHANGE_FAILED,
                expectedRefreshCalls = 1,
            )
        }

    @Test
    fun freshOrLifetimeUnknownTokenDoesNotEnterRefreshLoop() =
        runTest {
            suspend fun assertNoRefresh(sessionId: String, expiresInSeconds: Int?) {
                val holder = RecordingOid4vciHolderService(tokenRefreshToken = "refresh-token-secret", tokenExpiresInSeconds = expiresInSeconds)
                val refreshProvider =
                    FixedOid4vciRefreshTokenGrantProvider(
                        Ok(TokenResponseWithContext(accessToken = "unused-refreshed-token", tokenType = "DPoP")),
                    )
                val adapter = lazyKeyAdapter(holder, LazyHolderKeyOptionsProvider(), refreshProvider)
                val context =
                    WalletInteractionContext(
                        sessionId = WalletInteractionSessionId(sessionId),
                        walletUnitId = "wallet",
                        executionOwner = ProtocolExecutionOwner.WALLET_APP,
                        privateSessionStore = RecordingPrivateSessionStore(),
                        securityGate = object : WalletSecurityGate {
                            override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult =
                                WalletSecurityGateResult.ChallengeRequired(
                                    WalletSecurityChallenge(
                                        challengeId = request.operationId,
                                        kind = WalletSecurityChallengeKind.PASSKEY,
                                        reasonKey = "wallet.interaction.security.authorization_required",
                                    ),
                                )
                        },
                    )
                val started = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
                val waiting = adapter.handle(context, started.state, started.state.acceptOfferAction())
                val challenge = requireNotNull(waiting.securityChallenge)
                val grantRef =
                    context.sensitiveInputAuthority.registerSecurityGrant(
                        context.sessionId,
                        WalletSecurityGrant(
                            grantId = challenge.challengeId,
                            assurance = challenge.requiredAssurance,
                            expiresAtEpochSeconds = Clock.System.now().epochSeconds + 60,
                            evidence = mapOf("challenge_id" to challenge.challengeId),
                        ),
                    )

                val completed = adapter.handle(context, waiting, WalletInteractionAction.approveSecurityChallenge(grantRef))

                assertEquals(WalletInteractionStatus.Completed, completed.status)
                assertEquals(0, refreshProvider.callCount)
                assertEquals(1, holder.finalizeProofCallCount)
                assertEquals("access-token-secret", holder.requestedAccessToken)
            }

            assertNoRefresh("fresh-token-positive-expiry", expiresInSeconds = 900)
            assertNoRefresh("fresh-token-unknown-expiry", expiresInSeconds = null)
        }

    @Test
    fun holderKeyProvisioningFailureIsRepeatableAndLoggedWithItsCause() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val provider = LazyHolderKeyOptionsProvider(provisioningFailure = IllegalStateException("wallet.holder_verification_method_atomic_store_required"))
            val adapter = lazyKeyAdapter(holder, provider)
            val diagnostics = RecordingDiagnostics()
            val context = lazyKeyContext("key-provisioning-failure", diagnostics)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Failed, failed.status)
            assertFalse(failed.terminal)
            assertEquals(WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED, failed.error?.code)
            assertEquals(WalletFailureDisposition.REPEATABLE, failed.error?.disposition)
            assertEquals(0, holder.exchangedDpopProofJwtHistory.size, "a repeatable failure has not spent the pre-authorized code")
            val logged = diagnostics.events.single { it.event == "oid4vci.request_credential.failed" }
            assertEquals(WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED, logged.details["code"])
            assertTrue(logged.details.getValue("provider.exception").contains("wallet.holder_verification_method_atomic_store_required"))
            assertFalse(logged.details.values.any { it.contains("access-token-secret") || it.contains("pre-authorized-secret") })
        }

    @Test
    fun holderKeyStepUpKeepsChallengeAndRedeemsOnceAfterConfirmation() =
        runTest {
            val holder = RecordingOid4vciHolderService(offer = txCodeOffer())
            val provider = LazyHolderKeyOptionsProvider(provisioningFailure = com.sphereon.core.api.error.IdkErrorException(com.sphereon.core.api.service.StepUpChallenge.of("phr", 450L).toError()))
            val adapter = lazyKeyAdapter(holder, provider)
            val privateStore = RecordingPrivateSessionStore()
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("key-provisioning-retry"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val codeStep = adapter.handle(context, session.state, session.state.acceptOfferAction())
            assertEquals(WalletInteractionStatus.TxCodeRequired, codeStep.status)
            val failed = adapter.handle(context, codeStep, context.txCodeAction("123456"))

            assertEquals(WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_STEP_UP_REQUIRED, failed.error?.code)
            assertEquals("123456", privateStore.oid4vciState(failed.sessionId).txCode)
            assertEquals(mapOf("acr_values" to "phr", "max_age" to "450"), failed.error?.arguments)
            assertNull(holder.exchangedTxCode)
            assertFalse(failed.terminal)
            assertEquals(0, holder.exchangedDpopProofJwtHistory.size, "the grant is not redeemed without holder keys")
            assertEquals(null, privateStore.oid4vciState(failed.sessionId).tokens)

            provider.provisioningFailure = null
            val retried = adapter.handle(context, failed, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.Completed, retried.status)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size, "the pre-authorized code is redeemed exactly once")
            assertEquals("123456", holder.exchangedTxCode)
            assertEquals(2, provider.holderKeyCalls)
            assertEquals(listOf(listOf("lazy-key-2")), holder.requestedCredentialProofKeyIds)
            assertEquals("access-token-secret", holder.requestedAccessToken)
            assertNull(holder.receivedCredentialProofClientId, "resume must retain the anonymous token binding")
        }

    @Test
    fun retryAfterHolderKeyProvisioningFailureRedeemsTheStillUnspentGrantOnce() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val provider = LazyHolderKeyOptionsProvider(provisioningFailure = IllegalStateException("keystore locked"))
            val adapter = lazyKeyAdapter(holder, provider)
            val privateStore = RecordingPrivateSessionStore()
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("key-provisioning-retry"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED, failed.error?.code)
            assertFalse(failed.terminal)
            assertEquals(0, holder.exchangedDpopProofJwtHistory.size, "the grant is not redeemed without holder keys")
            assertEquals(null, privateStore.oid4vciState(failed.sessionId).tokens)

            provider.provisioningFailure = null
            val retried = adapter.handle(context, failed, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.Completed, retried.status)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size, "the pre-authorized code is redeemed exactly once")
            assertEquals(2, provider.holderKeyCalls)
            assertEquals(listOf(listOf("lazy-key-2")), holder.requestedCredentialProofKeyIds)
            assertEquals("access-token-secret", holder.requestedAccessToken)
            assertNull(holder.receivedCredentialProofClientId, "resume must retain the anonymous token binding")
        }

    @Test
    fun aRetryAfterTheExchangeSignsWithTheKeysProvisionedBeforeIt() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val provider = LazyHolderKeyOptionsProvider()
            val adapter = lazyKeyAdapter(holder, provider)
            val privateStore = RecordingPrivateSessionStore()
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("keys-kept-after-exchange"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            holder.failProofPreparationOnce = true

            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED_AFTER_REDEMPTION, failed.error?.code)
            assertEquals(WalletFailureDisposition.RESUMABLE, failed.error?.disposition)
            assertFalse(failed.terminal)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size)
            assertEquals("access-token-secret", privateStore.oid4vciState(failed.sessionId).tokens?.accessToken, "the issued token is kept for the continued request")
            assertEquals(listOf("lazy-key-1"), privateStore.oid4vciState(failed.sessionId).preRedemptionHolderKeyAliases)

            val retried = adapter.handle(context, failed, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionStatus.Completed, retried.status)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size, "the spent pre-authorized code is never exchanged again")
            assertEquals(1, provider.holderKeyCalls, "the retry reuses the keys provisioned before the exchange")
            assertEquals(listOf(listOf("lazy-key-1")), holder.requestedCredentialProofKeyIds)
            assertEquals("access-token-secret", holder.requestedAccessToken)
        }

    @Test
    fun continueIsRejectedOnAFailureThatIsNotRepeatableKeyProvisioning() =
        runTest {
            val holder = RecordingOid4vciHolderService(tokenEndpointErrors = mutableListOf("invalid_grant"))
            val provider = LazyHolderKeyOptionsProvider()
            val adapter = lazyKeyAdapter(holder, provider)
            val context = lazyKeyContext("continue-after-token-failure")
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            val retried = adapter.handle(context, failed, WalletInteractionAction.continueFlow())

            assertEquals(WalletInteractionFailureCodes.OID4VCI_ACTION_CONTINUE_NOT_ALLOWED, retried.error?.code)
            assertEquals(1, holder.exchangedDpopProofJwtHistory.size)
        }

    @Test
    fun authorizationCallbackForAnotherRequestLeavesThisReceiveWaitingForItsOwn() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder =
                RecordingOid4vciHolderService(
                    offer = RecordingOid4vciHolderService.authorizationCodeOffer(),
                    requirePar = true,
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = RecordingCredentialResponseReceiver(),
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("state-mismatch"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=auth-code"))
            val waiting = adapter.handle(context, session.state, session.state.acceptOfferAction())
            assertEquals(WalletInteractionStatus.AuthorizationRequired, waiting.status)

            val mismatched =
                adapter.handle(
                    context,
                    waiting,
                    context.authorizationCallbackAction("wallet://callback?code=other-code&state=another-request"),
                )

            assertEquals(WalletInteractionStatus.AuthorizationRequired, mismatched.status)
            assertFalse(mismatched.terminal)
            assertEquals(WalletInteractionFailureCodes.OID4VCI_AUTHORIZATION_STATE_MISMATCH, mismatched.error?.code)
            assertEquals(WalletFailureDisposition.REPEATABLE, mismatched.error?.disposition)
            assertEquals(null, holder.exchangedAuthorizationCode)
            val kept = privateStore.oid4vciState(mismatched.sessionId)
            assertEquals(null, kept.authorizationCallback)
            assertEquals("code-verifier-secret", kept.authorization?.codeVerifier)

            val completed =
                adapter.handle(
                    context,
                    mismatched,
                    context.authorizationCallbackAction("wallet://callback?code=authorization-code-secret&state=oauth-state"),
                )

            assertEquals(WalletInteractionStatus.Completed, completed.status)
            assertEquals("authorization-code-secret", holder.exchangedAuthorizationCode)
        }

    @Test
    fun optionsFailureIsLoggedWithTheCauseTypeAndMessage() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val provider = LazyHolderKeyOptionsProvider(optionsFailure = IllegalArgumentException("oid4vci.launch_attribute_boolean_invalid:oid4vci.use.par"))
            val adapter = lazyKeyAdapter(holder, provider)
            val diagnostics = RecordingDiagnostics()
            val context = lazyKeyContext("options-failure", diagnostics)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionFailureCodes.OID4VCI_OPTIONS_UNAVAILABLE, failed.error?.code)
            assertFalse(failed.terminal)
            val logged = diagnostics.events.single { it.event == "oid4vci.request_credential.failed" }
            assertEquals("IllegalArgumentException", logged.details["options.type"])
            assertEquals("oid4vci.launch_attribute_boolean_invalid:oid4vci.use.par", logged.details["options.message"])
        }

    private fun lazyKeyContext(
        sessionId: String,
        diagnostics: WalletInteractionDiagnostics = WalletInteractionDiagnostics.none,
    ) = WalletInteractionContext(
        sessionId = WalletInteractionSessionId(sessionId),
        walletUnitId = "wallet",
        executionOwner = ProtocolExecutionOwner.WALLET_APP,
        privateSessionStore = RecordingPrivateSessionStore(),
        diagnostics = diagnostics,
    )

    private fun lazyKeyAdapter(
        holder: RecordingOid4vciHolderService,
        provider: LazyHolderKeyOptionsProvider,
        refreshTokenGrantProvider: Oid4vciRefreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
    ) = Oid4vciWalletInteractionProtocolAdapter(
        holder = holder,
        issuanceExecutor =
            Oid4vciHolderIssuanceExecutor(
                holder = holder,
                credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                optionsProvider = provider,
                credentialReceiver = RecordingCredentialResponseReceiver(),
                nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                refreshTokenGrantProvider = refreshTokenGrantProvider,
                keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                tokenEndpointProofsProvider = RecordingDeferredDpopProofsProvider(),
            ),
    )

    private fun txCodeOffer() =
        RecordingOid4vciHolderService.preAuthorizedOffer().copy(
            grants =
                CredentialOfferGrants(
                    preAuthorizedCode =
                        PreAuthorizedCodeOfferGrant(
                            preAuthorizedCode = "pre-authorized-secret",
                            txCode = TxCodeConfig(inputMode = "numeric", length = 6, description = "Code from your letter"),
                        ),
                ),
        )

    private fun txCodeAdapter(holder: RecordingOid4vciHolderService) =
        Oid4vciWalletInteractionProtocolAdapter(
            holder = holder,
            issuanceExecutor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = RecordingCredentialResponseReceiver(),
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                    issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                    refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                    tokenEndpointProofsProvider = RecordingDeferredDpopProofsProvider(),
                ),
        )

    @Test
    fun holderIssuanceExecutorUsesExactMetadataCredentialIssuerIdentifierForProofAudience() =
        runTest {
            val metadataIssuer = "https://issuer.example/tenant"
            val holder =
                RecordingOid4vciHolderService(
                    offer =
                        RecordingOid4vciHolderService
                            .preAuthorizedOffer()
                            .copy(credentialIssuer = "$metadataIssuer/"),
                    metadata =
                        RecordingOid4vciHolderService
                            .issuerMetadata()
                            .copy(credentialIssuer = metadataIssuer),
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = RecordingCredentialResponseReceiver(),
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )

            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val result = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Completed, result.status)
            assertEquals(metadataIssuer, holder.receivedCredentialProofIssuerUrl)
        }

    // ---------------------------------------------------------------------------------------
    // KA-on-demand: the executor attaches a key attestation to the credential-request
    // proof only when the resolved credential configuration's `jwt` proof type declares
    // key_attestations_required, obtaining it via the injected Oid4vciKeyAttestationProvider.
    // ---------------------------------------------------------------------------------------

    @Test
    fun holderIssuanceExecutorAttachesKeyAttestationWhenCredentialConfigurationRequiresIt() =
        runTest {
            val holder = RecordingOid4vciHolderService(metadata = RecordingOid4vciHolderService.metadataRequiringKeyAttestation())
            val receiver = RecordingCredentialResponseReceiver()
            val keyAttestationProvider = FixedOid4vciKeyAttestationProvider()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = keyAttestationProvider,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )

            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals("key-attestation-jwt-secret", holder.receivedKeyAttestationJwt)
            assertEquals("wallet", keyAttestationProvider.lastRequest?.walletUnitId)
            assertEquals("test:oid4vci-operation", keyAttestationProvider.lastRequest?.operationBinding)
            assertEquals("key-1", keyAttestationProvider.lastRequest?.signingKeyId)
            assertNotNull(keyAttestationProvider.lastRequest?.requirement, "the parsed key_attestations_required policy must reach the provider")
        }

    @Test
    fun holderIssuanceExecutorDoesNotAttachAKeyAttestationWhenNotRequired() =
        runTest {
            val holder = RecordingOid4vciHolderService()
            val receiver = RecordingCredentialResponseReceiver()
            val keyAttestationProvider = FixedOid4vciKeyAttestationProvider()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = keyAttestationProvider,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )

            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(null, holder.receivedKeyAttestationJwt, "the wallet must never attach a key attestation uninvited")
            assertEquals(null, keyAttestationProvider.lastRequest, "an unrequired key attestation must never even be requested")
        }

    @Test
    fun holderIssuanceExecutorFailsClosedWhenKeyAttestationIsRequiredButUnsupported() =
        runTest {
            val holder = RecordingOid4vciHolderService(metadata = RecordingOid4vciHolderService.metadataRequiringKeyAttestation())
            val receiver = RecordingCredentialResponseReceiver()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )

            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Failed, next.status)
            assertEquals("oid4vci.key_attestation_failed", next.error?.code)
            assertEquals(null, holder.receivedKeyAttestationJwt)
        }

    @Test
    fun holderIssuanceExecutorForwardsHaipTokenProofsToTokenExchange() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder = RecordingOid4vciHolderService()
            val receiver = RecordingCredentialResponseReceiver()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider =
                                StaticIssuanceOptionsProvider(
                                    haipTokenProofs =
                                        Oid4vciHaipTokenProofOptions(
                                            walletUnitId = "wallet-unit",
                                            walletAccountId = "wallet-account",
                                            walletName = "VDX Test Wallet",
                                            walletVersion = "1.0.0",
                                        ),
                                ),
                            credentialReceiver = receiver,
                            tokenEndpointProofsProvider =
                                FixedTokenEndpointProofsProvider(
                                    tokenProofs =
                                        Oid4vciTokenEndpointProofs(
                                            dpopProofJwt = "dpop.jwt",
                                            clientAttestationJwt = "attestation.jwt",
                                            clientAttestationPopJwt = "pop.jwt",
                                            clientAuthentication =
                                                ClientAuthenticationConfig.PrivateKeyJwt(
                                                    ClientAssertion(
                                                        clientId = "wallet-client",
                                                        assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                                                        assertion = "client.assertion.jwt",
                                                    ),
                                                ),
                                        ),
                                    credentialDpopProof = "credential-dpop.jwt",
                                ),
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals("dpop.jwt", holder.exchangedDpopProofJwt)
            assertEquals("attestation.jwt", holder.exchangedClientAttestationJwt)
            assertEquals("pop.jwt", holder.exchangedClientAttestationPopJwt)
            val auth = holder.exchangedClientAuthentication as ClientAuthenticationConfig.PrivateKeyJwt
            assertEquals(auth.assertion.clientId, holder.receivedCredentialProofClientId)
            assertEquals("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", auth.assertion.assertionType)
            assertEquals("client.assertion.jwt", auth.assertion.assertion)
            assertEquals("credential-dpop.jwt", holder.requestedDpopProofJwt)
        }

    @Test
    fun holderIssuanceExecutorRegeneratesTokenProofsForDpopNonceRetry() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder = RecordingOid4vciHolderService(tokenEndpointDpopNonceChallenge = "as-dpop-nonce")
            val receiver = RecordingCredentialResponseReceiver()
            val tokenProofsProvider = RotatingTokenEndpointProofsProvider()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            tokenEndpointProofsProvider = tokenProofsProvider,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Completed, next.status)
            assertEquals(2, holder.exchangedDpopProofJwtHistory.size)
            assertEquals(listOf<String?>("token-dpop-1", "token-dpop-2-nonce-as-dpop-nonce"), holder.exchangedDpopProofJwtHistory)
            val assertions =
                holder.exchangedClientAuthenticationHistory.map {
                    (it as ClientAuthenticationConfig.PrivateKeyJwt).assertion.assertion
                }
            assertEquals(listOf("client-assertion-1", "client-assertion-2"), assertions)
            assertEquals(listOf<String?>(null, "as-dpop-nonce"), tokenProofsProvider.requestedNonces)
        }

    @Test
    fun holderIssuanceExecutorPrefersDcSdJwtCredentialConfiguration() =
        runTest {
            val offer =
                CredentialOffer(
                    credentialIssuer = "https://issuer.example",
                    credentialConfigurationIds = listOf("w3c-sd-jwt", "identity"),
                    grants =
                        CredentialOfferGrants(
                            preAuthorizedCode =
                                PreAuthorizedCodeOfferGrant(
                                    preAuthorizedCode = "pre-authorized-secret",
                                ),
                        ),
                )
            val metadata =
                CredentialIssuerMetadata(
                    credentialIssuer = "https://issuer.example",
                    credentialEndpoint = "https://issuer.example/credential",
                    credentialConfigurationsSupported =
                        mapOf(
                            "w3c-sd-jwt" to CredentialConfigurationSupported(format = "vc+sd-jwt"),
                            "identity" to CredentialConfigurationSupported(format = "dc+sd-jwt"),
                        ),
                )
            val holder = RecordingOid4vciHolderService(offer = offer, metadata = metadata)
            val privateStore = RecordingPrivateSessionStore()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(credentialConfigurationId = null),
                            credentialReceiver = RecordingCredentialResponseReceiver(),
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals("identity", holder.requestedCredentialConfigurationId)
        }

    @Test
    fun holderIssuanceExecutorPollsDeferredCredentialOnRetry() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null)
            val dpopProofsProvider = RecordingDeferredDpopProofsProvider()
            val holder =
                RecordingOid4vciHolderService(
                    deferredEndpointDpopNonceChallenge = "deferred-dpop-nonce",
                    credentialResponse =
                        CredentialResponse(
                            transactionId = "deferred-transaction-secret",
                            interval = 3,
                            additionalParameters = mapOf("deferral_access_token" to JsonPrimitive("deferral-access-token-secret")),
                        ),
                    deferredCredentialResponse =
                        CredentialResponse(
                            credentials = listOf(CredentialResponseItem(JsonPrimitive("deferred-credential-secret"))),
                            notificationId = "deferred-notification-secret",
                        ),
                )
            val receiver = RecordingCredentialResponseReceiver()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = issuanceSessionStore,
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                            tokenEndpointProofsProvider = dpopProofsProvider,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            notificationDispatcher = testNotificationDispatcher(),
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val deferred = adapter.handle(context, session.state, session.state.acceptOfferAction())
            val retrieved =
                adapter.handle(
                    context,
                    deferred,
                    WalletInteractionAction.retryDeferredRetrieval(),
                )
            // The credential_accepted notification runs after the retrieval step returned.
            advanceUntilIdle()
            val deferredEncoded = Json.encodeToString(deferred)
            val retrievedEncoded = Json.encodeToString(retrieved)

            assertEquals(WalletInteractionStatus.DeferredRetrievalPending, deferred.status)
            assertEquals(3, deferred.deferred?.intervalSeconds)
            assertEquals(WalletInteractionStatus.Completed, retrieved.status)
            assertEquals("deferred-transaction-secret", holder.deferredTransactionId)
            assertEquals("deferral-access-token-secret", holder.deferredAccessToken)
            assertEquals(
                listOf<String?>("deferred-dpop-initial", "deferred-dpop-nonce-deferred-dpop-nonce"),
                holder.deferredDpopProofJwtHistory,
            )
            assertEquals(
                listOf(
                    "https://issuer.example/credential",
                    "https://issuer.example/deferred",
                    "https://issuer.example/deferred",
                    "https://issuer.example/notification",
                ),
                dpopProofsProvider.requestedUrls,
            )
            assertEquals(listOf<String?>(null, null, "deferred-dpop-nonce", null), dpopProofsProvider.requestedNonces)
            assertEquals("deferred-credential-secret", receiver.receivedCredentialValue)
            assertEquals("deferral-access-token-secret", issuanceSessionStore.storedDeferredAccessTokens["s1"])
            val deferredSession = assertNotNull(issuanceSessionStore.storedSessions["s1"])
            assertEquals(IssuanceSessionStatus.DEFERRED, deferredSession.status)
            assertEquals("deferred-transaction-secret", deferredSession.deferred?.transactionId)
            assertEquals(3, deferredSession.deferred?.retryPolicy?.initialDelaySeconds)
            assertFalse(deferredEncoded.contains("deferred-transaction-secret"))
            assertFalse(deferredEncoded.contains("access-token-secret"))
            assertFalse(retrievedEncoded.contains("deferred-credential-secret"))
        }

    @Test
    fun deferredRetrievalRefreshesAnExpiredAccessTokenWithTheRefreshToken() =
        runTest {
            val issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null)
            val holder =
                RecordingOid4vciHolderService(
                    credentialResponse = CredentialResponse(transactionId = "deferred-transaction", interval = 3),
                    tokenRefreshToken = "stored-refresh-token",
                    deferredInvalidTokenOnce = true,
                )
            val grants =
                FixedOid4vciRefreshTokenGrantProvider(
                    Ok(TokenResponseWithContext(accessToken = "refreshed-deferred-access-token", tokenType = "Bearer")),
                )
            val (adapter, context) = deferredAdapter(holder, issuanceSessionStore, grants)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val deferred = adapter.handle(context, session.state, session.state.acceptOfferAction())

            val retrieved = adapter.handle(context, deferred, WalletInteractionAction.retryDeferredRetrieval())

            assertEquals(WalletInteractionStatus.Completed, retrieved.status)
            assertEquals(listOf("access-token-secret", "refreshed-deferred-access-token"), holder.deferredAccessTokenHistory)
            assertEquals("deferred-transaction", holder.deferredTransactionId)
            assertEquals("refreshed-deferred-access-token", issuanceSessionStore.storedDeferredAccessTokens["s1"])
            assertEquals("stored-refresh-token", grants.lastRequest?.refreshToken)
        }

    @Test
    fun deferredRetrievalWithAnExpiredAccessTokenAndNoRefreshTokenAsksToRestartTheOffer() =
        runTest {
            val holder =
                RecordingOid4vciHolderService(
                    credentialResponse = CredentialResponse(transactionId = "deferred-transaction", interval = 3),
                    deferredInvalidTokenOnce = true,
                )
            val (adapter, context) = deferredAdapter(holder, RecordingWalletIssuanceSessionStore(refreshToken = null), Oid4vciRefreshTokenGrantProvider.unsupported)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))
            val deferred = adapter.handle(context, session.state, session.state.acceptOfferAction())

            val retrieved = adapter.handle(context, deferred, WalletInteractionAction.retryDeferredRetrieval())

            assertEquals(WalletInteractionStatus.Failed, retrieved.status)
            assertEquals(WalletInteractionFailureCodes.OID4VCI_OFFER_EXPIRED, retrieved.error?.code)
            assertEquals(1, holder.deferredAccessTokenHistory.size)
        }

    @Test
    fun deferralRecordsWhetherTheAccessTokenIsDpopBound() =
        runTest {
            val issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null)
            val holder = RecordingOid4vciHolderService(credentialResponse = CredentialResponse(transactionId = "deferred-transaction", interval = 3))
            val (adapter, context) = deferredAdapter(holder, issuanceSessionStore, Oid4vciRefreshTokenGrantProvider.unsupported, dpopEnabled = true)
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(true, issuanceSessionStore.storedSessions["s1"]?.deferred?.dpopBound)
        }

    private fun deferredAdapter(
        holder: RecordingOid4vciHolderService,
        issuanceSessionStore: RecordingWalletIssuanceSessionStore,
        grants: Oid4vciRefreshTokenGrantProvider,
        dpopEnabled: Boolean = false,
    ): Pair<Oid4vciWalletInteractionProtocolAdapter, WalletInteractionContext> {
        val adapter =
            Oid4vciWalletInteractionProtocolAdapter(
                holder = holder,
                issuanceExecutor =
                    Oid4vciHolderIssuanceExecutor(
                        holder = holder,
                        credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                        optionsProvider = DeferredTestOptionsProvider(dpopEnabled),
                        credentialReceiver = RecordingCredentialResponseReceiver(),
                        credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                        issuanceSessionStore = issuanceSessionStore,
                        refreshTokenGrantProvider = grants,
                        keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        tokenEndpointProofsProvider = RecordingDeferredDpopProofsProvider(),
                        nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    ),
            )
        val context =
            WalletInteractionContext(
                sessionId = WalletInteractionSessionId("s1"),
                walletUnitId = "wallet",
                executionOwner = ProtocolExecutionOwner.WALLET_APP,
                privateSessionStore = RecordingPrivateSessionStore(),
            )
        return adapter to context
    }

    @Test
    fun holderIssuanceExecutorReturnsRecoverableFailureWhenDeferredSchedulePersistenceFails() =
        runTest {
            val issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null, failPutSession = true)
            val holder =
                RecordingOid4vciHolderService(
                    credentialResponse = CredentialResponse(transactionId = "deferred-transaction-secret", interval = 3),
                )
            val executor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = RecordingCredentialResponseReceiver(),
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                    issuanceSessionStore = issuanceSessionStore,
                    refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("deferred-schedule-persistence-failure"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = RecordingPrivateSessionStore(),
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val failed = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.Failed, failed.status)
            assertEquals("oid4vci.deferred_request_failed", failed.error?.code)
            assertFalse(failed.terminal, "a deferred schedule write is recoverable")
            assertTrue(issuanceSessionStore.storedSessions.isEmpty())
        }

    @Test
    fun blankTransactionIdDoesNotPersistDeferredLegAndFailsFastOnRetrieval() =
        runTest {
            // A credential response carrying a BLANK (non-null, empty string) transaction_id
            // alongside a valid deferred endpoint must not produce a stored DeferredLeg, and the
            // deferred-retrieval path must fail fast rather than send an empty transaction id to
            // the issuer. Proves the executor guard at handleCredentialResponse
            // (`!deferredCredentialEndpoint.isNullOrBlank() && transactionId.isNotBlank()`)
            // end-to-end through the adapter.
            val privateStore = RecordingPrivateSessionStore()
            val holder =
                RecordingOid4vciHolderService(
                    credentialResponse =
                        CredentialResponse(
                            transactionId = "",
                            interval = 3,
                        ),
                )
            val receiver = RecordingCredentialResponseReceiver()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=secret-offer"))

            val deferred = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.DeferredRetrievalPending, deferred.status)
            assertEquals(3, deferred.deferred?.intervalSeconds)
            assertEquals(null, privateStore.oid4vciState(deferred.sessionId).deferred, "a blank transaction_id must not persist a DeferredLeg")

            val retried = adapter.handle(context, deferred, WalletInteractionAction.retryDeferredRetrieval())

            assertEquals(WalletInteractionStatus.Failed, retried.status)
            assertEquals("oid4vci.deferred_endpoint_missing", retried.error?.code)
            assertEquals(null, holder.deferredTransactionId, "the holder must never be asked to retrieve with a blank transaction id")
        }

    @Test
    fun discoveredAsHookSuppliesIdentityBeforeMissingClientGuard() = runTest {
        val holder = RecordingOid4vciHolderService(offer = RecordingOid4vciHolderService.authorizationCodeOffer(), requirePar = true)
        var discoveries = 0
        val provider = object : Oid4vciIssuanceOptionsProvider {
            override suspend fun options(context: WalletInteractionContext, state: WalletInteractionState, resolvedOffer: ResolvedCredentialOffer, existingHolderKeyAliases: List<String>) =
                Oid4vciHolderIssuanceOptions(signingKeyIds = listOf("key-1"))
            override suspend fun afterAuthorizationServerDiscovery(context: WalletInteractionContext, state: WalletInteractionState, resolvedOffer: ResolvedCredentialOffer, options: Oid4vciHolderIssuanceOptions, authorizationServer: ResolvedAuthorizationServer): Oid4vciHolderIssuanceOptions {
                assertEquals("https://as.example", authorizationServer.issuer)
                assertEquals("https://as.example/token", authorizationServer.tokenEndpoint)
                assertEquals(null, options.clientId)
                discoveries++
                return options.copy(clientId = "server-owned-client", redirectUri = "wallet://callback")
            }
        }
        val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = Oid4vciHolderIssuanceExecutor(
            holder = holder, credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder), optionsProvider = provider,
            credentialReceiver = RecordingCredentialResponseReceiver(), nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
            credentialStore = RecordingWalletCredentialStore(existingRecord = null), issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported, keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported))
        val context = WalletInteractionContext(sessionId = WalletInteractionSessionId("discovery-hook"), walletUnitId = "wallet", executionOwner = ProtocolExecutionOwner.WALLET_APP, privateSessionStore = RecordingPrivateSessionStore())
        val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=auth-code"))
        val next = adapter.handle(context, session.state, session.state.acceptOfferAction())
        assertEquals(WalletInteractionStatus.AuthorizationRequired, next.status)
        assertEquals(1, discoveries)
        assertEquals(true, holder.authorizationRequestUsePar)
    }

    @Test
    fun holderIssuanceExecutorBuildsAuthorizationRedirectForAuthorizationCodeGrant() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder =
                RecordingOid4vciHolderService(
                    offer = RecordingOid4vciHolderService.authorizationCodeOffer(),
                    requirePar = true,
                )
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = RecordingCredentialResponseReceiver(),
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=auth-code"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())
            val encoded = Json.encodeToString(next)

            assertEquals(WalletInteractionStatus.AuthorizationRequired, next.status)
            val handoffRef = assertNotNull(next.authorizationHandoffRef)
            assertEquals(
                "https://as.example/authorize?request=123",
                context.sensitiveInputAuthority.consume(
                    next.sessionId,
                    WalletInteractionSensitiveInputPurpose.OID4VCI_AUTHORIZATION_HANDOFF,
                    handoffRef,
                ),
            )
            assertEquals(
                null,
                context.sensitiveInputAuthority.consume(
                    next.sessionId,
                    WalletInteractionSensitiveInputPurpose.OID4VCI_AUTHORIZATION_HANDOFF,
                    handoffRef,
                ),
            )
            assertEquals("code-verifier-secret", privateStore.oid4vciState(next.sessionId).authorization?.codeVerifier)
            assertEquals(true, holder.authorizationRequestUsePar)
            assertEquals("https://as.example/par", holder.authorizationRequestParEndpoint)
            assertEquals("identity", holder.authorizationRequestScope)
            assertFalse(encoded.contains("code-verifier-secret"))

            val afterCallback =
                adapter.handle(
                    context,
                    next,
                    context.authorizationCallbackAction("wallet://callback?code=authorization-code-secret&state=oauth-state"),
                )
            val afterCallbackEncoded = Json.encodeToString(afterCallback)

            assertEquals(WalletInteractionStatus.Completed, afterCallback.status)
            assertEquals("authorization-code-secret", holder.exchangedAuthorizationCode)
            assertEquals("code-verifier-secret", holder.exchangedCodeVerifier)
            assertEquals("access-token-from-code-secret", holder.requestedAccessToken)
            assertFalse(afterCallbackEncoded.contains("authorization-code-secret"))
            assertFalse(afterCallbackEncoded.contains("code-verifier-secret"))
            assertFalse(afterCallbackEncoded.contains("access-token-from-code-secret"))
        }

    @Test
    fun holderIssuanceExecutorAuthenticatesParAndRegeneratesProofsForDpopNonceRetry() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder =
                RecordingOid4vciHolderService(
                    offer = RecordingOid4vciHolderService.authorizationCodeOffer(),
                    requirePar = true,
                    parEndpointDpopNonceChallenge = "par-dpop-nonce",
                )
            val proofsProvider = RotatingTokenEndpointProofsProvider()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = RecordingCredentialResponseReceiver(),
                            tokenEndpointProofsProvider = proofsProvider,
                            nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=auth-code"))

            val next = adapter.handle(context, session.state, session.state.acceptOfferAction())

            assertEquals(WalletInteractionStatus.AuthorizationRequired, next.status)
            assertEquals(listOf<String?>("token-dpop-1", "token-dpop-2-nonce-par-dpop-nonce"), holder.authorizationRequestDpopProofJwtHistory)
            val assertions =
                holder.authorizationRequestClientAuthenticationHistory.map {
                    (it as ClientAuthenticationConfig.PrivateKeyJwt).assertion.assertion
                }
            assertEquals(listOf("client-assertion-1", "client-assertion-2"), assertions)
            assertEquals(listOf<String?>(null, "par-dpop-nonce"), proofsProvider.requestedNonces)
        }

    @Test
    fun holderIssuanceExecutorRunsIaeNestedPresentationWithoutLeakingSecrets() =
        runTest {
            val privateStore = RecordingPrivateSessionStore()
            val holder =
                RecordingOid4vciHolderService(
                    offer = RecordingOid4vciHolderService.authorizationCodeOffer(),
                    interactiveAuthorization = true,
                )
            val nestedExecutor = RecordingNestedPresentationExecutor()
            val receiver = RecordingCredentialResponseReceiver()
            val adapter =
                Oid4vciWalletInteractionProtocolAdapter(
                    holder = holder,
                    issuanceExecutor =
                        Oid4vciHolderIssuanceExecutor(
                            holder = holder,
                            credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                            optionsProvider = StaticIssuanceOptionsProvider(),
                            credentialReceiver = receiver,
                            nestedPresentationExecutor = nestedExecutor,
                            credentialStore = RecordingWalletCredentialStore(existingRecord = null),
                            issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                            refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                            keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                        ),
                )
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val session = adapter.start(context, WalletEntryPoint.rawQr("openid-credential-offer://?credential_offer=iae"))

            val challenge = adapter.handle(context, session.state, session.state.acceptOfferAction())
            val completed =
                adapter.handle(
                    context,
                    challenge,
                    WalletInteractionAction.selectCredentials(
                        WalletCredentialSelection(mapOf("identity" to listOf("presentation-cred-1"))),
                    ),
                )
            val challengeEncoded = Json.encodeToString(challenge)
            val completedEncoded = Json.encodeToString(completed)

            assertEquals(WalletInteractionStatus.CredentialSelection, challenge.status)
            assertEquals("auth-session-secret", privateStore.oid4vciState(challenge.sessionId).iae?.authSession)
            assertEquals("https://as.example/iae", holder.lastInitiateIaeArgs?.iaeEndpoint)
            assertEquals(listOf("urn:openid:dcp:ia:openid4vp_presentation"), holder.lastInitiateIaeArgs?.interactionTypesSupported)
            assertEquals("auth-session-secret", holder.lastFollowUpIaeArgs?.authSession)
            assertEquals(listOf("urn:openid:dcp:ia:openid4vp_presentation"), holder.lastFollowUpIaeArgs?.interactionTypesSupported)
            assertEquals(
                "vp-token-secret",
                holder.lastFollowUpIaeArgs
                    ?.openid4vpResponse
                    ?.get("vp_token")
                    ?.toString()
                    ?.trim('"')
            )
            assertEquals("iae-authorization-code-secret", holder.exchangedAuthorizationCode)
            assertEquals("iae-code-verifier-secret-0123456789abcdefghijk", holder.exchangedCodeVerifier)
            assertEquals("access-token-from-code-secret", holder.requestedAccessToken)
            assertEquals("credential-secret", receiver.receivedCredentialValue)
            assertEquals(mapOf("identity" to listOf("presentation-cred-1")), nestedExecutor.lastSelection?.selectedCredentialIdsByRequirement)
            assertEquals(WalletInteractionStatus.Completed, completed.status)
            listOf(
                "auth-session-secret",
                "vp-token-secret",
                "iae-code-verifier-secret-0123456789abcdefghijk",
                "access-token-from-code-secret",
                "credential-secret",
            ).forEach { forbidden ->
                assertFalse(challengeEncoded.contains(forbidden), "Challenge state leaked $forbidden")
                assertFalse(completedEncoded.contains(forbidden), "Completed state leaked $forbidden")
            }
        }

    // -----------------------------------------------------------------------------------------
    // Wallet-initiated credential refresh entry point.
    // -----------------------------------------------------------------------------------------

    @Test
    fun refreshParsedEntryPointIsAStrongMatch() =
        runTest {
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured)

            val match =
                adapter.canHandle(
                    WalletEntryPoint.parsed(
                        type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                        value = buildJsonObject { put("credentialRecordId", "cred-record-1") },
                        source = "wallet",
                    ),
                )

            assertEquals(WalletProtocolMatchStrength.STRONG, match.strength)
        }

    @Test
    fun refreshEntryPointWithoutCredentialRecordIdFailsFastWithATypedError() =
        runTest {
            // An explicitly unavailable test executor proves the adapter's own entry-point
            // validation rejects a malformed refresh payload before touching the executor.
            val adapter = Oid4vciWalletInteractionProtocolAdapter(issuanceExecutor = Oid4vciIssuanceExecutor.notConfigured)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                    value = buildJsonObject { },
                    source = "wallet",
                )

            val session = adapter.start(context, entryPoint)

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("oid4vci.refresh_credential_record_id_missing", session.state.error?.code)
            assertTrue(session.state.terminal)
        }

    @Test
    fun refreshEntryPointDrivesSessionToTerminalCompletedOnSuccessReusingTheExistingHolderKey() =
        runTest {
            val existingRecord = refreshableRecord()
            val credentialStore = RecordingWalletCredentialStore(existingRecord)
            val issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = "stored-refresh-token")
            val grantProvider =
                FixedOid4vciRefreshTokenGrantProvider(
                    Ok(
                        TokenResponseWithContext(
                            accessToken = "refreshed-access-token",
                            tokenType = "Bearer",
                            authorizationDetails =
                                listOf(
                                    buildJsonObject {
                                        put("type", "openid_credential")
                                        put("credential_configuration_id", "identity")
                                        put("credential_identifiers", buildJsonArray { add("reminted-identity-identifier") })
                                    },
                                ),
                        ),
                    ),
                )
            val holder = RecordingOid4vciHolderService()
            val receiver = RecordingCredentialResponseReceiver()
            val executor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = receiver,
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = credentialStore,
                    issuanceSessionStore = issuanceSessionStore,
                    refreshTokenGrantProvider = grantProvider,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = executor)
            val privateStore = RecordingPrivateSessionStore()
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                    value = buildJsonObject { put("credentialRecordId", existingRecord.id) },
                    source = "wallet",
                )

            val session = adapter.start(context, entryPoint)

            assertEquals(WalletInteractionStatus.Completed, session.state.status)
            assertTrue(session.state.terminal)
            assertEquals("credential-secret", receiver.receivedCredentialValue)
            assertEquals("refreshed-access-token", holder.requestedAccessToken)
            assertEquals("reminted-identity-identifier", holder.requestedCredentialIdentifier)
            assertEquals(null, holder.requestedCredentialConfigurationId)
            assertEquals("stored-refresh-token", grantProvider.lastRequest?.refreshToken, "the STORED refresh token must be used, not a caller-supplied one")
            // REUSE, not mint: the existing active instance's holder key must be the one presented on
            // reissuance, never a fresh key from the (unlinkability-minting) options provider.
            assertEquals(
                listOf("wallet-holder-key-refresh"),
                privateStore.oid4vciState(session.state.sessionId).holderKeyAliases,
            )
        }

    @Test
    fun refreshEntryPointFailsWithTypedErrorWhenCredentialRecordIsUnknown() =
        runTest {
            val credentialStore = RecordingWalletCredentialStore(existingRecord = null)
            val holder = RecordingOid4vciHolderService()
            val executor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = RecordingCredentialResponseReceiver(),
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = credentialStore,
                    issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = "unused"),
                    refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                    value = buildJsonObject { put("credentialRecordId", "unknown-record") },
                    source = "wallet",
                )

            val session = adapter.start(context, entryPoint)

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("oid4vci.refresh_record_not_found", session.state.error?.code)
            assertTrue(session.state.terminal)
        }

    @Test
    fun refreshEntryPointRefreshesEveryActiveCredentialInstanceWithoutDroppingSiblings() =
        runTest {
            val singleton = refreshableRecord()
            val secondActive =
                singleton.instances.single().copy(
                    id = "credential-instance-refresh-sibling",
                    holderKeyRef = KeyRef(alias = "wallet-holder-key-refresh-sibling"),
                )
            val batchedRecord = singleton.copy(instances = singleton.instances + secondActive)
            val holder =
                RecordingOid4vciHolderService(
                    metadata =
                        RecordingOid4vciHolderService.issuerMetadata().copy(
                            batchCredentialIssuance = BatchCredentialIssuance(batchSize = 2),
                        ),
                    credentialResponse =
                        CredentialResponse(
                            credentials =
                                listOf(
                                    CredentialResponseItem(JsonPrimitive("refreshed-credential-1")),
                                    CredentialResponseItem(JsonPrimitive("refreshed-credential-2")),
                                ),
                        ),
                )
            val receiver = RecordingCredentialResponseReceiver()
            val dpopProofsProvider = RecordingDeferredDpopProofsProvider()
            val grantProvider =
                FixedOid4vciRefreshTokenGrantProvider(
                    Ok(
                        TokenResponseWithContext(
                            accessToken = "refreshed-batch-access-token",
                            tokenType = "Bearer",
                        ),
                    ),
                )
            val executor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = receiver,
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = RecordingWalletCredentialStore(batchedRecord),
                    issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = "must-not-be-used"),
                    refreshTokenGrantProvider = grantProvider,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                    tokenEndpointProofsProvider = dpopProofsProvider,
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = executor)
            val privateStore = RecordingPrivateSessionStore()
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                    privateSessionStore = privateStore,
                )

            val session =
                adapter.start(
                    context,
                    WalletEntryPoint.parsed(
                        type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                        value = buildJsonObject { put("credentialRecordId", batchedRecord.id) },
                        source = "wallet",
                    ),
                )

            assertEquals(WalletInteractionStatus.Completed, session.state.status)
            assertEquals(listOf("refreshed-credential-1", "refreshed-credential-2"), receiver.receivedCredentialValues)
            assertEquals("https://issuer.example/credential", holder.requestedCredentialEndpoint)
            assertEquals("https://issuer.example/credential", dpopProofsProvider.requestedUrls.last())
            assertEquals(
                listOf("wallet-holder-key-refresh", "wallet-holder-key-refresh-sibling"),
                privateStore.oid4vciState(session.state.sessionId).holderKeyAliases,
            )
            assertEquals(
                listOf(listOf("wallet-holder-key-refresh"), listOf("wallet-holder-key-refresh-sibling")),
                holder.requestedCredentialProofKeyIds,
            )
            assertTrue(session.state.terminal)
        }

    @Test
    fun refreshEntryPointFailsWithTypedErrorWhenRefreshTokenIsMissing() =
        runTest {
            val existingRecord = refreshableRecord()
            val holder = RecordingOid4vciHolderService()
            val executor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = RecordingCredentialResponseReceiver(),
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = RecordingWalletCredentialStore(existingRecord),
                    issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = null),
                    refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                    value = buildJsonObject { put("credentialRecordId", existingRecord.id) },
                    source = "wallet",
                )

            val session = adapter.start(context, entryPoint)

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("oid4vci.refresh_token_missing", session.state.error?.code)
            assertTrue(session.state.terminal)
        }

    @Test
    fun refreshEntryPointFailsWithTypedErrorWhenRefreshMethodIsUnsupported() =
        runTest {
            val existingRecord = refreshableRecord(refreshMethod = CredentialRefreshMethod.MANUAL_IMPORT)
            val holder = RecordingOid4vciHolderService()
            val executor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = RecordingCredentialResponseReceiver(),
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = RecordingWalletCredentialStore(existingRecord),
                    issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = "stored-refresh-token"),
                    refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                    value = buildJsonObject { put("credentialRecordId", existingRecord.id) },
                    source = "wallet",
                )

            val session = adapter.start(context, entryPoint)

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("oid4vci.refresh_method_unsupported", session.state.error?.code)
            assertTrue(session.state.terminal)
        }

    @Test
    fun refreshEntryPointFailsNonTerminallyWhenNoRefreshTokenGrantProviderIsConfigured() =
        runTest {
            // A fully valid refresh (known record, OID4VCI_REISSUANCE, a stored refresh token) with
            // NO wired grant provider (the wallet-runner's current default, see WalletRunnerDi) must
            // still degrade to a typed, RETRYABLE failure - never an exception, never a silently
            // dropped refresh.
            val existingRecord = refreshableRecord()
            val holder = RecordingOid4vciHolderService()
            val executor =
                Oid4vciHolderIssuanceExecutor(
                    holder = holder,
                    credentialRequestProofProvider = HolderServiceOid4vciCredentialRequestProofProvider(holder),
                    optionsProvider = StaticIssuanceOptionsProvider(),
                    credentialReceiver = RecordingCredentialResponseReceiver(),
                    nestedPresentationExecutor = WalletNestedPresentationExecutor.notConfigured,
                    credentialStore = RecordingWalletCredentialStore(existingRecord),
                    issuanceSessionStore = RecordingWalletIssuanceSessionStore(refreshToken = "stored-refresh-token"),
                    refreshTokenGrantProvider = Oid4vciRefreshTokenGrantProvider.unsupported,
                    keyAttestationProvider = Oid4vciKeyAttestationProvider.unsupported,
                )
            val adapter = Oid4vciWalletInteractionProtocolAdapter(holder = holder, issuanceExecutor = executor)
            val context =
                WalletInteractionContext(
                    sessionId = WalletInteractionSessionId("s1"),
                    walletUnitId = "wallet",
                    executionOwner = ProtocolExecutionOwner.WALLET_APP,
                )
            val entryPoint =
                WalletEntryPoint.parsed(
                    type = Oid4vciWalletInteractionProtocolAdapter.REFRESH_PARSED_TYPE,
                    value = buildJsonObject { put("credentialRecordId", existingRecord.id) },
                    source = "wallet",
                )

            val session = adapter.start(context, entryPoint)

            assertEquals(WalletInteractionStatus.Failed, session.state.status)
            assertEquals("oid4vci.refresh_token_exchange_failed", session.state.error?.code)
            assertEquals(WalletFailureDisposition.TERMINAL, session.state.error?.disposition)
            assertFalse(session.state.terminal, "state.terminal and disposition answer different questions")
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

/**
 * Test-only decode of the single typed OID4VCI private session state blob, mirroring the
 * production [oid4vciState] extension but reading from a [RecordingPrivateSessionStore] the
 * test already holds a direct reference to (rather than a [WalletInteractionContext]).
 */
private suspend fun RecordingPrivateSessionStore.oid4vciState(sessionId: WalletInteractionSessionId): Oid4vciPrivateSessionState {
    val raw = get(sessionId, Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID)?.values?.get("state") ?: return Oid4vciPrivateSessionState()
    return Json.decodeFromString(Oid4vciPrivateSessionState.serializer(), raw)
}

/**
 * Builds a wallet-holding-already-issued-credential fixture suitable for
 * [Oid4vciHolderIssuanceExecutor.refreshCredential]: one ACTIVE instance carrying a holder key
 * DISTINCT from anything an issuance options provider would mint, so REUSE-vs-mint assertions are
 * unambiguous, plus `issuanceProvenance` matching [RecordingOid4vciHolderService]'s default fixture
 * (issuer `https://issuer.example`, credential configuration id `identity`) so the fake holder
 * service's canned responses line up without per-test overrides.
 */
private fun refreshableRecord(
    id: String = "cred-record-refresh-1",
    holderKeyAlias: String = "wallet-holder-key-refresh",
    refreshMethod: CredentialRefreshMethod = CredentialRefreshMethod.OID4VCI_REISSUANCE,
): CredentialRecord {
    val now = Clock.System.now()
    val instance =
        CredentialInstance(
            id = "$id-instance-1",
            walletUnitId = "wallet",
            credentialRecordId = id,
            format = CredentialFormat.SD_JWT_VC,
            raw = "existing-credential-body",
            bodyStorageRef = BodyStorageRef(kind = BodyStorageKind.WALLET_STORE, path = "wallet-units/wallet/credentials/$id/instances/$id-instance-1/body"),
            holderKeyRef = KeyRef(alias = holderKeyAlias),
            lifecycleState = CredentialLifecycleState.ACTIVE,
            storedAt = now,
            updatedAt = now,
        )
    return CredentialRecord(
        id = id,
        walletUnitId = "wallet",
        issuerRef = IdentifierRef(type = IdentifierType("https"), value = "https://issuer.example"),
        format = CredentialFormat.SD_JWT_VC,
        credentialTypeRefs =
            setOf(
                CredentialTypeRef(
                    format = CredentialFormat.SD_JWT_VC,
                    kind = CredentialTypeRefKind.SD_JWT_VCT,
                    value = "https://credentials.example.com/employee",
                    source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                    primary = true,
                ),
            ),
        instances = listOf(instance),
        issuanceProvenance = IssuanceProvenance(credentialIssuerUrl = "https://issuer.example", credentialConfigurationId = "identity", issuedAt = now),
        refreshState = RefreshState(refreshMethod = refreshMethod, policy = RefreshPolicy()),
        createdAt = now,
        updatedAt = now,
    )
}

/**
 * Minimal in-memory [WalletCredentialStore] fake: seeded with (at most) one record, returned by id
 * from [getCredential]. `putCredential`/other reads are not exercised by the refresh tests (storage
 * on success goes through [RecordingCredentialResponseReceiver], a completely separate fake), so
 * they are implemented but not asserted on.
 */
private class RecordingWalletCredentialStore(
    private var existingRecord: CredentialRecord?,
) : WalletCredentialStore {
    override suspend fun putCredential(
        walletUnitId: String,
        record: CredentialRecord,
    ): IdkResult<CredentialRecord, IdkError> {
        existingRecord = record
        return Ok(record).asResult()
    }

    override suspend fun getCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialRecord?, IdkError> = Ok(existingRecord?.takeIf { it.id == credentialRecordId }).asResult()

    override suspend fun getMetadata(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialMetadata?, IdkError> = Ok(null).asResult()

    override suspend fun listMetadata(
        walletUnitId: String,
        filter: CredentialMetadataFilter,
    ): IdkResult<List<CredentialMetadata>, IdkError> = Ok(emptyList<CredentialMetadata>()).asResult()

    override suspend fun findByCredentialTypeRef(
        walletUnitId: String,
        ref: CredentialTypeRef,
    ): IdkResult<List<CredentialMetadata>, IdkError> = Ok(emptyList<CredentialMetadata>()).asResult()

    override suspend fun deleteCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<Boolean, IdkError> = Ok(false).asResult()
}

/** In-memory [WalletIssuanceSessionStore] fake for refresh and deferred-resume tests. */
private class RecordingWalletIssuanceSessionStore(
    private val refreshToken: String?,
    private val failPutSession: Boolean = false,
) : WalletIssuanceSessionStore {
    val storedSessions: MutableMap<String, IssuanceSession> = mutableMapOf()
    val storedDeferredAccessTokens: MutableMap<String, String> = mutableMapOf()

    override suspend fun putSession(
        walletUnitId: String,
        session: IssuanceSession,
    ): IdkResult<IssuanceSession, IdkError> {
        if (failPutSession) {
            return Err(IdkError.fromString(code = "FAKE_DEFERRED_SCHEDULE_PERSISTENCE_FAILED", message = "Deferred schedule persistence failed")).asResult()
        }
        storedSessions[session.id] = session
        return Ok(session).asResult()
    }

    override suspend fun getSession(
        walletUnitId: String,
        issuanceSessionId: String,
    ): IdkResult<IssuanceSession?, IdkError> = Ok(null).asResult()

    override suspend fun listSessions(
        walletUnitId: String,
        statuses: Set<IssuanceSessionStatus>,
    ): IdkResult<List<IssuanceSession>, IdkError> = Ok(emptyList<IssuanceSession>()).asResult()

    override suspend fun storeDeferredAccessToken(
        walletUnitId: String,
        issuanceSessionId: String,
        accessToken: String,
    ): IdkResult<SecretRef, IdkError> {
        storedDeferredAccessTokens[issuanceSessionId] = accessToken
        return Ok(SecretRef(id = "secret:deferred:$issuanceSessionId")).asResult()
    }

    override suspend fun getDeferredAccessToken(
        walletUnitId: String,
        issuanceSessionId: String,
    ): IdkResult<String?, IdkError> = Ok(storedDeferredAccessTokens[issuanceSessionId]).asResult()

    override suspend fun storeRefreshToken(
        walletUnitId: String,
        credentialRecordId: String,
        refreshToken: String,
    ): IdkResult<SecretRef, IdkError> = Ok(SecretRef(id = "secret:test")).asResult()

    override suspend fun getRefreshToken(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<String?, IdkError> = Ok(refreshToken).asResult()

    override suspend fun deleteSession(
        walletUnitId: String,
        issuanceSessionId: String,
    ): IdkResult<Boolean, IdkError> = Ok(true).asResult()
}

/** Records the last refresh-token-grant request and returns a fixed, caller-supplied response. */
private class FixedOid4vciRefreshTokenGrantProvider(
    private val response: IdkResult<TokenResponseWithContext, IdkError>,
) : Oid4vciRefreshTokenGrantProvider {
    var lastRequest: Oid4vciRefreshTokenGrantRequest? = null
    var callCount: Int = 0

    override suspend fun exchangeRefreshToken(request: Oid4vciRefreshTokenGrantRequest): IdkResult<TokenResponseWithContext, IdkError> {
        callCount += 1
        lastRequest = request
        return response
    }
}

private class RecordingIssuanceExecutor(
    private val result: Oid4vciIssuanceExecutionResult,
) : Oid4vciIssuanceExecutor {
    var requestCalls: Int = 0

    override suspend fun requestCredential(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        action: WalletInteractionAction?,
    ): Oid4vciIssuanceExecutionResult {
        requestCalls += 1
        return result
    }
}

/** Prepares the listed signatures of an Interactive Authorization presentation and receives the credential afterwards. */
private class NestedApprovalIssuanceExecutor(
    private val operations: List<WalletApprovalOperation>,
) : Oid4vciIssuanceExecutor {
    var prepareCalls: Int = 0
    var requestCalls: Int = 0

    override suspend fun prepareInteractiveAuthorizationPresentation(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletNestedPresentationExecutionResult<List<WalletApprovalOperation>> {
        prepareCalls += 1
        return WalletNestedPresentationExecutionResult.Success(operations)
    }

    override suspend fun requestCredential(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        action: WalletInteractionAction?,
    ): Oid4vciIssuanceExecutionResult {
        requestCalls += 1
        return Oid4vciIssuanceExecutionResult.Received()
    }
}

/**
 * Prepares proofs on the first request (writing the prepared batch to private state, as the real
 * executor does) and receives the credential once they are approved.
 */
private class ApprovalSequencedIssuanceExecutor(
    private val approval: Oid4vciIssuanceExecutionResult.ProofApprovalRequired,
) : Oid4vciIssuanceExecutor {
    var requestCalls: Int = 0
    var signingContinuations: Int = 0

    override suspend fun requestCredential(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        action: WalletInteractionAction?,
    ): Oid4vciIssuanceExecutionResult {
        requestCalls += 1
        val pending = context.oid4vciState().pendingProofs
        if (pending?.approved == true) {
            signingContinuations += 1
            return Oid4vciIssuanceExecutionResult.Received()
        }
        context.updateOid4vciState {
            it.copy(
                pendingProofs =
                    Oid4vciPrivateSessionState.PendingProofsLeg(
                        prepared =
                            PreparedCredentialRequestProofBatch(
                                approval.operations.map { operation ->
                                    PreparedCredentialRequestProof(
                                        exactSigningInputBase64Url = "input",
                                        protectedHeaderBase64Url = "header",
                                        payloadBase64Url = "payload",
                                        keyRef = WalletAttestedKeyRef(keyId = operation.keyRef, algorithm = "ES256"),
                                        algorithm = "ES256",
                                        keyInclusionMode = "JWK",
                                        walletUnitId = context.walletUnitId,
                                        walletAccountId = approval.walletAccountId,
                                        operationBinding = approval.operationBinding,
                                        operationType = "wallet.wsca.remote.sign",
                                        digestBinding = operation.operationHash,
                                        nonce = "nonce",
                                        audience = approval.audience,
                                        issuerUrl = approval.audience,
                                        clientId = null,
                                        cNonce = null,
                                        iatEpochSeconds = 0,
                                        integrityBinding = "integrity",
                                    )
                                },
                            ),
                        holderKeyAliases = approval.operations.map { it.keyRef },
                    ),
            )
        }
        return approval
    }
}

private class RecordingSecurityGate : WalletSecurityGate {
    var lastRequest: WalletSecurityGateRequest? = null

    override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult {
        lastRequest = request
        return WalletSecurityGateResult.Authorized(
            WalletSecurityGrant(
                grantId = request.operationId,
                assurance = request.requiredAssurance,
                evidence = mapOf("operation_binding" to "test:oid4vci-operation"),
            ),
        )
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

private class StaticIssuanceOptionsProvider(
    private val credentialConfigurationId: String? = null,
    private val haipTokenProofs: Oid4vciHaipTokenProofOptions? = null,
) : Oid4vciIssuanceOptionsProvider {
    override suspend fun options(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedOffer: ResolvedCredentialOffer,
        existingHolderKeyAliases: List<String>,
    ): Oid4vciHolderIssuanceOptions =
        Oid4vciHolderIssuanceOptions(
            signingKeyIds = existingHolderKeyAliases.ifEmpty { listOf("key-1") },
            operationBinding = "test:oid4vci-operation",
            clientId = "wallet-client",
            redirectUri = "wallet://callback",
            credentialConfigurationId = credentialConfigurationId,
            iaeCodeVerifier = "iae-code-verifier-secret-0123456789abcdefghijk",
            iaeCodeChallenge = "iae-code-challenge",
            iaeCodeChallengeMethod = "S256",
            haipTokenProofs = haipTokenProofs,
        )
}

private class FixedTokenEndpointProofsProvider(
    private val tokenProofs: Oid4vciTokenEndpointProofs,
    private val credentialDpopProof: String? = null,
) : Oid4vciTokenEndpointProofsProvider {
    override suspend fun proofs(request: Oid4vciTokenEndpointProofRequest): IdkResult<Oid4vciTokenEndpointProofs, IdkError> = Ok(tokenProofs).asResult()

    override suspend fun dpopProof(request: Oid4vciDpopProofRequest): IdkResult<String?, IdkError> = Ok(credentialDpopProof).asResult()
}

private class RotatingTokenEndpointProofsProvider : Oid4vciTokenEndpointProofsProvider {
    private var proofCount = 0
    val requestedNonces = mutableListOf<String?>()

    override suspend fun proofs(request: Oid4vciTokenEndpointProofRequest): IdkResult<Oid4vciTokenEndpointProofs, IdkError> {
        proofCount += 1
        requestedNonces += request.nonce
        val dpop = if (request.nonce == null) "token-dpop-$proofCount" else "token-dpop-$proofCount-nonce-${request.nonce}"
        return Ok(
            Oid4vciTokenEndpointProofs(
                dpopProofJwt = dpop,
                clientAuthentication =
                    ClientAuthenticationConfig.PrivateKeyJwt(
                        ClientAssertion(
                            clientId = "wallet-client",
                            assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                            assertion = "client-assertion-$proofCount",
                        ),
                    ),
            ),
        ).asResult()
    }

    override suspend fun dpopProof(request: Oid4vciDpopProofRequest): IdkResult<String?, IdkError> = Ok("credential-dpop.jwt").asResult()
}

private class RecordingDeferredDpopProofsProvider : Oid4vciTokenEndpointProofsProvider {
    val requestedUrls = mutableListOf<String>()
    val requestedNonces = mutableListOf<String?>()

    override suspend fun proofs(request: Oid4vciTokenEndpointProofRequest): IdkResult<Oid4vciTokenEndpointProofs, IdkError> =
        Ok(Oid4vciTokenEndpointProofs()).asResult()

    override suspend fun dpopProof(request: Oid4vciDpopProofRequest): IdkResult<String?, IdkError> {
        requestedUrls += request.httpUrl
        requestedNonces += request.nonce
        val endpoint =
            when {
                request.httpUrl.endsWith("/deferred") -> "deferred"
                request.httpUrl.endsWith("/notification") -> "notification"
                else -> "credential"
            }
        val suffix = request.nonce?.let { "nonce-$it" } ?: "initial"
        return Ok("$endpoint-dpop-$suffix").asResult()
    }
}

private const val RECORDED_CREDENTIAL_RESPONSE_BODY = "{\"credentials\":[{\"credential\":\"credential-secret\"}]}"

/** A receiver that refuses every credential, as the store receiver does when a proof does not verify. */
private class RefusingCredentialResponseReceiver : Oid4vciCredentialResponseReceiver {
    override suspend fun receiveCredentialResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedOffer: ResolvedCredentialOffer,
        credentialResponse: CredentialResponse,
        credentialResponseText: String?,
    ): List<WalletCredentialPreview> = error("the issued credential did not verify")
}

private class RecordingCredentialResponseReceiver : Oid4vciCredentialResponseReceiver {
    var receivedCredentialValue: String? = null
    var receivedCredentialResponseText: String? = null
    var receivedCredentialValues: List<String> = emptyList()

    override suspend fun receiveCredentialResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedOffer: ResolvedCredentialOffer,
        credentialResponse: CredentialResponse,
        credentialResponseText: String?,
    ): List<WalletCredentialPreview> {
        receivedCredentialResponseText = credentialResponseText
        receivedCredentialValues = credentialResponse.credentials.orEmpty().mapNotNull { it.credential?.toString()?.trim('"') }
        receivedCredentialValue = receivedCredentialValues.singleOrNull()
        return listOf(WalletCredentialPreview(id = "cred-1", name = "wallet.interaction.test.credential"))
    }
}

private class RecordingNestedPresentationExecutor : WalletNestedPresentationExecutor {
    var lastRequest: WalletNestedPresentationRequest? = null
    var lastSelection: WalletCredentialSelection? = null

    override suspend fun preparePresentation(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        request: WalletNestedPresentationRequest,
    ): WalletNestedPresentationExecutionResult<WalletNestedPresentationChallenge> {
        lastRequest = request
        return WalletNestedPresentationExecutionResult.Success(
            WalletNestedPresentationChallenge(
                credentialSelection =
                    WalletCredentialSelectionRequest(
                        requirements =
                            listOf(
                                WalletCredentialRequirement(
                                    id = "identity",
                                    format = "dc+sd-jwt",
                                    candidateCredentialIds = listOf("presentation-cred-1"),
                                ),
                            ),
                        satisfiable = true,
                    ),
                disclosure = WalletDisclosureSummary(),
                expiresInSeconds = 60,
            ),
        )
    }

    override suspend fun createPresentationResponse(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        action: WalletInteractionAction,
    ): WalletNestedPresentationExecutionResult<WalletNestedPresentationResponse> {
        lastSelection = action.selection
        return WalletNestedPresentationExecutionResult.Success(
            WalletNestedPresentationResponse(
                buildJsonObject {
                    put("vp_token", JsonPrimitive("vp-token-secret"))
                    put("presentation_submission", JsonPrimitive("{}"))
                },
            ),
        )
    }
}

private class RecordingOid4vciHolderService(
    private val offer: CredentialOffer = preAuthorizedOffer(),
    private val metadata: CredentialIssuerMetadata = issuerMetadata(),
    private val interactiveAuthorization: Boolean = false,
    private val requirePar: Boolean = false,
    private val tokenEndpointDpopNonceChallenge: String? = null,
    private val parEndpointDpopNonceChallenge: String? = null,
    private val deferredEndpointDpopNonceChallenge: String? = null,
    private val notificationEndpointDpopNonceChallenge: String? = null,
    /** When set, the notification endpoint refuses every notification with this error code. */
    private val notificationEndpointError: String? = null,
    /** When set, the notification endpoint answers only once this completes; a gate that never completes is a hanging endpoint. */
    private val notificationGate: CompletableDeferred<Unit>? = null,
    /** Completed when a notification reaches the endpoint, before the endpoint answers. */
    private val notificationStarted: CompletableDeferred<Unit>? = null,
    /** Completed when the endpoint has answered a notification. */
    private val notificationAnswered: CompletableDeferred<Unit>? = null,
    /** OAuth error codes the token endpoint answers with, one per call, before it succeeds. */
    private val tokenEndpointErrors: MutableList<String> = mutableListOf(),
    private val credentialResponse: CredentialResponse =
        CredentialResponse(
            credentials = listOf(CredentialResponseItem(JsonPrimitive("credential-secret"))),
            notificationId = "notification-secret",
        ),
    private val deferredCredentialResponse: CredentialResponse =
        CredentialResponse(
            credentials = listOf(CredentialResponseItem(JsonPrimitive("deferred-credential-secret"))),
            notificationId = "deferred-notification-secret",
        ),
    /** Refresh token the token endpoint returns with the access token. */
    private val tokenRefreshToken: String? = null,
    private val tokenExpiresInSeconds: Int? = null,
    /** The deferred endpoint answers `invalid_token` to the first request (an expired access token). */
    private val deferredInvalidTokenOnce: Boolean = false,
) : Oid4vciHolderService {
    var beforeAuthorizationServerSelection: suspend () -> Unit = {}
    var lastRawOffer: String? = null
    var exchangedTxCode: String? = null
    var exchangedAuthorizationCode: String? = null
    var exchangedCodeVerifier: String? = null
    var exchangedDpopProofJwt: String? = null
    var exchangedClientAttestationJwt: String? = null
    var exchangedClientAttestationPopJwt: String? = null
    var exchangedClientAuthentication: ClientAuthenticationConfig? = null
    val exchangedDpopProofJwtHistory = mutableListOf<String?>()
    val exchangedClientAuthenticationHistory = mutableListOf<ClientAuthenticationConfig?>()
    var requestedAccessToken: String? = null
    var receivedCredentialProofClientId: String? = "not-prepared"
    var requestedDpopProofJwt: String? = null
    var requestedCredentialEndpoint: String? = null
    var requestedCredentialConfigurationId: String? = null
    var requestedCredentialIdentifier: String? = null
    val requestedCredentialProofKeyIds = mutableListOf<List<String>>()
    var finalizeProofCallCount: Int = 0
    var failProofPreparationOnce: Boolean = false
    var deferredAccessToken: String? = null
    var deferredTransactionId: String? = null
    val deferredDpopProofJwtHistory = mutableListOf<String?>()
    val deferredAccessTokenHistory = mutableListOf<String>()
    var notificationEvent: CredentialNotificationEvent? = null
    var notificationEventDescription: String? = null
    val notificationDpopProofJwtHistory = mutableListOf<String?>()
    var notificationId: String? = null
    var notificationEndpointCalled: String? = null
    var notificationsAnswered: Int = 0
    var lastInitiateIaeArgs: InitiateIaeArgs? = null
    var lastFollowUpIaeArgs: FollowUpIaeArgs? = null
    var authorizationRequestUsePar: Boolean? = null
    var authorizationRequestParEndpoint: String? = null
    var authorizationRequestScope: String? = null
    val authorizationRequestDpopProofJwtHistory = mutableListOf<String?>()
    val authorizationRequestClientAuthenticationHistory = mutableListOf<ClientAuthenticationConfig?>()

    var parseOfferCalls: Int = 0
    var resolveOfferCalls: Int = 0

    override suspend fun parseCredentialOffer(rawOffer: String): IdkResult<CredentialOffer, IdkError> {
        lastRawOffer = rawOffer
        parseOfferCalls++
        return Ok(offer).asResult()
    }

    override suspend fun resolveCredentialOffer(offer: CredentialOffer): IdkResult<ResolvedCredentialOffer, IdkError> {
        resolveOfferCalls++
        return Ok(
            ResolvedCredentialOffer(
                offer = offer,
                issuerMetadata = metadata,
            ),
        ).asResult()
    }

    override suspend fun resolveIssuerMetadata(issuerUrl: String): IdkResult<CredentialIssuerMetadata, IdkError> = Ok(metadata).asResult()

    override suspend fun selectAuthorizationServer(
        issuerMetadata: CredentialIssuerMetadata,
        preferredAuthorizationServer: String?,
    ): IdkResult<ResolvedAuthorizationServer, IdkError> {
        beforeAuthorizationServerSelection()
        return Ok(
            ResolvedAuthorizationServer(
                authorizationServerUrl = "https://as.example",
                metadata =
                    AuthorizationServerMetadata(
                        issuer = "https://as.example",
                        tokenEndpoint = "https://as.example/token",
                        authorizationEndpoint = "https://as.example/authorize",
                        requirePushedAuthorizationRequests = requirePar,
                        pushedAuthorizationRequestEndpoint = if (requirePar) "https://as.example/par" else null,
                        authorizationChallengeEndpoint = if (interactiveAuthorization) "https://as.example/iae" else null,
                    ),
            ),
        ).asResult()
    }

    override suspend fun requestNonce(nonceEndpoint: String): IdkResult<NonceResponse, IdkError> = error("requestNonce is not used in these tests")

    override suspend fun requestAttestationChallenge(challengeEndpoint: String): IdkResult<AttestationChallengeResponse, IdkError> =
        error("requestAttestationChallenge is not used in these tests")

    override suspend fun exchangePreAuthorizedCode(
        tokenEndpoint: String,
        preAuthorizedCode: String,
        txCode: String?,
        clientId: String?,
        redirectUri: String?,
        dpopProofJwt: String?,
        clientAttestationJwt: String?,
        clientAttestationPopJwt: String?,
        clientAuthentication: ClientAuthenticationConfig?,
    ): IdkResult<TokenResponseWithContext, IdkError> {
        exchangedTxCode = txCode
        exchangedDpopProofJwt = dpopProofJwt
        exchangedClientAttestationJwt = clientAttestationJwt
        exchangedClientAttestationPopJwt = clientAttestationPopJwt
        exchangedClientAuthentication = clientAuthentication
        exchangedDpopProofJwtHistory += dpopProofJwt
        exchangedClientAuthenticationHistory += clientAuthentication
        tokenEndpointErrors.removeFirstOrNull()?.let { oauthError ->
            return Err(IdkError(code = oauthError, message = IdkError.Message(i18nKey = oauthError, defaultMessage = "Token endpoint error")))
        }
        if (tokenEndpointDpopNonceChallenge != null && exchangedDpopProofJwtHistory.size == 1) {
            return Err(
                IdkError(
                    code = "use_dpop_nonce",
                    message = IdkError.Message(i18nKey = "use_dpop_nonce", defaultMessage = "Token endpoint requires nonce in DPoP proof"),
                    meta = mapOf("dpop_nonce" to tokenEndpointDpopNonceChallenge),
                ),
            )
        }
        return Ok(
            TokenResponseWithContext(
                accessToken = "access-token-secret",
                tokenType = "Bearer",
                expiresIn = tokenExpiresInSeconds,
                cNonce = "nonce",
                refreshToken = tokenRefreshToken,
            ),
        ).asResult()
    }

    override suspend fun exchangeRefreshToken(
        tokenEndpoint: String,
        refreshToken: String,
        clientId: String?,
        dpopProofJwt: String?,
        clientAttestationJwt: String?,
        clientAttestationPopJwt: String?,
        clientAuthentication: ClientAuthenticationConfig?,
    ): IdkResult<TokenResponseWithContext, IdkError> =
        Ok(
            TokenResponseWithContext(
                accessToken = "refreshed-access-token-secret",
                tokenType = "Bearer",
                cNonce = "refreshed-nonce",
            ),
        ).asResult()

    var receivedKeyAttestationJwt: String? = null
    var receivedCredentialProofIssuerUrl: String? = null

    override suspend fun createCredentialRequestProof(
        walletUnitId: String?,
        operationBinding: String?,
        issuerUrl: String,
        cNonce: String?,
        signingKeyIds: List<String>,
        signingAlgorithm: String,
        clientId: String?,
        keyInclusionMode: JwsIdentifierMode,
        keyAttestationJwt: String?,
        proofType: String,
    ): IdkResult<CreatedProof, IdkError> {
        receivedCredentialProofIssuerUrl = issuerUrl
        receivedKeyAttestationJwt = keyAttestationJwt
        requestedCredentialProofKeyIds += signingKeyIds
        return Ok(CreatedProof(CredentialRequestProofs.jwt("proof-secret"))).asResult()
    }

    override suspend fun prepareCredentialRequestProofs(
        request: CredentialRequestProofPreparationRequest,
    ): IdkResult<PreparedCredentialRequestProofBatch, IdkError> {
        if (failProofPreparationOnce) {
            failProofPreparationOnce = false
            return Err(
                IdkError.fromString(
                    code = WalletInteractionFailureCodes.OID4VCI_HOLDER_KEY_PROVISIONING_FAILED,
                    message = "synthetic transient holder proof preparation refusal",
                ),
            )
        }
        receivedCredentialProofClientId = request.clientId
        receivedCredentialProofIssuerUrl = request.issuerUrl
        receivedKeyAttestationJwt = request.keyAttestationJwt
        requestedCredentialProofKeyIds += request.signingKeyIds
        return Ok(
            PreparedCredentialRequestProofBatch(
                request.signingKeyIds.map { keyId ->
                    PreparedCredentialRequestProof(
                        exactSigningInputBase64Url = "input-$keyId",
                        protectedHeaderBase64Url = "header",
                        payloadBase64Url = "payload",
                        keyRef = WalletAttestedKeyRef(keyId = keyId, algorithm = request.signingAlgorithm),
                        algorithm = request.signingAlgorithm,
                        keyInclusionMode = request.keyInclusionMode,
                        walletUnitId = request.walletUnitId,
                        walletAccountId = request.walletAccountId,
                        operationBinding = request.operationBinding,
                        operationType = "wallet.wsca.remote.sign",
                        digestBinding = "sha256:proof-$keyId",
                        nonce = request.cNonce ?: "nonce",
                        audience = request.issuerUrl,
                        issuerUrl = request.issuerUrl,
                        clientId = request.clientId,
                        cNonce = request.cNonce,
                        iatEpochSeconds = request.iatEpochSeconds,
                        keyAttestationJwt = request.keyAttestationJwt,
                        integrityBinding = "integrity-$keyId",
                    )
                },
            ),
        ).asResult()
    }

    override suspend fun finalizeCredentialRequestProofs(
        prepared: PreparedCredentialRequestProofBatch,
    ): IdkResult<CreatedProof, IdkError> {
        finalizeProofCallCount += 1
        return Ok(CreatedProof(CredentialRequestProofs.jwt(prepared.proofs.map { "proof-secret" }))).asResult()
    }

    override suspend fun requestCredential(
        credentialEndpoint: String,
        accessToken: String,
        dpopProofJwt: String?,
        credentialConfigurationId: String?,
        credentialIdentifier: String?,
        proofs: CredentialRequestProofs?,
        credentialResponseEncryption: RequestedCredentialResponseEncryption?,
        requestEncryptionJwk: JsonObject?,
        requestEncryptionAlg: String?,
        requestEncryptionEnc: String?,
        decryptionKeyId: String?,
    ): IdkResult<CredentialResponse, IdkError> {
        requestedCredentialEndpoint = credentialEndpoint
        requestedAccessToken = accessToken
        requestedDpopProofJwt = dpopProofJwt
        requestedCredentialConfigurationId = credentialConfigurationId
        requestedCredentialIdentifier = credentialIdentifier
        return Ok(credentialResponse).asResult()
    }

    override suspend fun requestDeferredCredential(
        deferredCredentialEndpoint: String,
        accessToken: String,
        dpopProofJwt: String?,
        transactionId: String,
        credentialResponseEncryption: RequestedCredentialResponseEncryption?,
        requestEncryptionJwk: JsonObject?,
        requestEncryptionAlg: String?,
        requestEncryptionEnc: String?,
        decryptionKeyId: String?,
    ): IdkResult<CredentialResponse, IdkError> {
        deferredAccessToken = accessToken
        deferredTransactionId = transactionId
        deferredDpopProofJwtHistory += dpopProofJwt
        deferredAccessTokenHistory += accessToken
        if (deferredInvalidTokenOnce && deferredAccessTokenHistory.size == 1) {
            return Err(IdkError.fromString(code = "invalid_token", message = "Deferred credential request failed: invalid_token: expired")).asResult()
        }
        if (deferredEndpointDpopNonceChallenge != null && deferredDpopProofJwtHistory.size == 1) {
            return Err(
                IdkError(
                    code = "use_dpop_nonce",
                    message = IdkError.Message(i18nKey = "use_dpop_nonce", defaultMessage = "Deferred endpoint requires DPoP nonce"),
                    meta = mapOf("dpop_nonce" to deferredEndpointDpopNonceChallenge),
                ),
            ).asResult()
        }
        return Ok(deferredCredentialResponse).asResult()
    }

    override suspend fun requestCredentialWithBody(
        credentialEndpoint: String,
        accessToken: String,
        dpopProofJwt: String?,
        credentialConfigurationId: String?,
        credentialIdentifier: String?,
        proofs: CredentialRequestProofs?,
        credentialResponseEncryption: RequestedCredentialResponseEncryption?,
        requestEncryptionJwk: JsonObject?,
        requestEncryptionAlg: String?,
        requestEncryptionEnc: String?,
        decryptionKeyId: String?,
    ): IdkResult<ReceivedCredentialResponse, IdkError> {
        val result =
            requestCredential(
                credentialEndpoint, accessToken, dpopProofJwt, credentialConfigurationId, credentialIdentifier, proofs,
                credentialResponseEncryption, requestEncryptionJwk, requestEncryptionAlg, requestEncryptionEnc, decryptionKeyId,
            )
        return if (result.isErr) {
            Err(result.error).asResult()
        } else {
            Ok(ReceivedCredentialResponse(result.value, RECORDED_CREDENTIAL_RESPONSE_BODY)).asResult()
        }
    }

    override suspend fun sendNotification(
        notificationEndpoint: String,
        accessToken: String,
        dpopProofJwt: String?,
        notificationId: String,
        event: CredentialNotificationEvent,
        eventDescription: String?,
    ): IdkResult<Unit, IdkError> {
        notificationEvent = event
        notificationEventDescription = eventDescription
        notificationDpopProofJwtHistory += dpopProofJwt
        this.notificationId = notificationId
        notificationEndpointCalled = notificationEndpoint
        notificationStarted?.complete(Unit)
        notificationGate?.await()
        notificationsAnswered++
        notificationAnswered?.complete(Unit)
        if (notificationEndpointError != null) {
            return Err(
                IdkError(
                    code = notificationEndpointError,
                    message = IdkError.Message(i18nKey = notificationEndpointError, defaultMessage = "Notification refused"),
                ),
            ).asResult()
        }
        if (notificationEndpointDpopNonceChallenge != null && notificationDpopProofJwtHistory.size == 1) {
            return Err(
                IdkError(
                    code = "use_dpop_nonce",
                    message = IdkError.Message(i18nKey = "use_dpop_nonce", defaultMessage = "Notification endpoint requires DPoP nonce"),
                    meta = mapOf("dpop_nonce" to notificationEndpointDpopNonceChallenge),
                ),
            ).asResult()
        }
        return Ok(Unit).asResult()
    }

    override suspend fun followUpIae(args: FollowUpIaeArgs): IdkResult<IaeHolderResult, IdkError> {
        lastFollowUpIaeArgs = args
        return Ok(IaeHolderResult.AuthorizationCode("iae-authorization-code-secret")).asResult()
    }

    override suspend fun initiateIae(args: InitiateIaeArgs): IdkResult<IaeHolderResult, IdkError> {
        lastInitiateIaeArgs = args
        return Ok(
            IaeHolderResult.InteractionRequired(
                interactionTypeRequired = "urn:openid:dcp:ia:openid4vp_presentation",
                authSession = "auth-session-secret",
                openid4vpRequest =
                    buildJsonObject {
                        put("client_id", JsonPrimitive("verifier"))
                        put("response_type", JsonPrimitive("vp_token"))
                        put("response_mode", JsonPrimitive("ia_post"))
                        put("state", JsonPrimitive("presentation-state"))
                    },
                expiresIn = 60,
            ),
        ).asResult()
    }

    override suspend fun buildAuthorizationRequest(
        authorizationEndpoint: String,
        clientId: String,
        redirectUri: String,
        credentialConfigurationIds: List<String>,
        scope: String?,
        issuerState: String?,
        usePar: Boolean,
        parEndpoint: String?,
        credentialIdentifiers: Map<String, List<String>>?,
        locations: List<String>?,
        clientAuthentication: ClientAuthenticationConfig?,
        dpopProofJwt: String?,
        clientAttestationJwt: String?,
        clientAttestationPopJwt: String?,
    ): IdkResult<AuthorizationRequestResult, IdkError> {
        authorizationRequestUsePar = usePar
        authorizationRequestParEndpoint = parEndpoint
        authorizationRequestScope = scope
        authorizationRequestDpopProofJwtHistory += dpopProofJwt
        authorizationRequestClientAuthenticationHistory += clientAuthentication
        if (parEndpointDpopNonceChallenge != null && authorizationRequestDpopProofJwtHistory.size == 1) {
            return Err(
                IdkError(
                    code = "use_dpop_nonce",
                    message = IdkError.Message(i18nKey = "use_dpop_nonce", defaultMessage = "PAR endpoint requires nonce in DPoP proof"),
                    meta = mapOf("dpop_nonce" to parEndpointDpopNonceChallenge),
                ),
            ).asResult()
        }
        return Ok(
            AuthorizationRequestResult(
                authorizationUrl = "https://as.example/authorize?request=123",
                codeVerifier = "code-verifier-secret",
                state = "oauth-state",
            ),
        ).asResult()
    }

    override suspend fun exchangeAuthorizationCode(
        tokenEndpoint: String,
        code: String,
        codeVerifier: String,
        redirectUri: String,
        clientId: String?,
        dpopProofJwt: String?,
        clientAttestationJwt: String?,
        clientAttestationPopJwt: String?,
        clientAuthentication: ClientAuthenticationConfig?,
    ): IdkResult<TokenResponseWithContext, IdkError> {
        exchangedAuthorizationCode = code
        exchangedCodeVerifier = codeVerifier
        exchangedDpopProofJwt = dpopProofJwt
        exchangedClientAttestationJwt = clientAttestationJwt
        exchangedClientAttestationPopJwt = clientAttestationPopJwt
        exchangedClientAuthentication = clientAuthentication
        return Ok(
            TokenResponseWithContext(
                accessToken = "access-token-from-code-secret",
                tokenType = "Bearer",
                cNonce = "nonce-from-code",
            ),
        ).asResult()
    }

    override suspend fun parseAndValidateAuthorizationResponse(
        callbackUrl: String,
        expectedState: String?,
        expectedIssuer: String?,
        requireIssuer: Boolean,
    ): IdkResult<AuthorizationResponse, IdkError> {
        val parameters =
            callbackUrl
                .substringAfter('?', "")
                .substringBefore('#')
                .split('&')
                .filter(String::isNotBlank)
                .associate { it.substringBefore('=') to it.substringAfter('=', "") }
        val code = parameters["code"]?.takeIf(String::isNotBlank)
            ?: return Err(IdkError.fromString(code = "invalid_request", message = "Authorization response missing code"))
        if (expectedState != null && parameters["state"] != expectedState) {
            return Err(IdkError.fromString(code = "invalid_grant", message = "Authorization response state mismatch"))
        }
        val issuer = parameters["iss"]?.takeIf(String::isNotBlank)
        if (requireIssuer && issuer == null) {
            return Err(IdkError.fromString(code = "invalid_grant", message = "Authorization response missing issuer"))
        }
        if (issuer != null && expectedIssuer != null && issuer != expectedIssuer) {
            return Err(IdkError.fromString(code = "invalid_grant", message = "Authorization response issuer mismatch"))
        }
        return Ok(AuthorizationResponse(code = code, state = parameters["state"])).asResult()
    }

    companion object {
        fun preAuthorizedOffer(): CredentialOffer =
            CredentialOffer(
                credentialIssuer = "https://issuer.example",
                credentialConfigurationIds = listOf("identity"),
                grants =
                    CredentialOfferGrants(
                        preAuthorizedCode =
                            PreAuthorizedCodeOfferGrant(
                                preAuthorizedCode = "pre-authorized-secret",
                            ),
                    ),
            )

        fun authorizationCodeOffer(): CredentialOffer =
            CredentialOffer(
                credentialIssuer = "https://issuer.example",
                credentialConfigurationIds = listOf("identity"),
                grants =
                    CredentialOfferGrants(
                        authorizationCode =
                            AuthorizationCodeOfferGrant(
                                issuerState = "issuer-state",
                            ),
                    ),
            )

        fun issuerMetadata(): CredentialIssuerMetadata =
            CredentialIssuerMetadata(
                credentialIssuer = "https://issuer.example",
                credentialEndpoint = "https://issuer.example/credential",
                notificationEndpoint = "https://issuer.example/notification",
                deferredCredentialEndpoint = "https://issuer.example/deferred",
                credentialConfigurationsSupported = mapOf("identity" to CredentialConfigurationSupported(format = "dc+sd-jwt", scope = "identity")),
            )

        /** Same as [issuerMetadata], except the "identity" config's `jwt` proof type requires a key attestation. */
        fun metadataRequiringKeyAttestation(): CredentialIssuerMetadata =
            issuerMetadata().copy(
                credentialConfigurationsSupported =
                    mapOf(
                        "identity" to
                            CredentialConfigurationSupported(
                                format = "dc+sd-jwt",
                                proofTypesSupported =
                                    mapOf(
                                        "jwt" to
                                            ProofTypeSupported(
                                                proofSigningAlgValuesSupported = listOf("ES256"),
                                                keyAttestationsRequired = KeyAttestationsRequired(),
                                            ),
                                    ),
                            ),
                    ),
            )
    }
}

/** Records the request it received and returns a canned compact key-attestation JWT. */
private class FixedOid4vciKeyAttestationProvider(
    private val result: IdkResult<String, IdkError> = Ok("key-attestation-jwt-secret"),
) : Oid4vciKeyAttestationProvider {
    var lastRequest: Oid4vciKeyAttestationRequest? = null

    override suspend fun attest(request: Oid4vciKeyAttestationRequest): IdkResult<String, IdkError> {
        lastRequest = request
        return result
    }
}

private val Oid4vciRefreshTokenGrantProvider.Companion.unsupported: Oid4vciRefreshTokenGrantProvider
    get() =
        Oid4vciRefreshTokenGrantProvider {
            Err(IdkError.fromString("test.oid4vci.refresh_token_grant_unavailable", "Refresh-token exchange is not exercised by this test"))
        }

private val Oid4vciKeyAttestationProvider.Companion.unsupported: Oid4vciKeyAttestationProvider
    get() =
        Oid4vciKeyAttestationProvider {
            Err(IdkError.fromString("test.oid4vci.key_attestation_unavailable", "Key attestation is not exercised by this test"))
        }

private class LazyHolderKeyOptionsProvider(
    private val optionsFailure: Exception? = null,
    var provisioningFailure: Exception? = null,
) : Oid4vciIssuanceOptionsProvider {
    var optionsCalls = 0
    var holderKeyCalls = 0
    var beforeProvisioning: suspend () -> Unit = {}

    override suspend fun options(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedOffer: ResolvedCredentialOffer,
        existingHolderKeyAliases: List<String>,
    ): Oid4vciHolderIssuanceOptions {
        optionsCalls += 1
        optionsFailure?.let { throw it }
        return Oid4vciHolderIssuanceOptions(
            signingKeyIds = existingHolderKeyAliases,
            operationBinding = "test:oid4vci-operation",
            clientId = "wallet-client",
            redirectUri = "wallet://callback",
        )
    }

    override suspend fun holderKeys(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        options: Oid4vciHolderIssuanceOptions,
    ): List<String> {
        holderKeyCalls += 1
        beforeProvisioning()
        provisioningFailure?.let { throw it }
        return List(options.batchSize) { index -> "lazy-key-${holderKeyCalls + index}" }
    }
}

/**
 * Runs issuer notifications on the test scheduler, after the step returned: a test sees them once it advances the
 * scheduler, and their timeout runs in virtual time. The sends are foreground work of the test scope on purpose:
 * `advanceUntilIdle` does not run `backgroundScope` work, and `runTest` waits for every send to end.
 */
private fun TestScope.testNotificationDispatcher(): Oid4vciIssuerNotificationDispatcher = Oid4vciIssuerNotificationDispatcher(scope = this)

private class RecordingDiagnostics : WalletInteractionDiagnostics {
    data class Event(
        val event: String,
        val sessionId: WalletInteractionSessionId?,
        val details: Map<String, String>,
    )

    val events = mutableListOf<Event>()

    override fun warn(
        event: String,
        sessionId: WalletInteractionSessionId?,
        details: Map<String, String>,
    ) {
        events += Event(event, sessionId, details)
    }
}

private class DeferredTestOptionsProvider(
    private val dpopEnabled: Boolean,
) : Oid4vciIssuanceOptionsProvider {
    private val base = StaticIssuanceOptionsProvider()

    override suspend fun options(
        context: WalletInteractionContext,
        state: WalletInteractionState,
        resolvedOffer: ResolvedCredentialOffer,
        existingHolderKeyAliases: List<String>,
    ): Oid4vciHolderIssuanceOptions = base.options(context, state, resolvedOffer, existingHolderKeyAliases).copy(dpopEnabled = dpopEnabled)
}
