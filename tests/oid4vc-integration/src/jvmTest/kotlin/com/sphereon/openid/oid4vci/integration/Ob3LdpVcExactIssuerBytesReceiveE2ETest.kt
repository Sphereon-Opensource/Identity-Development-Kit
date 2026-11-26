/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.integration

import com.sphereon.core.api.conf.DefaultPrincipalMapPropertySource
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.generic.hash
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.di.session.SessionScope
import com.sphereon.did.methods.jwk.JwkDidProviderImpl
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.holder.ResolvedCredentialOffer
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerificationArgs
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerifier
import com.sphereon.wallet.WalletHolderVerificationMethodResolver
import com.sphereon.wallet.credential.CredentialReceiptChannel
import com.sphereon.wallet.credential.ProfileValidationLevel
import com.sphereon.wallet.credential.RecognisedCredentialProfile
import com.sphereon.wallet.credential.WalletHolderIdentifierKind
import com.sphereon.wallet.credential.WalletHolderVerificationMethod
import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationProvenance
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResult
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.impl.InMemoryWalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.protocol.oid4vci.Oid4vciIssuedCredentialAcceptance
import com.sphereon.wallet.interaction.protocol.oid4vci.Oid4vciPrivateSessionState
import com.sphereon.wallet.interaction.protocol.oid4vci.Oid4vciWalletInteractionProtocolAdapter
import com.sphereon.wallet.interaction.protocol.oid4vci.WalletStoreOid4vciCredentialResponseReceiver
import dev.zacsweers.metro.ContributesTo
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

@ContributesTo(SessionScope::class)
interface Ob3LdpVcReceiveTestGraph {
    val vcdmDataIntegrityVerifier: VcdmDataIntegrityVerifier
}

/**
 * An Open Badges 3.0.3 `vc` credential signed with `eddsa-rdfc-2022` by the production vc
 * format handler, served by the issuer with its own whitespace and member order, received through
 * the production OID4VCI holder service and stored by the wallet receiver.
 *
 * The stored body must be the issuer's exact text, the receipt digest must be over that text, and
 * the Data Integrity proof must verify over the stored text. The Open Badges context resolves from
 * the locally pinned JSON-LD contexts; nothing is fetched.
 */
class Ob3LdpVcExactIssuerBytesReceiveE2ETest {
    private val ctx = Oid4vciTestContext(this)

    private var issuerAuthentication: WalletIssuerAuthenticationResult? = null

    @Test
    fun ob3LdpVcIsStoredAsTheIssuersExactTextAndItsProofVerifiesOverTheStoredText() =
        runTest {
            val issuer = generateIssuer()
            val credential = issueOb3(issuer)
            val credentialText = render(credential, depth = 1)
            assertNotEquals(Json.encodeToString(JsonElement.serializer(), credential), credentialText, "the served text must differ from a re-serialization")
            val responseText = "{\n\t\"notification_id\" :  \"ob3-notification\" ,\n  \"credentials\" : [\n    { \"credential\" :\n$credentialText\n    }\n  ]\n}\n"

            WalletTestInProcessHttpCannedResponses.register(
                "POST",
                CREDENTIAL_ENDPOINT,
                GenericHttpResponse(200, mapOf("Content-Type" to "application/json; charset=utf-8"), responseText),
            )
            try {
                val holder = (ctx.session.graph as Oid4vciIssuanceTestGraph).oid4vciHolder
                val received =
                    holder.requestCredentialWithBody(
                        credentialEndpoint = CREDENTIAL_ENDPOINT,
                        accessToken = "ob3-access-token",
                        credentialConfigurationId = CREDENTIAL_CONFIGURATION_ID,
                    )
                assertTrue(received.isOk, "the holder service must parse the credential response: ${if (received.isErr) received.error else ""}")
                assertEquals(responseText, received.value.plaintextBody, "the holder service returns the exact response text")

                val storeGraph = ctx.session.graph as WalletInteractionOid4vciStoreTestGraph
                val verifier = (ctx.session.graph as Ob3LdpVcReceiveTestGraph).vcdmDataIntegrityVerifier
                val receiver =
                    WalletStoreOid4vciCredentialResponseReceiver(
                        storeGraph.walletCredentialStore,
                        storeGraph.walletIssuanceSessionStore,
                        Oid4vciIssuedCredentialAcceptance(
                            verifySdJwtVcCommand = storeGraph.verifySdJwtVcCommand,
                            subjectExtractor = storeGraph.credentialSubjectExtractor,
                            identityResolver = storeGraph.walletIdentityResolver,
                            vcdmDataIntegrityVerifier = verifier,
                        ),
                        WalletHolderVerificationMethodResolver { _, _ ->
                            WalletHolderVerificationMethod(
                                value = "$LEARNER_DID#0",
                                controller = LEARNER_DID,
                                kind = WalletHolderIdentifierKind.DID_VERIFICATION_METHOD,
                                signingAlgorithm = SignatureAlgorithm.ED25519,
                            )
                        },
                    )
                val sessionId = WalletInteractionSessionId("ob3-exact-issuer-bytes")
                val privateStore = InMemoryWalletInteractionPrivateSessionStore()
                privateStore.put(
                    sessionId,
                    WalletInteractionPrivateSessionData(
                        namespace = Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID,
                        values =
                            mapOf(
                                "state" to
                                    Json.encodeToString(
                                        Oid4vciPrivateSessionState.serializer(),
                                        Oid4vciPrivateSessionState(
                                            credentialConfigurationId = CREDENTIAL_CONFIGURATION_ID,
                                            holderKeyAliases = listOf("ob3-holder-key"),
                                        ),
                                    ),
                            ),
                    ),
                )
                val context =
                    WalletInteractionContext(
                        sessionId = sessionId,
                        walletUnitId = WALLET_UNIT_ID,
                        executionOwner = ProtocolExecutionOwner.WALLET_BACKEND,
                        privateSessionStore = privateStore,
                        sensitiveInputAuthority = integrationSensitiveInputAuthority(),
                    )
                val state =
                    WalletInteractionState(
                        sessionId = sessionId,
                        walletUnitId = WALLET_UNIT_ID,
                        status = WalletInteractionStatus.Completed,
                        flowKind = WalletInteractionFlowKind.CredentialReceive,
                        protocol = WalletProtocol.OID4VCI,
                        adapterId = Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID,
                        // The offer's issuer is the DID that signed the credential, so the receiver uses the issuer authentication the flow admitted.
                        issuerAuthentication = issuerAuthentication,
                    )

                receiver.receiveCredentialResponse(
                    context = context,
                    state = state,
                    resolvedOffer = resolvedOffer(issuer.did),
                    credentialResponse = received.value.response,
                    credentialResponseText = received.value.plaintextBody,
                )

                val metadata =
                    storeGraph.walletCredentialStore
                        .listMetadata(WALLET_UNIT_ID)
                        .value
                        .single()
                val stored = assertNotNull(storeGraph.walletCredentialStore.getCredential(WALLET_UNIT_ID, metadata.credentialRecordId).value)
                val instance = stored.instances.single()
                val storedText = assertNotNull(instance.raw)
                assertEquals(credentialText, storedText, "the stored body is the issuer's exact credential text")

                val receipt = assertNotNull(instance.receipt)
                assertEquals(sha256Hex(credentialText), receipt.sha256)
                assertEquals(CredentialReceiptChannel.OID4VCI, receipt.channel)
                assertEquals(CREDENTIAL_CONFIGURATION_ID, receipt.credentialConfigurationId)
                // Verified bytes plus the OB3 document shape establish STRUCTURAL recognition only: without the
                // OB3 schema/profile validation, a cryptographically valid credential is not a FULL OB3 credential.
                val profile = assertNotNull(receipt.profile)
                assertEquals("ob3", profile.id)
                assertEquals("3.0.3", profile.version)
                assertEquals(ProfileValidationLevel.STRUCTURAL, profile.validation)
                // The receipt states every outstanding check instead of implying conformance.
                assertTrue(profile.notes.any { it.contains("schema validation not applied") }, profile.notes.toString())
                assertTrue(profile.notes.any { it.contains("status validation not applied") }, profile.notes.toString())

                val verified =
                    verifier.verify(
                        VcdmDataIntegrityVerificationArgs(
                            document = Json.parseToJsonElement(storedText).jsonObject,
                            expectedProofPurpose = ProofPurpose.ASSERTION_METHOD,
                            expectedController = issuer.did,
                        ),
                    )
                assertTrue(verified.isOk, "the issuer proof verifies over the stored text: ${if (verified.isErr) verified.error else ""}")
                assertEquals(1, verified.value.proofCount)

                val tampered = Json.parseToJsonElement(storedText.replace(ACHIEVEMENT_NAME, "Forged Achievement")).jsonObject
                val tamperedResult =
                    verifier.verify(
                        VcdmDataIntegrityVerificationArgs(
                            document = tampered,
                            expectedProofPurpose = ProofPurpose.ASSERTION_METHOD,
                            expectedController = issuer.did,
                        ),
                    )
                assertTrue(tamperedResult.isErr, "a changed stored body must no longer verify")
            } finally {
                WalletTestInProcessHttpCannedResponses.remove("POST", CREDENTIAL_ENDPOINT)
            }
        }

    private suspend fun generateIssuer(): IssuerMaterial {
        val kms =
            ctx.session.graph
                .asKeyManagerServiceGraph()
                .keyManagerService
        val generated = kms.generateKeyResult(alias = ISSUER_KEY_ALIAS, use = JwkUse.sig, alg = SignatureAlgorithm.ED25519)
        assertTrue(generated.isOk, "issuer Ed25519 key generation must succeed")
        val publicJwk =
            assertNotNull(
                generated.value.keyPair
                    ?.jose
                    ?.publicJwk
            )
        val did = JwkDidProviderImpl.didFromJwk(publicJwk)
        // Credential issuer trust is explicit: the wallet admits this issuer through its issuer authentication resolver.
        issuerAuthentication =
            WalletIssuerAuthenticationResult(
                issuer = did,
                trustedJwks = JsonObject(mapOf("keys" to JsonArray(listOf(publicJwk.copy(kid = "$did#0").toJsonObject())))),
                provenance = listOf(WalletIssuerAuthenticationProvenance("test-pinned-jwks", "generated:$ISSUER_KEY_ALIAS")),
            )
        return IssuerMaterial(did, "$did#0")
    }

    private suspend fun issueOb3(issuer: IssuerMaterial): JsonObject {
        val configuration =
            CredentialConfigurationSupported(
                format = CredentialFormat.VC.value,
                credentialDefinition =
                    CredentialDefinition(
                        context = listOf(VcdmProfiles.V2_0_CONTEXT, OB3_CONTEXT),
                        type = listOf("VerifiableCredential", "OpenBadgeCredential"),
                    ),
            )
        val subject =
            Json
                .parseToJsonElement(
                    """
                    {
                      "id": "$LEARNER_DID",
                      "type": ["AchievementSubject"],
                      "achievement": {
                        "id": "https://badges.example.edu/achievements/data-literacy",
                        "type": ["Achievement"],
                        "name": "$ACHIEVEMENT_NAME",
                        "description": "Completed the data literacy course.",
                        "criteria": {"narrative": "Pass the final assessment."}
                      }
                    }
                    """.trimIndent(),
                ).jsonObject
        val result =
            (ctx.session.graph as VcdmDataIntegrityIssuerTestGraph).vcFormatHandler.issueCredential(
                CredentialRequest(format = CredentialFormat.VC.value),
                IssuanceContext(
                    subject = LEARNER_DID,
                    clientId = "https://ob3-client.example",
                    issuerIdentifier = issuer.did,
                    credentialConfigurationId = CREDENTIAL_CONFIGURATION_ID,
                    credentialConfiguration = configuration,
                    holderBindingKey = null,
                    attributes = emptyMap(),
                    credentialSubjects = listOf(subject),
                    signingKeyAlias = ISSUER_KEY_ALIAS,
                    signingKeyMode = SigningKeyMode.Did(method = "jwk"),
                    signingVerificationMethodId = issuer.verificationMethod,
                    dataIntegrityCryptosuite = "eddsa-rdfc-2022",
                    issuanceClockSkewInSeconds = 0,
                    expirationInDays = 30,
                ),
            )
        assertTrue(result.isOk, "the production vc handler must issue the OB3 credential: ${if (result.isErr) result.error else ""}")
        return result.value.credential.jsonObject
    }

    private fun resolvedOffer(issuerDid: String): ResolvedCredentialOffer =
        ResolvedCredentialOffer(
            offer =
                CredentialOffer(
                    credentialIssuer = issuerDid,
                    credentialConfigurationIds = listOf(CREDENTIAL_CONFIGURATION_ID),
                ),
            issuerMetadata =
                CredentialIssuerMetadata(
                    credentialIssuer = issuerDid,
                    credentialEndpoint = CREDENTIAL_ENDPOINT,
                    credentialConfigurationsSupported =
                        mapOf(
                            CREDENTIAL_CONFIGURATION_ID to
                                CredentialConfigurationSupported(
                                    format = CredentialFormat.VC.value,
                                    credentialDefinition =
                                        CredentialDefinition(
                                            context = listOf(VcdmProfiles.V2_0_CONTEXT, OB3_CONTEXT),
                                            type = listOf("VerifiableCredential", "OpenBadgeCredential"),
                                        ),
                                ),
                        ),
                ),
        )

    /** Renders JSON the way this issuer serves it: members in reverse order, tabs and padded separators. */
    private fun render(
        element: JsonElement,
        depth: Int,
    ): String {
        val indent = "\t".repeat(depth)
        return when (element) {
            is JsonObject -> {
                element.entries.reversed().joinToString(prefix = "{\n", separator = " ,\n", postfix = "\n$indent}") { (key, value) ->
                    "$indent\t${JsonPrimitive(key)} :  ${render(value, depth + 1)}"
                }
            }

            is JsonArray -> {
                element.joinToString(prefix = "[ ", separator = " ,  ", postfix = " ]") { render(it, depth + 1) }
            }

            else -> {
                element.toString()
            }
        }
    }

    private fun sha256Hex(text: String): String = hash(text.encodeToByteArray(), DigestAlg.SHA256).joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }

    private data class IssuerMaterial(
        val did: String,
        val verificationMethod: String,
    )

    private companion object {
        const val WALLET_UNIT_ID = "ob3-exact-bytes-wallet-unit"
        const val ISSUER_KEY_ALIAS = "ob3-exact-bytes-issuer-key"
        const val CREDENTIAL_CONFIGURATION_ID = "OpenBadgeCredential_vc"
        const val CREDENTIAL_ENDPOINT = "https://ob3-issuer.example/credential"
        const val OB3_CONTEXT = "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
        const val LEARNER_DID = "did:example:ob3-learner"
        const val ACHIEVEMENT_NAME = "Data Literacy"

        init {
            // The wallet credential store keeps bodies in a blob store and their metadata in a KV
            // store; this test declares both, as every wallet-store test in this module does.
            DefaultPrincipalMapPropertySource.addProperty("kv.stores.blob.metadata.type", "memory")
            DefaultPrincipalMapPropertySource.addProperty("kv.stores.blob.metadata.scopeBinding", "TENANT")
            DefaultPrincipalMapPropertySource.addProperty("blob.stores.default.type", "memory")
            DefaultPrincipalMapPropertySource.addProperty("blob.stores.default.scopeBinding", "TENANT")
            DefaultPrincipalMapPropertySource.addProperty("wallet.store-id", "default")
            DefaultPrincipalMapPropertySource.addProperty("credential-design.store-id", "default")
            DefaultPrincipalMapPropertySource.addProperty("schema-registry.store-id", "default")
            DefaultPrincipalMapPropertySource.addProperty("asset.store-id", "default")
        }
    }
}
