package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.session.EmptyInterceptorChain
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommandImpl
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.CnfExternalIdentifierResolutionService
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.openid.oid4vci.common.model.*
import com.sphereon.openid.oid4vci.holder.ResolvedCredentialOffer
import com.sphereon.sdjwt.command.VerifySdJwtCommandImpl
import com.sphereon.sdjwt.vc.command.VerifySdJwtVcCommandImpl
import com.sphereon.wallet.credential.*
import com.sphereon.wallet.impl.CredentialSubjectExtractorImpl
import com.sphereon.wallet.WalletHolderVerificationMethodResolver
import com.sphereon.wallet.interaction.*
import io.ktor.client.HttpClient
import io.mockk.*
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import kotlin.test.*

/** Real receipt -> native VC wrapper -> native SD-JWT -> native pinned-JWKS JWS math. */
class NativeSdJwtReceiptVerificationTest {
    private val key = keyPair()

    @Test
    fun admittedIssuerSignatureAndDisclosureReachStore() = runTest {
        val fixture = Fixture()
        assertEquals(1, fixture.receive(signed()).size)
        assertEquals(1, fixture.writes.size)
        fixture.noAmbientTrustOrNetwork()
    }

    @Test
    fun explicitlyAdmittedDidCredentialIssuerRemainsBoundToHttpsCounterparty() = runTest {
        val pinned = authentication().copy(credentialIssuer = DID_ISSUER)
        val fixture = Fixture()
        assertEquals(1, fixture.receive(signed(issuer = DID_ISSUER), pinned).size)
        assertEquals(1, fixture.writes.size)
        assertEquals(ISSUER, pinned.issuer)
        fixture.noAmbientTrustOrNetwork()
    }

    @Test
    fun matchingTrustedKeyCannotAuthorizeAnUnadmittedCredentialIssuerClaim() = runTest {
        rejects(signed(issuer = DID_ISSUER)) // URL-only admission does not infer a DID from the JWT.
        rejects(signed(issuer = "did:example:other"), authentication().copy(credentialIssuer = DID_ISSUER))
        rejects(signed(issuer = DID_ISSUER), authentication().copy(issuer = "https://other-issuer.example", credentialIssuer = DID_ISSUER))
    }

    @Test
    fun admittedCredentialDidCannotReplaceThePinnedSigningKey() = runTest {
        rejects(signed(issuer = DID_ISSUER, signingKey = keyPair(), embeddedJwk = true),
            authentication().copy(credentialIssuer = DID_ISSUER))
    }

    @Test
    fun noncanonicalCredentialIssuerPolicyIsRefusedBeforeVerification() = runTest {
        for (value in listOf("", "  ", " $DID_ISSUER", "$DID_ISSUER ", "did:example:bad issuer", "did:example:bad\u0000issuer", "did:example:bad\u0080issuer")) {
            val supplied = authentication().copy(credentialIssuer = value)
            assertNull(supplied.admitForIssuer(ISSUER))
            rejects(signed(issuer = DID_ISSUER), supplied)
        }
    }

    @Test
    fun jwtVcUsesTheExplicitCredentialIssuerWithoutChangingCounterpartyAdmission() = runTest {
        val pinned = authentication().copy(credentialIssuer = DID_ISSUER)
        val accepted = Fixture()
        assertEquals(1, accepted.receive(jwtVc(DID_ISSUER), pinned, CredentialFormat.JWT_VC_JSON).size)
        assertEquals(1, accepted.writes.size)
        accepted.noAmbientTrustOrNetwork()
        for ((token, authentication) in listOf(jwtVc("did:example:other") to pinned, jwtVc(DID_ISSUER) to authentication(),
            jwtVc(DID_ISSUER, "did:example:other") to pinned)) {
            val refused = Fixture()
            assertFailsWith<IllegalStateException> { refused.receive(token, authentication, CredentialFormat.JWT_VC_JSON) }
            assertTrue(refused.writes.isEmpty())
            refused.noAmbientTrustOrNetwork()
        }
    }

    @Test
    fun invalidIssuerSignatureIsRejectedBeforeStore() = runTest {
        val parts = signed().split('~')
        val jwt = parts[0].split('.').toMutableList()
        val bytes = jwt[2].decodeFromBase64Url()
        bytes[0] = (bytes[0].toInt() xor 1).toByte()
        jwt[2] = bytes.encodeToBase64Url()
        rejects(jwt.joinToString(".") + "~" + parts[1] + "~")
    }

    @Test
    fun validSignatureForWrongIssuerIsRejectedBeforeStore() = runTest {
        rejects(signed(issuer = "https://other-issuer.example"))
        rejects(signed(), authentication().copy(issuer = "https://other-issuer.example"))
    }

    @Test
    fun differentSigningKeyCannotBecomeTrustedThroughEmbeddedHeader() = runTest {
        rejects(signed(signingKey = keyPair(), embeddedJwk = true))
    }

    @Test
    fun modifiedDisclosureIsRejectedBeforeStore() = runTest {
        val jwt = signed().substringBefore('~')
        val changed = "[\"salt\",\"given_name\",\"Mallory\"]".encodeToByteArray().encodeToBase64Url()
        rejects("$jwt~$changed~")
    }

    @Test
    fun missingOrUnadmittedIssuerAuthenticationIsRejectedBeforeStore() = runTest {
        rejects(signed(), null)
        rejects(signed(), authentication().copy(trustedJwks = buildJsonObject {
            put("keys", JsonArray(listOf(JsonObject(publicJwk(key) + ("d" to JsonPrimitive("private"))))))
        }))
        rejects(signed(), authentication().copy(provenance = listOf(WalletIssuerAuthenticationProvenance("jwt-header", "untrusted"))))
    }

    private suspend fun rejects(raw: String, authentication: WalletIssuerAuthenticationResult? = authentication()) {
        val fixture = Fixture()
        assertFailsWith<IllegalStateException> { fixture.receive(raw, authentication) }
        assertTrue(fixture.writes.isEmpty(), "failed native verification must precede persistence")
        fixture.noAmbientTrustOrNetwork()
    }

    private inner class Fixture {
        val writes = mutableListOf<CredentialRecord>()
        private val execution = mockk<SessionExecution>(relaxed = true) {
            every { interceptorChain } returns EmptyInterceptorChain
        }
        private val identifiers = mockk<IdentifierService>()
        private val signatures = mockk<SignatureService>()
        private val cnf = mockk<CnfExternalIdentifierResolutionService>()
        private val http = mockk<HttpClient>() // any network operation fails this strict mock
        private val httpFactory = mockk<HttpClientFactory> { every { createClient(any()) } returns http }
        private val jws = VerifyJwsCommandImpl(execution, identifiers, signatures)
        private val base = VerifySdJwtCommandImpl(execution, jws, cnf)
        private val vc = VerifySdJwtVcCommandImpl(execution, base, httpFactory)
        private val acceptance = Oid4vciIssuedCredentialAcceptance(vc, verifyJwsCommand = jws,
            subjectExtractor = CredentialSubjectExtractorImpl(), identityResolvers = emptySet())
        private val store = mockk<WalletCredentialStore> {
            coEvery { listMetadata(any(), any()) } returns Ok(emptyList())
            coEvery { putCredential(any(), any()) } coAnswers {
                secondArg<CredentialRecord>().also { writes += it }.let(::Ok)
            }
        }
        private val privateStore = mockk<WalletInteractionPrivateSessionStore> {
            coEvery { get(SESSION, Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID) } returns WalletInteractionPrivateSessionData(
                namespace = Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID,
                values = mapOf("state" to Json.encodeToString(Oid4vciPrivateSessionState.serializer(),
                    Oid4vciPrivateSessionState(credentialConfigurationId = CONFIG, holderKeyAliases = listOf("holder-key")))),
            )
        }
        suspend fun receive(raw: String, authentication: WalletIssuerAuthenticationResult? = authentication(),
            format: CredentialFormat = CredentialFormat.SD_JWT_VC) =
            WalletStoreOid4vciCredentialResponseReceiver(store, mockk<WalletIssuanceSessionStore>(), acceptance,
                WalletHolderVerificationMethodResolver { walletUnitId, keyRef ->
                    if (walletUnitId == UNIT && keyRef.alias == "holder-key") WalletHolderVerificationMethod(
                        value = "https://wallet.example/jwks#holder-key", controller = "https://wallet.example/holders/fixture",
                        kind = WalletHolderIdentifierKind.JWKS_KID, signingAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    ) else null
                })
                .receiveCredentialResponse(
                    WalletInteractionContext(sessionId = SESSION, walletUnitId = UNIT, executionOwner = ProtocolExecutionOwner.WALLET_BACKEND, privateSessionStore = privateStore),
                    WalletInteractionState(sessionId = SESSION, walletUnitId = UNIT, status = WalletInteractionStatus.Completed,
                        flowKind = WalletInteractionFlowKind.CredentialReceive, protocol = WalletProtocol.OID4VCI,
                        adapterId = Oid4vciWalletInteractionProtocolAdapter.ADAPTER_ID, issuerAuthentication = authentication),
                    ResolvedCredentialOffer(
                        offer = CredentialOffer(credentialIssuer = ISSUER, credentialConfigurationIds = listOf(CONFIG)),
                        issuerMetadata = CredentialIssuerMetadata(credentialIssuer = ISSUER, credentialEndpoint = "$ISSUER/credential",
                            credentialConfigurationsSupported = mapOf(CONFIG to CredentialConfigurationSupported(format = format.value,
                                vct = if (format.isSdJwt) VCT else null,
                                credentialDefinition = if (format == CredentialFormat.JWT_VC_JSON)
                                    CredentialDefinition(type = listOf("VerifiableCredential", "EmployeeCredential")) else null))),
                    ),
                    CredentialResponse(credentials = listOf(CredentialResponseItem(credential = JsonPrimitive(raw)))),
                )
        fun noAmbientTrustOrNetwork() {
            verify { identifiers wasNot Called; signatures wasNot Called; cnf wasNot Called; http wasNot Called }
        }
    }

    private fun authentication() = WalletIssuerAuthenticationResult(ISSUER,
        buildJsonObject { put("keys", JsonArray(listOf(publicJwk(key)))) },
        provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")))

    private fun signed(issuer: String = ISSUER, signingKey: KeyPair = key, embeddedJwk: Boolean = false): String {
        val disclosure = "[\"salt\",\"given_name\",\"Alice\"]".encodeToByteArray().encodeToBase64Url()
        val digest = MessageDigest.getInstance("SHA-256").digest(disclosure.encodeToByteArray()).encodeToBase64Url()
        val header = buildJsonObject { put("alg", "ES256"); put("typ", "dc+sd-jwt"); put("kid", "issuer-key");
            if (embeddedJwk) put("jwk", publicJwk(signingKey)) }.toString().encodeToByteArray().encodeToBase64Url()
        val payload = buildJsonObject { put("iss", issuer); put("vct", VCT); put("_sd_alg", "sha-256");
            put("_sd", JsonArray(listOf(JsonPrimitive(digest)))) }.toString().encodeToByteArray().encodeToBase64Url()
        val input = "$header.$payload"
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(signingKey.private); update(input.encodeToByteArray()); sign()
        }.encodeToBase64Url()
        return "$input.$signature~$disclosure~"
    }

    private fun jwtVc(issuer: String, jwtIssuer: String = issuer): String {
        val header = """{"alg":"ES256","typ":"JWT","kid":"issuer-key"}""".encodeToByteArray().encodeToBase64Url()
        val payload = buildJsonObject {
            put("iss", jwtIssuer); put("nbf", 1767225600)
            put("vc", buildJsonObject {
                put("@context", JsonArray(listOf(JsonPrimitive("https://www.w3.org/2018/credentials/v1"))))
                put("type", JsonArray(listOf(JsonPrimitive("VerifiableCredential"), JsonPrimitive("EmployeeCredential"))))
                put("issuer", issuer); put("credentialSubject", buildJsonObject { put("degree", "BSc") })
            })
        }.toString().encodeToByteArray().encodeToBase64Url()
        val input = "$header.$payload"
        return input + "." + Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private); update(input.encodeToByteArray()); sign()
        }.encodeToBase64Url()
    }

    private fun publicJwk(pair: KeyPair): JsonObject {
        val public = pair.public as ECPublicKey
        fun coordinate(bytes: ByteArray) = bytes.takeLast(32).toByteArray().let { ByteArray(32 - it.size) + it }.encodeToBase64Url()
        return buildJsonObject { put("kty", "EC"); put("crv", "P-256"); put("kid", "issuer-key"); put("alg", "ES256");
            put("x", coordinate(public.w.affineX.toByteArray())); put("y", coordinate(public.w.affineY.toByteArray())) }
    }
    private fun keyPair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    companion object {
        private const val ISSUER = "https://issuer.example"
        private const val DID_ISSUER = "did:example:configured-issuer"
        private const val UNIT = "wallet-receipt-test"
        private const val CONFIG = "employee"
        private const val VCT = "https://credentials.example/employee"
        private val SESSION = WalletInteractionSessionId("native-receipt-test")
    }
}
