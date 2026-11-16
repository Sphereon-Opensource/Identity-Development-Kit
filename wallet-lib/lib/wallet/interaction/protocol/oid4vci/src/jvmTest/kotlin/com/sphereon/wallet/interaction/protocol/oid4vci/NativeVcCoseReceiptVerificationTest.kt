package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.encodeToCborByteArray
import com.sphereon.cbor.toCborByteString
import com.sphereon.cbor.toCborString
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.CoseCryptoServiceImpl
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.cose.CoseCryptoProviderToCallbackAdapter
import com.sphereon.crypto.core.cose.CoseHeaderCbor
import com.sphereon.crypto.core.cose.CoseHeaderCborCodecImpl
import com.sphereon.crypto.core.cose.CoseSign1
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.sign.SimpleSignatureService
import com.sphereon.crypto.core.x509.X509VerifyService
import com.sphereon.crypto.kms.CoseJoseProvidedKeyResolverServiceImpl
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.common.model.CredentialResponse
import com.sphereon.openid.oid4vci.common.model.CredentialResponseItem
import com.sphereon.openid.oid4vci.holder.ResolvedCredentialOffer
import com.sphereon.wallet.WalletHolderVerificationMethodResolver
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialStatusPointer
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.WalletHolderIdentifierKind
import com.sphereon.wallet.credential.WalletHolderVerificationMethod
import com.sphereon.wallet.credential.WalletIssuanceSessionStore
import com.sphereon.wallet.credential.store.credentialStatusPointers
import com.sphereon.wallet.impl.CredentialSubjectExtractorImpl
import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletInteractionStatus
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationProvenance
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResult
import com.sphereon.wallet.interaction.WalletProtocol
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Real `vc+cose` receipt: a COSE_Sign1 signed with a P-256 issuer key over its RFC 9052 Sig_structure is verified by the
 * production COSE service (header re-encoding, Sig_structure and algorithm selection) against the admitted issuer key
 * before anything is stored. Only the raw ECDSA check of the reconstructed Sig_structure runs through the JCA here.
 */
class NativeVcCoseReceiptVerificationTest {
    private val key = keyPair()

    @Test
    fun genuinelySignedVcCoseCredentialIsVerifiedAndStored() = runTest {
        val fixture = Fixture()
        val raw = signed()

        val previews = fixture.receive(raw)

        assertEquals(CredentialFormat.VC_COSE.value, previews.single().format)
        val record = fixture.writes.single()
        assertEquals(CredentialFormat.VC_COSE, record.format)
        assertEquals(raw, record.instances.single().raw, "the issued base64url COSE_Sign1 is stored as received")
        assertEquals(listOf(HOLDER_DID), record.subjectRefs.map { it.value })
        assertTrue(record.credentialTypeRefs.any { it.kind == CredentialTypeRefKind.W3C_VC_TYPE && it.value == "EmployeeCredential" && it.format == CredentialFormat.VC_COSE })
        assertEquals(
            listOf(CredentialStatusPointer(CredentialStatusPointer.BITSTRING_STATUS_LIST, "https://issuer.example/status/1", 42, "revocation")),
            credentialStatusPointers(CredentialFormat.VC_COSE, raw),
        )
        assertEquals(listOf(HOLDER_DID), CredentialSubjectExtractorImpl().extractSubjects(CredentialFormat.VC_COSE, raw).map { it.value })
    }

    @Test
    fun tamperedPayloadIsRefusedBeforeStore() = runTest {
        val cose = CoseSign1CborCodecImpl().decode(VcCose.bytesFromWireValue(signed())!!).value.value
        val changed = document(subjectName = "Mallory").toString().encodeToByteArray()
        rejects(VcCose.wireValue(CoseSign1CborCodecImpl().encode(cose.copy(payload = CborByteString(changed))).value))
    }

    @Test
    fun tamperedSignatureIsRefusedBeforeStore() = runTest {
        val cose = CoseSign1CborCodecImpl().decode(VcCose.bytesFromWireValue(signed())!!).value.value
        val signature = cose.signature.value.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        rejects(VcCose.wireValue(CoseSign1CborCodecImpl().encode(cose.copy(signature = CborByteString(signature))).value))
    }

    @Test
    fun signatureByAnotherKeyIsRefusedEvenWithTheAdmittedKid() = runTest {
        rejects(signed(signingKey = keyPair()))
    }

    @Test
    fun keyIdentifierThatNamesNoAdmittedKeyIsRefused() = runTest {
        rejects(signed(kid = "https://issuer.example#unknown-key"))
        rejects(signed(kid = null))
    }

    @Test
    fun credentialIssuerThatDiffersFromTheAuthenticatedIssuerIsRefused() = runTest {
        rejects(signed(issuer = "https://other-issuer.example"))
        rejects(signed(), authentication().copy(issuer = "https://other-issuer.example"))
    }

    @Test
    fun missingIssuerAuthenticationOrCoseVerifierIsRefused() = runTest {
        rejects(signed(), null)
        val withoutVerifier = Fixture(withCoseVerifier = false)
        assertFailsWith<IllegalStateException> { withoutVerifier.receive(signed()) }
        assertTrue(withoutVerifier.writes.isEmpty())
    }

    @Test
    fun algorithmThatDoesNotFitTheAdmittedKeyIsRefused() = runTest {
        rejects(signed(algorithm = CoseAlgorithm.ES384))
    }

    @Test
    fun x5chainOnlyCredentialVerifiesWithTheAdmittedLeafKey() = runTest {
        val fixture = Fixture()
        val raw = signed(signingKey = certifiedKey, kid = null, x5chain = listOf(CERTIFIED_LEAF))

        fixture.receive(raw, authentication(certifiedKey))

        assertEquals(raw, fixture.writes.single().instances.single().raw)
    }

    @Test
    fun x5chainWhoseLeafIsNotAnAdmittedKeyIsRefused() = runTest {
        // Correctly signed by the certified key, but only another key is admitted.
        rejects(signed(signingKey = certifiedKey, kid = null, x5chain = listOf(CERTIFIED_LEAF)))
    }

    @Test
    fun x5chainCannotSubstituteForTheAdmittedKeyThatSigned() = runTest {
        // Signed by the admitted key, but the certificate names a different key: the chain never selects or
        // replaces the admitted key, so the leaf mismatch is refused.
        rejects(signed(kid = null, x5chain = listOf(CERTIFIED_LEAF)))
    }

    private suspend fun rejects(raw: String, authentication: WalletIssuerAuthenticationResult? = authentication()) {
        val fixture = Fixture()
        assertFailsWith<IllegalStateException> { fixture.receive(raw, authentication) }
        assertTrue(fixture.writes.isEmpty(), "a refused vc+cose credential must never reach the store")
    }

    private inner class Fixture(withCoseVerifier: Boolean = true) {
        val writes = mutableListOf<CredentialRecord>()
        private val coseVerifier =
            CoseCryptoServiceImpl(
                platformCallback =
                    CoseCryptoProviderToCallbackAdapter(
                        keyManagerServiceProvider = { throw IllegalStateException("no key manager in this fixture") },
                        rawSignatureServiceProvider = { JcaP256RawSignatureVerifier },
                        publicKeyResolverServiceProvider = { CoseJoseProvidedKeyResolverServiceImpl(mockk<X509VerifyService>(relaxed = true)) },
                    ),
            )
        private val acceptance =
            Oid4vciIssuedCredentialAcceptance(
                FakeVerifySdJwtVcCommand(accept = false),
                subjectExtractor = CredentialSubjectExtractorImpl(),
                identityResolver = TestPassThroughWalletIdentityResolver,
                coseCryptoService = if (withCoseVerifier) coseVerifier else null,
            )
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

        suspend fun receive(raw: String, authentication: WalletIssuerAuthenticationResult? = authentication()) =
            WalletStoreOid4vciCredentialResponseReceiver(store, mockk<WalletIssuanceSessionStore>(), acceptance,
                WalletHolderVerificationMethodResolver { walletUnitId, keyRef ->
                    if (walletUnitId == UNIT && keyRef.alias == "holder-key") WalletHolderVerificationMethod(
                        value = "$HOLDER_DID#0", controller = HOLDER_DID,
                        kind = WalletHolderIdentifierKind.DID_VERIFICATION_METHOD, signingAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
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
                            credentialConfigurationsSupported = mapOf(CONFIG to CredentialConfigurationSupported(format = CredentialFormat.VC_COSE.value,
                                credentialDefinition = CredentialDefinition(type = listOf("VerifiableCredential", "EmployeeCredential"))))),
                    ),
                    CredentialResponse(credentials = listOf(CredentialResponseItem(credential = JsonPrimitive(raw)))),
                )
    }

    private fun authentication(admitted: KeyPair = key) = WalletIssuerAuthenticationResult(ISSUER,
        buildJsonObject { put("keys", JsonArray(listOf(publicJwk(admitted)))) },
        provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")))

    private fun document(issuer: String = ISSUER, subjectName: String = "Alice"): JsonObject =
        buildJsonObject {
            putJsonArray("@context") { add(JsonPrimitive("https://www.w3.org/ns/credentials/v2")) }
            putJsonArray("type") { add(JsonPrimitive("VerifiableCredential")); add(JsonPrimitive("EmployeeCredential")) }
            put("issuer", issuer)
            putJsonObject("credentialSubject") {
                put("id", HOLDER_DID)
                put("name", subjectName)
            }
            putJsonObject("credentialStatus") {
                put("type", "BitstringStatusListEntry")
                put("statusPurpose", "revocation")
                put("statusListIndex", "42")
                put("statusListCredential", "https://issuer.example/status/1")
            }
        }

    /** A `vc+cose` wire value: COSE_Sign1 over the RFC 9052 Signature1 Sig_structure, signed with [signingKey]. */
    private fun signed(
        issuer: String = ISSUER,
        signingKey: KeyPair = key,
        kid: String? = ISSUER_KID,
        algorithm: CoseAlgorithm = CoseAlgorithm.ES256,
        x5chain: List<String>? = null,
    ): String {
        val protectedHeader =
            CoseHeaderCbor(
                alg = algorithm,
                contentType = VcCose.CONTENT_TYPE.toCborString(),
                kid = kid?.toCborByteString(Encoding.UTF8),
                x5chain = x5chain?.toTypedArray()?.encodeToCborByteArray(Encoding.BASE64),
                typ = VcCose.MEDIA_TYPE.toCborString(),
            )
        val payload = document(issuer).toString().encodeToByteArray()
        val protectedBytes = CoseHeaderCborCodecImpl().encode(protectedHeader).value
        val toBeSigned = byteArrayOf(0x84.toByte()) + cborText("Signature1") + cborBytes(protectedBytes) + cborBytes(byteArrayOf()) + cborBytes(payload)
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(signingKey.private); update(toBeSigned); sign()
        }
        val cose = CoseSign1<Any>(protectedHeader, null, CborByteString(payload), CborByteString(signature))
        return VcCose.wireValue(CoseSign1CborCodecImpl().encode(cose).value)
    }

    private fun cborText(value: String): ByteArray = cborHead(3, value.encodeToByteArray().size) + value.encodeToByteArray()

    private fun cborBytes(value: ByteArray): ByteArray = cborHead(2, value.size) + value

    private fun cborHead(majorType: Int, length: Int): ByteArray {
        val major = majorType shl 5
        return when {
            length < 24 -> byteArrayOf((major or length).toByte())
            length < 256 -> byteArrayOf((major or 24).toByte(), length.toByte())
            else -> byteArrayOf((major or 25).toByte(), (length shr 8).toByte(), length.toByte())
        }
    }

    private fun publicJwk(pair: KeyPair): JsonObject {
        val public = pair.public as ECPublicKey
        fun coordinate(bytes: ByteArray) = bytes.takeLast(32).toByteArray().let { ByteArray(32 - it.size) + it }.encodeToBase64Url()
        return buildJsonObject { put("kty", "EC"); put("crv", "P-256"); put("kid", ISSUER_KID); put("alg", "ES256")
            put("x", coordinate(public.w.affineX.toByteArray())); put("y", coordinate(public.w.affineY.toByteArray())) }
    }

    /** The P-256 key pair of [CERTIFIED_LEAF], a self-signed test certificate generated once for this fixture. */
    private val certifiedKey: KeyPair by lazy {
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(CERTIFIED_LEAF.decodeFromBase64().inputStream())
        KeyPair(certificate.publicKey, KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(CERTIFIED_LEAF_PKCS8.decodeFromBase64())))
    }

    private fun keyPair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** Checks an ES256 (IEEE P1363) signature over the bytes the production COSE service reconstructed. */
    private object JcaP256RawSignatureVerifier : SimpleSignatureService {
        override suspend fun createRawSignature(keyInfo: KeyInfoType<*>, input: ByteArray, requireX5Chain: Boolean): ByteArray =
            error("this fixture only verifies")

        override suspend fun isValidRawSignature(keyInfo: KeyInfoType<*>, input: ByteArray, signature: ByteArray): Boolean {
            val jwk = CoseJoseKeyMappingService.toJwkKeyInfo(keyInfo).key ?: return false
            val x = jwk.x?.decodeFromBase64Url() ?: return false
            val y = jwk.y?.decodeFromBase64Url() ?: return false
            val curve = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
                .getParameterSpec(ECParameterSpec::class.java)
            val publicKey = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), curve))
            return runCatching {
                Signature.getInstance("SHA256withECDSAinP1363Format").run { initVerify(publicKey); update(input); verify(signature) }
            }.getOrDefault(false)
        }
    }

    companion object {
        private const val ISSUER = "https://issuer.example"
        private const val ISSUER_KID = "https://issuer.example#key-1"
        private const val HOLDER_DID = "did:example:holder"
        private const val UNIT = "wallet-cose-receipt-test"
        private const val CONFIG = "employee"
        private val SESSION = WalletInteractionSessionId("native-cose-receipt-test")

        /** Self-signed P-256 test certificate (CN=vc-cose-test-issuer.example) and its PKCS#8 private key; test-only material. */
        private const val CERTIFIED_LEAF = "MIIBOzCB4aADAgECAgMFwF4wCgYIKoZIzj0EAwIwJjEkMCIGA1UEAwwbdmMtY29zZS10ZXN0LWlzc3Vlci5leGFtcGxlMB4XDTI2MDEwMTAwMDAwMFoXDTM1MTIzMDAwMDAwMFowJjEkMCIGA1UEAwwbdmMtY29zZS10ZXN0LWlzc3Vlci5leGFtcGxlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAOfoeIRz/dsWGMtADoom1AlJjyulSPIWDig1ewDs8FYXBgIyn6u2mUaXOofmXr/y+gLSnEIsYPRBRZLylaYEmzAKBggqhkjOPQQDAgNJADBGAiEA7aT7X2AmEtqXfAu4DONWILE98TeysYJoLi3wVhMYBlACIQCosKiv0bFccywEnpsBABn99FzTYwJVb0rOSXb+7rI9xA=="
        private const val CERTIFIED_LEAF_PKCS8 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkrUZvncxiojNUPY9DogIo/t8Wdwyx0TlVyud0lL/IXehRANCAAQA5+h4hHP92xYYy0AOiibUCUmPK6VI8hYOKDV7AOzwVhcGAjKfq7aZRpc6h+Zev/L6AtKcQixg9EFFkvKVpgSb"
    }
}
