/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.toCborByteString
import com.sphereon.cbor.toCborString
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.CoseCryptoServiceImpl
import com.sphereon.crypto.core.DefaultCallbacks
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.cose.CoseCryptoProviderToCallbackAdapter
import com.sphereon.crypto.core.cose.CoseHeaderCbor
import com.sphereon.crypto.core.cose.CoseHeaderCborCodecImpl
import com.sphereon.crypto.core.cose.CoseSign1
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.jose.jws.JwsJsonGeneralWithIdentifiers
import com.sphereon.crypto.jose.jws.JwsValidationResult
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommand
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.ExternalIdentifierDidOpts
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.openid.oid4vp.common.ClientMetadata
import com.sphereon.openid.oid4vp.common.VpFormatInfo
import com.sphereon.openid.oid4vp.common.VpToken
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.verifier.CredentialIssuerControllerClaim
import com.sphereon.openid.oid4vp.verifier.HolderBindingResult
import com.sphereon.openid.oid4vp.verifier.ParsedAuthorizationResponse
import com.sphereon.openid.oid4vp.verifier.TrustedAuthenticationPurpose
import com.sphereon.openid.oid4vp.verifier.TrustedAuthenticationResolution
import com.sphereon.openid.oid4vp.verifier.ValidateAuthorizationResponseArgs
import com.sphereon.openid.oid4vp.verifier.ValidationResult
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerificationArgs
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerificationResult
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerifier
import com.sphereon.openid.oid4vp.verifier.VerifyHolderBindingArgs
import com.sphereon.openid.oid4vp.verifier.VerifyHolderBindingCommand
import com.sphereon.openid.oid4vp.verifier.impl.testutil.Oid4vpVerifierTestContext
import com.sphereon.openid.oid4vp.verifier.impl.testutil.testCredentialTypeMatcher
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock

/**
 * A `vc+cose` credential (VC-JOSE-COSE section 3.3) presented as an EnvelopedVerifiableCredential child
 * of a holder-signed VCDM 2.0 `vp+jwt`. Every credential here is a genuine COSE_Sign1 signed with a real
 * P-256 key over its Sig_structure; the verifier checks it with the production COSE stack and a key it
 * takes from verifier trust only (a pinned JWKS or a resolved did:jwk).
 */
class VcCoseEnvelopedCredentialVerificationTest {
    private val testContext = Oid4vpVerifierTestContext("vc-cose-enveloped-credential-test", this)
    private val headerCodec = CoseHeaderCborCodecImpl()
    private val sign1Codec = CoseSign1CborCodecImpl()

    private val issuerKey = ecKeyPair()
    private val holderKey = ecKeyPair()
    private val holderDid = didJwk(holderKey)

    @BeforeTest
    fun setUp() {
        val kms = testContext.session.graph.asKeyManagerServiceGraph().keyManagerService
        val factory = (testContext.app as SoftwareKmsProviderFactoryImpl.Graph).softwareKmsProvider
        val provider = factory.create(SoftwareKmsProviderConfig(id = "vc-cose-verifier-test-software"), testContext.execution)
        kms.registerProvider(provider, makeDefaultKms = true)
        DefaultCallbacks.setCoseCryptoDefault(CoseCryptoProviderToCallbackAdapter(keyManagerServiceProvider = { kms }))
    }

    @Test
    fun acceptsAVcCoseCredentialFromAnHttpsIssuerWithPinnedKeys() =
        runTest {
            val credential = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID)
            val result = validate("cose-https-ok", vp(envelope(credential)), "vc+cose", listOf(pinnedHttpsIssuer()))

            assertTrue(result.valid, result.errors.toString())
            val matched = result.matchedCredentials.single()
            assertEquals(CredentialFormat.VC_COSE, matched.credentialFormat)
            assertEquals(HTTPS_ISSUER, matched.issuer?.issuer)
            assertEquals("ExampleCredential", matched.credentialType)
        }

    @Test
    fun acceptsAVcCoseCredentialFromADidIssuerThroughItsResolvedVerificationMethod() =
        runTest {
            val issuerDid = didJwk(issuerKey)
            val credential = vcCose(issuer = issuerDid, kid = "$issuerDid#0")
            val admission =
                TrustedAuthenticationResolution(
                    controller = issuerDid,
                    identifier = ExternalIdentifierDidOpts(issuerDid),
                    purpose = TrustedAuthenticationPurpose.CREDENTIAL_ISSUER,
                    controllerClaim = CredentialIssuerControllerClaim.ISSUER,
                )
            val result = validate("cose-did-ok", vp(envelope(credential)), "vc+cose", listOf(admission))

            assertTrue(result.valid, result.errors.toString())
            assertEquals(CredentialFormat.VC_COSE, result.matchedCredentials.single().credentialFormat)
        }

    @Test
    fun refusesATamperedPayload() =
        runTest {
            val signed = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID)
            val decoded = sign1Codec.decode(signed).getOrThrow().value
            val tampered = credentialDocument(HTTPS_ISSUER, holderDid, name = "Mallory").toString().encodeToByteArray()
            val forged = sign1Codec.encode(decoded.copy(payload = CborByteString(tampered))).getOrThrow()

            val result = validate("cose-tampered", vp(envelope(forged)), "vc+cose", listOf(pinnedHttpsIssuer()))

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("vc+cose signature") }, result.errors.toString())
        }

    @Test
    fun refusesAWrongCoseTyp() =
        runTest {
            val credential = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID, typ = "application/vp+cose")
            val result = validate("cose-typ", vp(envelope(credential)), "vc+cose", listOf(pinnedHttpsIssuer()))

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("typ must be application/vc+cose") }, result.errors.toString())
        }

    @Test
    fun refusesKeyMaterialInTheUnprotectedHeader() =
        runTest {
            val credential =
                vcCose(
                    issuer = HTTPS_ISSUER,
                    kid = HTTPS_KID,
                    unprotected = CoseHeaderCbor(kid = HTTPS_KID.toCborByteString(Encoding.UTF8)),
                )
            val result = validate("cose-unprotected", vp(envelope(credential)), "vc+cose", listOf(pinnedHttpsIssuer()))

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("unprotected header must be empty") }, result.errors.toString())
        }

    @Test
    fun refusesAnIssuerTheVerifierDoesNotAdmit() =
        runTest {
            val credential = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID)
            val result = validate("cose-not-admitted", vp(envelope(credential)), "vc+cose", emptyList())

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("requires verifier-configured issuer authentication") }, result.errors.toString())
        }

    @Test
    fun refusesAKeyThatIsNotTheAdmittedIssuerKey() =
        runTest {
            val credential = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID, signer = ecKeyPair())
            val result = validate("cose-wrong-key", vp(envelope(credential)), "vc+cose", listOf(pinnedHttpsIssuer()))

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("vc+cose signature") }, result.errors.toString())
        }

    @Test
    fun refusesACredentialWhoseSubjectIsNotThePresentationHolder() =
        runTest {
            val credential = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID, subject = didJwk(ecKeyPair()))
            val result = validate("cose-other-subject", vp(envelope(credential)), "vc+cose", listOf(pinnedHttpsIssuer()))

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("not bound to the presentation holder") }, result.errors.toString())
        }

    @Test
    fun aVcCoseChildNeverAnswersAVcJwtQuery() =
        runTest {
            val credential = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID)
            val result = validate("cose-under-jwt", vp(envelope(credential)), "vc+jwt", listOf(pinnedHttpsIssuer()))

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("does not match any verified presentation child") }, result.errors.toString())
        }

    @Test
    fun aVcJwtChildNeverAnswersAVcCoseQuery() =
        runTest {
            val jwtChild = """{"@context":"https://www.w3.org/ns/credentials/v2","type":"EnvelopedVerifiableCredential","id":"data:application/vc+jwt,${vcJwt()}"}"""
            val alone = validate("jwt-under-cose", vp(jwtChild), "vc+cose", emptyList())
            assertFalse(alone.valid)
            assertTrue(alone.errors.any { it.contains("does not match any verified presentation child") }, alone.errors.toString())

            // Next to a valid vc+cose sibling the vc+jwt child still cannot answer the vc+cose query.
            val credential = vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID)
            val mixed = validate("jwt-and-cose-under-cose", vp(envelope(credential), jwtChild), "vc+cose", listOf(pinnedHttpsIssuer()))
            assertFalse(mixed.valid)
            assertTrue(mixed.errors.any { it.contains("vc+cose and other securing formats") }, mixed.errors.toString())
        }

    @Test
    fun refusesABareVcCoseCredentialAsAPresentation() =
        runTest {
            val credential = VcCose.wireValue(vcCose(issuer = HTTPS_ISSUER, kid = HTTPS_KID))
            val result = validate("cose-bare", credential, "vc+cose", listOf(pinnedHttpsIssuer()))

            assertFalse(result.valid)
            assertTrue(result.errors.any { it.contains("inside a vp+jwt") }, result.errors.toString())
        }

    // --- fixtures -------------------------------------------------------------------------------------------

    private fun pinnedHttpsIssuer() =
        TrustedAuthenticationResolution(
            controller = HTTPS_ISSUER,
            trustedJwks = JsonObject(mapOf("keys" to JsonArray(listOf(publicJwk(issuerKey, HTTPS_KID))))),
            purpose = TrustedAuthenticationPurpose.CREDENTIAL_ISSUER,
            controllerClaim = CredentialIssuerControllerClaim.ISSUER,
        )

    private fun credentialDocument(issuer: String, subject: String, name: String = "Alice"): JsonObject =
        Json.parseToJsonElement(
            """
            {
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": ["VerifiableCredential", "ExampleCredential"],
                "issuer": "$issuer",
                "validFrom": "2026-01-01T00:00:00Z",
                "credentialSubject": {"id": "$subject", "name": "$name"}
            }
            """.trimIndent(),
        ) as JsonObject

    /** A genuine COSE_Sign1 `vc+cose` credential: ES256 over the RFC 9052 Sig_structure of its protected header and payload. */
    private fun vcCose(
        issuer: String,
        kid: String,
        subject: String = holderDid,
        typ: String = VcCose.MEDIA_TYPE,
        unprotected: CoseHeaderCbor = CoseHeaderCbor(),
        signer: KeyPair = issuerKey,
    ): ByteArray {
        val protectedHeader =
            CoseHeaderCbor(
                alg = CoseAlgorithm.ES256,
                contentType = VcCose.CONTENT_TYPE.toCborString(),
                kid = kid.toCborByteString(Encoding.UTF8),
                typ = typ.toCborString(),
            )
        val payload = credentialDocument(issuer, subject).toString().encodeToByteArray()
        val protectedBytes = headerCodec.encode(protectedHeader).getOrThrow()
        val sigStructure =
            byteArrayOf(0x84.toByte()) + cborText("Signature1") + cborBytes(protectedBytes) + cborBytes(ByteArray(0)) + cborBytes(payload)
        val signature = es256(signer, sigStructure)
        val cose =
            CoseSign1<Any>(
                protectedHeader = protectedHeader,
                unprotectedHeader = unprotected,
                payload = CborByteString(payload),
                signature = CborByteString(signature),
            )
        return sign1Codec.encode(cose).getOrThrow()
    }

    private fun envelope(coseSign1: ByteArray): String =
        """{"@context":"https://www.w3.org/ns/credentials/v2","type":"EnvelopedVerifiableCredential","id":"${VcCose.envelopedCredentialId(coseSign1)}"}"""

    /** The holder's VCDM 2.0 `vp+jwt`, ES256-signed with the holder key. */
    private fun vp(vararg children: String): String {
        val payload =
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiablePresentation"],"holder":"$holderDid",""" +
                """"iss":"$holderDid","verifiableCredential":[${children.joinToString(",")}],"nonce":"$NONCE","aud":"$CLIENT_ID"}"""
        val header = """{"alg":"ES256","typ":"vp+jwt","cty":"vp","kid":"$holderDid#0"}"""
        val signingInput = "${header.encodeToByteArray().encodeToBase64Url()}.${payload.encodeToByteArray().encodeToBase64Url()}"
        return "$signingInput.${es256(holderKey, signingInput.encodeToByteArray()).encodeToBase64Url()}"
    }

    /** A vc+jwt child; its issuer JWS is accepted by [AcceptingVerifyJwsCommand]. */
    private fun vcJwt(): String {
        val payload =
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","ExampleCredential"],""" +
                """"issuer":"did:example:issuer","iss":"did:example:issuer","validFrom":"2026-01-01T00:00:00Z",""" +
                """"credentialSubject":{"id":"$holderDid","name":"jwt"}}"""
        val header = """{"alg":"ES256","typ":"vc+jwt","kid":"did:example:issuer#key-1"}"""
        return "${header.encodeToByteArray().encodeToBase64Url()}.${payload.encodeToByteArray().encodeToBase64Url()}.fakesig"
    }

    private suspend fun validate(
        state: String,
        presentation: String,
        queryFormat: String,
        trustedAuthentications: List<TrustedAuthenticationResolution>,
    ): ValidationResult {
        val request =
            AuthorizationRequest(
                clientId = CLIENT_ID,
                redirectUri = "$CLIENT_ID/callback",
                state = state,
                additionalParameters =
                    mapOf(
                        "client_metadata" to
                            Json.encodeToJsonElement(
                                ClientMetadata.serializer(),
                                ClientMetadata(
                                    vpFormatsSupported =
                                        mapOf(
                                            "vc+jwt" to VpFormatInfo(algValuesSupported = listOf("ES256")),
                                            "vc+cose" to VpFormatInfo(algValuesSupported = listOf("ES256")),
                                        ),
                                ),
                            ),
                    ),
            )
        val dcqlQuery =
            DcqlQuery(
                credentials =
                    listOf(
                        DcqlCredentialQuery(
                            id = "presentation",
                            format = queryFormat,
                            meta =
                                JsonObject(
                                    mapOf(
                                        "type_values" to
                                            JsonArray(listOf(JsonArray(listOf(JsonPrimitive("https://www.w3.org/2018/credentials#VerifiableCredential"))))),
                                    ),
                                ),
                            require_cryptographic_holder_binding = true,
                        ),
                    ),
            )
        val parsedResponse =
            ParsedAuthorizationResponse(
                vpToken = VpToken(mapOf("presentation" to listOf(JsonPrimitive(presentation)))),
                state = state,
                rawVpToken = """{"presentation":["$presentation"]}""",
            )
        val store = TestAuthorizationSessionStore()
        val now = Clock.System.now().toEpochMilliseconds()
        store.put(
            state,
            AuthorizationSession(
                instanceId = "verifier-$state",
                sessionId = "session-$state",
                correlationId = state,
                dcqlQuery = dcqlQuery,
                authorizationRequest = request,
                status = AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED,
                parsedResponse = parsedResponse,
                createdAt = now,
                updatedAt = now,
                expiresAt = now + 600_000,
            ),
            ttlSeconds = 600,
        ).getOrThrow()
        val result =
            command(store).validateAuthorizationResponse(
                ValidateAuthorizationResponseArgs(
                    parsedResponse = parsedResponse,
                    originalRequest = request,
                    dcqlQuery = dcqlQuery,
                    expectedNonce = NONCE,
                    trustedAuthentications = trustedAuthentications,
                ),
            )
        assertIs<Ok<ValidationResult>>(result)
        return result.value
    }

    private fun command(store: TestAuthorizationSessionStore): ValidateAuthorizationResponseCommandImpl {
        val loader =
            com.sphereon.jsonld.loader.BuiltInContextLinkedDataDocumentLoader(
                com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry(),
            )
        val parseTransactionData = com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl(testContext.execution)
        return ValidateAuthorizationResponseCommandImpl(
            execution = testContext.execution,
            authorizationSessionStore = store,
            verifyHolderBindingCommand = VerifiedVpHolderBindingCommand,
            parseTransactionDataCommand = parseTransactionData,
            verifyTransactionDataCommand =
                com.sphereon.openid.oid4vp.common.impl.VerifyTransactionDataCommandImpl(parseTransactionData, testContext.execution),
            verifyJwsCommand = AcceptingVerifyJwsCommand,
            jsonLdContextValidator = com.sphereon.jsonld.command.JsonLdContextValidator(loader),
            jsonLdSchemaValidator =
                com.sphereon.jsonld.command.JsonLdSchemaValidator(com.sphereon.jsonld.command.MapBackedJsonLdSchemaRegistry(emptyMap())),
            deviceResponseCborCodec = com.sphereon.mdoc.data.device.DeviceResponseCborCodecImpl(),
            mobileSecurityObjectCborCodec = com.sphereon.mdoc.data.mso.MobileSecurityObjectCborCodecImpl(),
            cborParser = com.sphereon.cbor.CborParserImpl(),
            vcdmDataIntegrityVerifier = UnusedDataIntegrityVerifier,
            credentialStatusVerifiers = emptySet(),
            credentialTrustValidators = emptySet(),
            businessAuthorizations = emptySet(),
            credentialTypeMatcher = testCredentialTypeMatcher(),
            coseSign1CborCodec = sign1Codec,
            coseCryptoService = CoseCryptoServiceImpl(),
            identifierService = (testContext.session.graph as IdentifierService.Graph).identifierService,
        )
    }

    private companion object {
        const val HTTPS_ISSUER = "https://issuer.example"
        const val HTTPS_KID = "issuer-key-1"
        const val CLIENT_ID = "https://verifier.example.com"
        const val NONCE = "nonce-vc-cose"

        fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

        fun publicJwk(keyPair: KeyPair, kid: String? = null): JsonObject {
            val point = (keyPair.public as ECPublicKey).w
            val fields =
                linkedMapOf(
                    "kty" to JsonPrimitive("EC"),
                    "crv" to JsonPrimitive("P-256"),
                    "x" to JsonPrimitive(unsigned32(point.affineX).encodeToBase64Url()),
                    "y" to JsonPrimitive(unsigned32(point.affineY).encodeToBase64Url()),
                )
            kid?.let { fields["kid"] = JsonPrimitive(it) }
            return JsonObject(fields)
        }

        fun didJwk(keyPair: KeyPair): String = "did:jwk:" + publicJwk(keyPair).toString().encodeToByteArray().encodeToBase64Url()

        fun unsigned32(value: BigInteger): ByteArray {
            val bytes = value.toByteArray()
            return when {
                bytes.size == 32 -> bytes
                bytes.size > 32 -> bytes.copyOfRange(bytes.size - 32, bytes.size)
                else -> ByteArray(32 - bytes.size) + bytes
            }
        }

        /** ES256 as JOSE and COSE use it: the raw 64-byte r || s, not the JCA DER encoding. */
        fun es256(keyPair: KeyPair, input: ByteArray): ByteArray {
            val der = Signature.getInstance("SHA256withECDSA").apply { initSign(keyPair.private); update(input) }.sign()
            var offset = 2
            if (der[1].toInt() and 0x80 != 0) offset += der[1].toInt() and 0x7f
            val rLength = der[offset + 1].toInt()
            val r = BigInteger(1, der.copyOfRange(offset + 2, offset + 2 + rLength))
            val sOffset = offset + 2 + rLength
            val sLength = der[sOffset + 1].toInt()
            val s = BigInteger(1, der.copyOfRange(sOffset + 2, sOffset + 2 + sLength))
            return unsigned32(r) + unsigned32(s)
        }

        fun cborHead(major: Int, length: Int): ByteArray =
            when {
                length < 24 -> byteArrayOf(((major shl 5) or length).toByte())
                length < 0x100 -> byteArrayOf(((major shl 5) or 24).toByte(), length.toByte())
                length < 0x10000 -> byteArrayOf(((major shl 5) or 25).toByte(), (length shr 8).toByte(), length.toByte())
                else -> byteArrayOf(
                    ((major shl 5) or 26).toByte(),
                    (length shr 24).toByte(),
                    (length shr 16).toByte(),
                    (length shr 8).toByte(),
                    length.toByte(),
                )
            }

        fun cborText(value: String): ByteArray = value.encodeToByteArray().let { cborHead(3, it.size) + it }

        fun cborBytes(value: ByteArray): ByteArray = cborHead(2, value.size) + value
    }
}

/** The holder's VP signature is not under test here: the vc+cose child verification is. */
private object VerifiedVpHolderBindingCommand : VerifyHolderBindingCommand {
    override val commandId: String = VerifyHolderBindingCommand.COMMAND_ID
    override val inputTypeToken: TypeToken<VerifyHolderBindingArgs> = typeToken<VerifyHolderBindingArgs>()
    override val outputTypeToken: TypeToken<HolderBindingResult> = typeToken<HolderBindingResult>()
    override val isEnabled: Boolean = true

    override suspend fun supports(args: Any): Boolean = args is VerifyHolderBindingArgs

    override suspend fun execute(args: VerifyHolderBindingArgs): IdkResult<HolderBindingResult, IdkError> =
        Ok(HolderBindingResult(verified = true, bindingMethod = "test", signatureValid = true, nonceValid = true, audienceValid = true))
}

/** Accepts the vc+jwt sibling's issuer JWS so only the format rules decide the mixed presentations. */
private object AcceptingVerifyJwsCommand : VerifyJwsCommand {
    override val commandId: String = VerifyJwsCommand.COMMAND_ID
    override val inputTypeToken: TypeToken<VerifyJwsArgs> = typeToken<VerifyJwsArgs>()
    override val outputTypeToken: TypeToken<JwsValidationResult> = typeToken<JwsValidationResult>()
    override val isEnabled: Boolean = true

    override suspend fun supports(args: Any): Boolean = args is VerifyJwsArgs

    override suspend fun execute(args: VerifyJwsArgs): IdkResult<JwsValidationResult, IdkError> =
        Ok(
            JwsValidationResult(
                jws = JwsJsonGeneralWithIdentifiers(payload = "", signatures = emptyList()),
                isValid = true,
                errorMessages = emptyList(),
                parsedPayload = JsonObject(emptyMap()),
                trustEstablished = true,
                cryptoVerified = true,
            ),
        )
}

private object UnusedDataIntegrityVerifier : VcdmDataIntegrityVerifier {
    override suspend fun verify(args: VcdmDataIntegrityVerificationArgs): IdkResult<VcdmDataIntegrityVerificationResult, IdkError> =
        Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Data Integrity is not used by vc+cose tests"))
}
