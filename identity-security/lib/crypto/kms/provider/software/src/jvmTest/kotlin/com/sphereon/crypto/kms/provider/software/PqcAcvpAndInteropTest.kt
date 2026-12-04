/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.provider.software

import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.serialization.DER
import com.sphereon.cbor.NumberLabel
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.DefaultCallbacks
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.agility.AlgorithmCatalog
import com.sphereon.crypto.core.agility.DraftSlhDsaJoseCose
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.cose.CoseKey
import com.sphereon.crypto.core.cose.CoseKeyCborCodecImpl
import com.sphereon.crypto.core.cose.CoseKeyTypeEnum
import com.sphereon.crypto.core.generic.CryptoAlg
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.pqcSignatureAlgorithm
import com.sphereon.crypto.core.interop.toJwk
import com.sphereon.crypto.core.interop.toSubjectPublicKeyInfo
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.hasWellFormedPublicJwkMaterial
import com.sphereon.crypto.core.jose.tryGenerateJwkThumbprint
import com.sphereon.crypto.core.kms.KmsProviderOperation
import com.sphereon.crypto.core.kms.X509CertificateIssuanceRequest
import com.sphereon.crypto.core.kms.X509CrlRequest
import com.sphereon.crypto.core.kms.X509IssuerSpec
import com.sphereon.crypto.core.kms.X509RevocationRequest
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.core.x509.CrlReason
import com.sphereon.crypto.core.x509.KeyUsageFlag
import com.sphereon.crypto.core.x509.X509BasicConstraintsSpec
import com.sphereon.crypto.core.x509.X509CertificateProfile
import com.sphereon.crypto.core.x509.X509NameAttribute
import com.sphereon.crypto.core.x509.X509VerificationProfile
import com.sphereon.crypto.core.x509.X509VerificationRequest
import com.sphereon.crypto.core.x509.X509VerifyServiceImpl
import com.sphereon.crypto.core.x509.X509VerifyServiceJvmAdapter
import com.sphereon.crypto.kms.CertificateAuthorityServiceImpl
import com.sphereon.crypto.kms.InMemoryIssuedCertificateStore
import com.sphereon.crypto.kms.command.CreateRawSignatureCommandImpl
import com.sphereon.crypto.kms.provider.software.testutil.SoftwareKmsTestContext
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.x509.Certificate as BcAsn1Certificate
import org.bouncycastle.asn1.x509.CertificateList as BcAsn1CertificateList
import org.bouncycastle.jcajce.spec.ContextParameterSpec
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.jcajce.spec.MLDSAPublicKeySpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory
import java.io.ByteArrayInputStream
import java.io.File
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

/**
 * Phase B verification suite for FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA):
 * - Official NIST ACVP Known-Answer Tests (KeyGen + SigVer) for ML-DSA-44/65/87 and all 12 SLH-DSA sets.
 * - Software KMS seed-form storage/export and seed + expanded + PKCS#8 import.
 * - RFC 9964 AKP JWK <-> COSE_Key CBOR round-trip, thumbprint, and draft SLH-DSA opt-in gating.
 * - RFC 9881 / RFC 9909 X.509 certificate and CRL issuance with absent AlgorithmIdentifier parameters,
 *   verified by stock Bouncy Castle and JVM PKIX path validation.
 * - Bidirectional OpenSSL 3.5.10 interoperability (keys, raw signatures, CA->leaf chains, CRLs).
 */
class PqcAcvpAndInteropTest {
    private val json = Json { ignoreUnknownKeys = true }

    private fun ensureBc(): String {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
        return BouncyCastleProvider.PROVIDER_NAME
    }

    private fun readResourceBytes(path: String): ByteArray =
        requireNotNull(this::class.java.classLoader.getResourceAsStream(path)) {
            "Missing test resource: $path"
        }.use { it.readBytes() }

    private fun readResourceText(path: String): String = readResourceBytes(path).decodeToString()

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd hex length: ${hex.length}" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private class FixedSeedRandom(private val seed: ByteArray) : SecureRandom() {
        private var offset = 0

        override fun nextBytes(bytes: ByteArray) {
            require(offset + bytes.size <= seed.size) {
                "FixedSeedRandom exhausted (requested ${bytes.size}, remaining ${seed.size - offset})"
            }
            seed.copyInto(bytes, 0, offset, offset + bytes.size)
            offset += bytes.size
        }
    }

    private fun withProvider(
        name: String,
        block: suspend (SoftwareKmsTestContext, SoftwareKmsProvider) -> Unit,
    ) = runBlocking {
        val ctx = SoftwareKmsTestContext("pqc-$name-${UUID.randomUUID()}", this@PqcAcvpAndInteropTest)
        try {
            val provider =
                ctx.softwareKmsProviderFactory.create(
                    SoftwareKmsProviderConfig(
                        id = "pqc-software-${UUID.randomUUID()}",
                        cryptographyProvider = CryptographyProvider.Default.name,
                        persistKeysDuringGeneration = true,
                        autoCreateCertificate = false,
                    ),
                    ctx.session.sessionExecution,
                )
            block(ctx, provider)
        } finally {
            ctx.destroy()
        }
    }

    // -------------------------------------------------------------------------
    // 1. Official NIST ACVP KATs — FIPS 204 ML-DSA (KeyGen + SigVer)
    // -------------------------------------------------------------------------

    @Test
    fun nistAcvpFips204MlDsaKeyGenAndProviderImportMatchVectors() =
        withProvider("acvp-mldsa-keygen") { _, provider ->
            ensureBc()
            val root = json.parseToJsonElement(readResourceText("pqc-acvp/ml-dsa-keygen-fips204.json")).jsonObject
            val tests = root["tests"]!!.jsonArray
            assertEquals(3, tests.size)

            for (entry in tests) {
                val obj = entry.jsonObject
                val paramSet = obj["parameterSet"]!!.jsonPrimitive.content
                val seed = hexToBytes(obj["seed"]!!.jsonPrimitive.content)
                val expectedPk = hexToBytes(obj["pk"]!!.jsonPrimitive.content)
                val expectedSk = hexToBytes(obj["sk"]!!.jsonPrimitive.content)

                val (bcParams, sigAlg) =
                    when (paramSet) {
                        "ML-DSA-44" -> MLDSAParameters.ml_dsa_44 to SignatureAlgorithm.ML_DSA_44
                        "ML-DSA-65" -> MLDSAParameters.ml_dsa_65 to SignatureAlgorithm.ML_DSA_65
                        "ML-DSA-87" -> MLDSAParameters.ml_dsa_87 to SignatureAlgorithm.ML_DSA_87
                        else -> error("Unexpected ML-DSA parameter set: $paramSet")
                    }

                // Deterministic FIPS 204 KeyGen from exact 32-byte NIST ACVP seed
                val gen = MLDSAKeyPairGenerator()
                gen.init(MLDSAKeyGenerationParameters(FixedSeedRandom(seed), bcParams))
                val pair = gen.generateKeyPair()
                val pk = (pair.public as MLDSAPublicKeyParameters).encoded
                val sk = (pair.private as MLDSAPrivateKeyParameters).encoded
                assertContentEquals(expectedPk, pk, "ACVP KeyGen pk mismatch for $paramSet")
                assertContentEquals(expectedSk, sk, "ACVP KeyGen sk mismatch for $paramSet")

                // Import 32-byte seed into SoftwareKmsProvider -> derives exact ACVP pk and signs/verifies
                val seedJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withAlg(requireNotNull(sigAlg.jose))
                        .withPub(expectedPk.encodeToBase64Url())
                        .withPriv(seed.encodeToBase64Url())
                        .build()
                val storedSeed =
                    provider.storeKey(
                        keyInfo =
                            ResolvedKeyInfo(
                                key = seedJwk,
                                signatureAlgorithm = sigAlg,
                                keyVisibility = KeyVisibility.PRIVATE,
                                keyType = KeyTypeMapping.AKP,
                            ),
                        providerId = provider.id,
                        alias = "acvp-seed-$paramSet",
                        certChain = null,
                    )
                val storedSeedJwk = storedSeed.key as Jwk
                assertEquals(expectedPk.encodeToBase64Url(), storedSeedJwk.pub, "Seed import pk mismatch for $paramSet")
                assertEquals(32, storedSeedJwk.priv!!.decodeFrom(Encoding.BASE64URL).size, "Stored/exported form must remain 32-byte seed")

                // Import expanded secret key into SoftwareKmsProvider -> also accepted and signs/verifies
                val expandedJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withAlg(requireNotNull(sigAlg.jose))
                        .withPub(expectedPk.encodeToBase64Url())
                        .withPriv(expectedSk.encodeToBase64Url())
                        .build()
                val storedExpanded =
                    provider.storeKey(
                        keyInfo =
                            ResolvedKeyInfo(
                                key = expandedJwk,
                                signatureAlgorithm = sigAlg,
                                keyVisibility = KeyVisibility.PRIVATE,
                                keyType = KeyTypeMapping.AKP,
                            ),
                        providerId = provider.id,
                        alias = "acvp-expanded-$paramSet",
                        certChain = null,
                    )
                val payload = "ACVP import verification $paramSet".encodeToByteArray()
                val sigFromSeed = provider.createRawSignature(storedSeed, payload, requireX5Chain = false)
                val sigFromExpanded = provider.createRawSignature(storedExpanded, payload, requireX5Chain = false)
                val pubInfo =
                    KeyInfo(
                        key = storedSeedJwk.toPublicKey(),
                        signatureAlgorithm = sigAlg,
                        keyVisibility = KeyVisibility.PUBLIC,
                    )
                assertTrue(provider.isValidRawSignature(pubInfo, payload, sigFromSeed), "Seed-imported $paramSet signature must verify")
                assertTrue(provider.isValidRawSignature(pubInfo, payload, sigFromExpanded), "Expanded-imported $paramSet signature must verify")
            }
        }

    @Test
    fun nistAcvpFips204MlDsaSigVerVectorsMatchExpectedOutcomes() =
        withProvider("acvp-mldsa-sigver") { _, provider ->
            val bc = ensureBc()
            val root = json.parseToJsonElement(readResourceText("pqc-acvp/ml-dsa-sigver-fips204.json")).jsonObject
            val tests = root["tests"]!!.jsonArray
            assertEquals(6, tests.size)

            for (entry in tests) {
                val obj = entry.jsonObject
                val paramSet = obj["parameterSet"]!!.jsonPrimitive.content
                val pkBytes = hexToBytes(obj["pk"]!!.jsonPrimitive.content)
                val message = hexToBytes(obj["message"]!!.jsonPrimitive.content)
                val context = hexToBytes(obj["context"]!!.jsonPrimitive.content)
                val sigBytes = hexToBytes(obj["signature"]!!.jsonPrimitive.content)
                val expected = obj["testPassed"]!!.jsonPrimitive.boolean

                val (spec, sigAlg) =
                    when (paramSet) {
                        "ML-DSA-44" -> MLDSAParameterSpec.ml_dsa_44 to SignatureAlgorithm.ML_DSA_44
                        "ML-DSA-65" -> MLDSAParameterSpec.ml_dsa_65 to SignatureAlgorithm.ML_DSA_65
                        "ML-DSA-87" -> MLDSAParameterSpec.ml_dsa_87 to SignatureAlgorithm.ML_DSA_87
                        else -> error("Unexpected ML-DSA parameter set: $paramSet")
                    }

                val actual =
                    if (context.isEmpty()) {
                        val pubJwk =
                            Jwk.Builder()
                                .withKty(JwaKeyType.AKP)
                                .withAlg(requireNotNull(sigAlg.jose))
                                .withPub(pkBytes.encodeToBase64Url())
                                .build()
                        provider.isValidRawSignature(
                            KeyInfo(key = pubJwk, signatureAlgorithm = sigAlg, keyVisibility = KeyVisibility.PUBLIC),
                            message,
                            sigBytes,
                        )
                    } else {
                        val kf = KeyFactory.getInstance("ML-DSA", bc)
                        val pub = kf.generatePublic(MLDSAPublicKeySpec(spec, pkBytes))
                        val verifier = Signature.getInstance("ML-DSA", bc)
                        verifier.initVerify(pub)
                        verifier.setParameter(ContextParameterSpec(context))
                        verifier.update(message)
                        verifier.verify(sigBytes)
                    }

                assertEquals(expected, actual, "ACVP ML-DSA sigVer tcId=${obj["tcId"]} ($paramSet) mismatch")
            }
        }

    // -------------------------------------------------------------------------
    // 2. Official NIST ACVP KATs — FIPS 205 SLH-DSA (All 12 Pure Sets)
    // -------------------------------------------------------------------------

    @Test
    fun nistAcvpFips205SlhDsaKeyGenAndSigVerAllTwelvePureSets() =
        withProvider("acvp-slhdsa") { _, provider ->
            val bc = ensureBc()
            val kgRoot = json.parseToJsonElement(readResourceText("pqc-acvp/slh-dsa-keygen-fips205.json")).jsonObject
            val kgTests = kgRoot["tests"]!!.jsonArray
            assertEquals(12, kgTests.size)

            for (entry in kgTests) {
                val obj = entry.jsonObject
                val paramSet = obj["parameterSet"]!!.jsonPrimitive.content
                val skSeed = hexToBytes(obj["skSeed"]!!.jsonPrimitive.content)
                val skPrf = hexToBytes(obj["skPrf"]!!.jsonPrimitive.content)
                val pkSeed = hexToBytes(obj["pkSeed"]!!.jsonPrimitive.content)
                val expectedPk = hexToBytes(obj["pk"]!!.jsonPrimitive.content)
                val expectedSk = hexToBytes(obj["sk"]!!.jsonPrimitive.content)
                val (bcParams, sigAlg) = slhDsaMapping(paramSet)

                val gen = SLHDSAKeyPairGenerator()
                gen.init(SLHDSAKeyGenerationParameters(FixedSeedRandom(skSeed + skPrf + pkSeed), bcParams))
                val pair = gen.generateKeyPair()
                val pk = (pair.public as SLHDSAPublicKeyParameters).encoded
                val sk = (pair.private as SLHDSAPrivateKeyParameters).encoded
                assertContentEquals(expectedPk, pk, "ACVP SLH-DSA KeyGen pk mismatch for $paramSet")
                assertContentEquals(expectedSk, sk, "ACVP SLH-DSA KeyGen sk mismatch for $paramSet")

                // Import compact 4n-byte SLH-DSA key into SoftwareKmsProvider
                val jwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withPub(expectedPk.encodeToBase64Url())
                        .withPriv(expectedSk.encodeToBase64Url())
                        .build()
                val stored =
                    provider.storeKey(
                        keyInfo =
                            ResolvedKeyInfo(
                                key = jwk,
                                signatureAlgorithm = sigAlg,
                                keyVisibility = KeyVisibility.PRIVATE,
                                keyType = KeyTypeMapping.AKP,
                            ),
                        providerId = provider.id,
                        alias = "acvp-slh-$paramSet",
                        certChain = null,
                    )
                assertEquals(expectedPk.encodeToBase64Url(), (stored.key as Jwk).pub, "Imported SLH-DSA pk mismatch for $paramSet")
            }

            // SigVer across all 12 pure FIPS 205 sets (12 valid + 12 invalid = 24 ACVP vectors)
            val svRoot = json.parseToJsonElement(readResourceText("pqc-acvp/slh-dsa-sigver-fips205.json")).jsonObject
            val svTests = svRoot["tests"]!!.jsonArray
            assertEquals(24, svTests.size)

            for (entry in svTests) {
                val obj = entry.jsonObject
                val paramSet = obj["parameterSet"]!!.jsonPrimitive.content
                val pkBytes = hexToBytes(obj["pk"]!!.jsonPrimitive.content)
                val message = hexToBytes(obj["message"]!!.jsonPrimitive.content)
                val context = hexToBytes(obj["context"]!!.jsonPrimitive.content)
                val sigBytes = hexToBytes(obj["signature"]!!.jsonPrimitive.content)
                val expected = obj["testPassed"]!!.jsonPrimitive.boolean
                val (bcParams, sigAlg) = slhDsaMapping(paramSet)

                val actual =
                    if (context.isEmpty()) {
                        val pubJwk =
                            Jwk.Builder()
                                .withKty(JwaKeyType.AKP)
                                .withPub(pkBytes.encodeToBase64Url())
                                .build()
                        provider.isValidRawSignature(
                            KeyInfo(key = pubJwk, signatureAlgorithm = sigAlg, keyVisibility = KeyVisibility.PUBLIC),
                            message,
                            sigBytes,
                        )
                    } else {
                        val spkiDer =
                            SubjectPublicKeyInfoFactory
                                .createSubjectPublicKeyInfo(SLHDSAPublicKeyParameters(bcParams, pkBytes))
                                .encoded
                        val kf = KeyFactory.getInstance("SLH-DSA", bc)
                        val pub = kf.generatePublic(X509EncodedKeySpec(spkiDer))
                        val verifier = Signature.getInstance("SLH-DSA", bc)
                        verifier.initVerify(pub)
                        verifier.setParameter(ContextParameterSpec(context))
                        verifier.update(message)
                        verifier.verify(sigBytes)
                    }

                assertEquals(expected, actual, "ACVP SLH-DSA sigVer tcId=${obj["tcId"]} ($paramSet) mismatch")
            }
        }

    // -------------------------------------------------------------------------
    // 3. Capabilities, Seed Export, RFC 9964 AKP JWK/COSE, & Draft Gating
    // -------------------------------------------------------------------------

    @Test
    fun capabilitiesAkpJwkCoseRoundTripAndDraftOptInAreEnforced() =
        withProvider("capabilities-akp") { _, provider ->
            val caps = provider.getCapabilities()
            val signCap = caps.getOperationCapability(KmsProviderOperation.SIGN)
            assertNotNull(signCap)
            val advertisedAlgs = signCap.signatureAlgorithms?.toSet().orEmpty()
            assertTrue(SignatureAlgorithm.ML_DSA_44 in advertisedAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_65 in advertisedAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_87 in advertisedAlgs)
            assertTrue(SignatureAlgorithm.SLH_DSA_SHA2_128S in advertisedAlgs)
            assertTrue(SignatureAlgorithm.SLH_DSA_SHA2_256F in advertisedAlgs)
            assertTrue(SignatureAlgorithm.SLH_DSA_SHAKE_128F in advertisedAlgs)
            assertTrue(SignatureAlgorithm.SLH_DSA_SHAKE_256F in advertisedAlgs)
            assertTrue(KeyTypeMapping.AKP in caps.supportedKeyTypes)
            assertTrue(CryptoAlg.ML_DSA in caps.supportedCryptoAlgorithms)
            assertTrue(CryptoAlg.SLH_DSA in caps.supportedCryptoAlgorithms)

            // Generate ML-DSA-65 -> verify seed export + RFC 9964 AKP JWK <-> COSE_Key CBOR + thumbprint
            val kp = provider.generateKeyAsync(alias = "mldsa65-akp", alg = SignatureAlgorithm.ML_DSA_65)
            val privJwk = requireNotNull(kp.jose.privateJwk)
            val pubJwk = kp.jose.publicJwk
            assertEquals(JwaKeyType.AKP, pubJwk.kty)
            assertEquals(JwaAlgorithm.ML_DSA_65, pubJwk.alg)
            assertEquals(1952, pubJwk.pub!!.decodeFrom(Encoding.BASE64URL).size)
            assertNull(pubJwk.priv, "Public JWK must never carry priv")
            assertEquals(32, privJwk.priv!!.decodeFrom(Encoding.BASE64URL).size, "ML-DSA private export must be 32-byte seed")
            assertFalse(privJwk.toString().contains(privJwk.priv!!), "toString must redact priv")
            assertTrue(hasWellFormedPublicJwkMaterial(pubJwk.toJsonObject().jsonObject))
            assertFalse(hasWellFormedPublicJwkMaterial(privJwk.toJsonObject().jsonObject))

            // RFC 9964 §3.3 AKP thumbprint uses {alg, kty, pub}
            val thumb = tryGenerateJwkThumbprint(pubJwk).value
            assertTrue(thumb.isNotBlank())
            assertEquals(thumb, tryGenerateJwkThumbprint(privJwk).value)

            // COSE_Key CBOR round-trip (kty=7 AKP, alg=-49 ML-DSA-65, -1=pub, -2=priv)
            val coseKey = kp.cose.privateCoseKey!!
            assertEquals(CoseKeyTypeEnum.AKP.value, coseKey.kty?.value?.toInt())
            assertEquals(CoseAlgorithm.ML_DSA_65.value, coseKey.alg?.value?.toInt())
            assertEquals(1952, coseKey.pub!!.value.size)
            assertEquals(32, coseKey.priv!!.value.size)
            val codecs = CoseKeyCborCodecImpl()
            val cborBytes = codecs.encode(coseKey).value
            val decoded = codecs.decode(cborBytes).value.value
            assertEquals(CoseKeyTypeEnum.AKP.value, decoded.kty?.value?.toInt())
            assertEquals(CoseAlgorithm.ML_DSA_65.value, decoded.alg?.value?.toInt())
            assertContentEquals(coseKey.pub!!.value, decoded.pub!!.value)
            assertContentEquals(coseKey.priv!!.value, decoded.priv!!.value)
            assertEquals(CoseKey.PUB, NumberLabel(-1))
            assertEquals(CoseKey.PRIV, NumberLabel(-2))

            // IANA-only check: SLH-DSA has NO default JOSE/COSE identifiers; draft helper is opt-in OFF by default
            assertNull(SignatureAlgorithm.SLH_DSA_SHA2_128S.jose)
            assertNull(SignatureAlgorithm.SLH_DSA_SHA2_128S.cose)
            assertNull(AlgorithmCatalog.byId("SLH-DSA-SHA2-128s")!!.joseIdentifier)
            assertNull(AlgorithmCatalog.byId("SLH-DSA-SHA2-128s")!!.coseIdentifier)
            assertNull(DraftSlhDsaJoseCose.joseIdentifier(SignatureAlgorithm.SLH_DSA_SHA2_128S))
            assertNull(DraftSlhDsaJoseCose.signatureAlgorithmFromDraftJose("SLH-DSA-SHA2-128s"))
            assertEquals(
                "SLH-DSA-SHA2-128s",
                DraftSlhDsaJoseCose.joseIdentifier(SignatureAlgorithm.SLH_DSA_SHA2_128S, allowDraftIdentifiers = true),
            )
            assertEquals(
                SignatureAlgorithm.SLH_DSA_SHA2_128S,
                DraftSlhDsaJoseCose.signatureAlgorithmFromDraftJose("SLH-DSA-SHA2-128s", allowDraftIdentifiers = true),
            )
            assertNull(DraftSlhDsaJoseCose.coseIdentifier(SignatureAlgorithm.SLH_DSA_SHA2_128S, allowDraftIdentifiers = true))
        }

    // -------------------------------------------------------------------------
    // 4. X.509 CA Issuance, Absent Parameters (RFC 9881/9909), CRLs, & JVM PKIX
    // -------------------------------------------------------------------------

    private fun derToPem(der: ByteArray): String =
        "-----BEGIN CERTIFICATE-----\n${der.encodeToBase64().chunked(64).joinToString("\n")}\n-----END CERTIFICATE-----"

    @Test
    fun x509CaIssuanceCrlAbsentParametersStockBcAndJvmPathValidationSucceed() =
        withProvider("x509-ca-pqc") { ctx, provider ->
            val bc = ensureBc()
            val kms = ctx.session.graph.asKeyManagerServiceGraph().keyManagerService
            kms.registerProvider(provider, makeDefaultKms = true)
            val ca =
                CertificateAuthorityServiceImpl(
                    keyManagerService = kms,
                    store = InMemoryIssuedCertificateStore(),
                    execution = ctx.session.sessionExecution,
                    createRawSignature = CreateRawSignatureCommandImpl(ctx.session.sessionExecution, kms),
                )
            DefaultCallbacks.setX509Default(X509VerifyServiceJvmAdapter())
            val verifier = X509VerifyServiceImpl()
            val now = Clock.System.now()
            val exportDir =
                (System.getenv("VDX_PQC_INTEROP_EXPORT_DIR") ?: System.getProperty("pqc.interop.exportDir"))
                    ?.takeIf { it.isNotBlank() }
                    ?.let { File(it) }

            val suites =
                listOf(
                    SignatureAlgorithm.ML_DSA_44 to "2.16.840.1.101.3.4.3.17",
                    SignatureAlgorithm.ML_DSA_65 to "2.16.840.1.101.3.4.3.18",
                    SignatureAlgorithm.ML_DSA_87 to "2.16.840.1.101.3.4.3.19",
                    SignatureAlgorithm.SLH_DSA_SHA2_128F to "2.16.840.1.101.3.4.3.21",
                    SignatureAlgorithm.SLH_DSA_SHAKE_128F to "2.16.840.1.101.3.4.3.27",
                    SignatureAlgorithm.SLH_DSA_SHA2_256F to "2.16.840.1.101.3.4.3.25",
                )

            val caProfile =
                X509CertificateProfile(
                    basicConstraints = X509BasicConstraintsSpec(ca = true),
                    keyUsage = setOf(KeyUsageFlag.KEY_CERT_SIGN, KeyUsageFlag.CRL_SIGN),
                )
            val leafProfile =
                X509CertificateProfile(
                    basicConstraints = X509BasicConstraintsSpec(ca = false),
                    keyUsage = setOf(KeyUsageFlag.DIGITAL_SIGNATURE),
                )

            for ((alg, expectedOid) in suites) {
                val caKey = provider.generateKeyAsync(alias = "ca-$alg", alg = alg)
                val leafKey = provider.generateKeyAsync(alias = "leaf-$alg", alg = alg)
                val caKeyInfo = caKey.joseToManagedKeyInfo(KeyVisibility.PRIVATE)
                val leafPubInfo = leafKey.joseToManagedKeyInfo(KeyVisibility.PUBLIC)

                // Issue self-signed root CA certificate
                val rootCertRes =
                    ca.issue(
                        X509CertificateIssuanceRequest(
                            issuer = X509IssuerSpec(keyInfo = caKeyInfo, selfSigned = true),
                            subjectPublicKey = caKey.joseToManagedKeyInfo(KeyVisibility.PUBLIC),
                            subject = listOf(X509NameAttribute("CN", "VDX $alg Root CA")),
                            profile = caProfile,
                            notBefore = now - 1.days,
                            notAfter = now + 365.days,
                        ),
                    )
                assertTrue(rootCertRes.isOk, "Root CA issuance failed for $alg: ${if (rootCertRes.isErr) rootCertRes.error else ""}")
                val rootIssued = rootCertRes.value
                val rootCertDer = rootIssued.record.certificateDer

                // Issue CA-signed leaf certificate
                val leafCertRes =
                    ca.issue(
                        X509CertificateIssuanceRequest(
                            issuer =
                                X509IssuerSpec(
                                    keyInfo = caKeyInfo,
                                    certificate = rootIssued.certificate,
                                ),
                            subjectPublicKey = leafPubInfo,
                            subject = listOf(X509NameAttribute("CN", "VDX $alg Leaf")),
                            profile = leafProfile,
                            notBefore = now - 1.days,
                            notAfter = now + 180.days,
                        ),
                    )
                assertTrue(leafCertRes.isOk, "Leaf cert issuance failed for $alg: ${if (leafCertRes.isErr) leafCertRes.error else ""}")
                val leafIssued = leafCertRes.value
                val leafCertDer = leafIssued.record.certificateDer

                // Revoke leaf & generate CRL
                val revokeRes =
                    ca.revoke(
                        X509RevocationRequest(
                            issuerKeyInfo = caKeyInfo,
                            serialNumberHex = leafIssued.serialNumberHex,
                            reason = CrlReason.KEY_COMPROMISE,
                        ),
                    )
                assertTrue(revokeRes.isOk, "Revocation failed for $alg")
                val crlRes =
                    ca.generateCrl(
                        X509CrlRequest(
                            issuer =
                                X509IssuerSpec(
                                    keyInfo = caKeyInfo,
                                    certificate = rootIssued.certificate,
                                ),
                            validity = 7.days,
                            thisUpdate = now,
                        ),
                    )
                assertTrue(crlRes.isOk, "CRL generation failed for $alg: ${if (crlRes.isErr) crlRes.error else ""}")
                val crlResult = crlRes.value

                // 1. Assert RFC 9881 / RFC 9909 OIDs and ABSENT AlgorithmIdentifier.parameters (no DERNull!)
                for (certDer in listOf(rootCertDer, leafCertDer)) {
                    val asn1Cert = BcAsn1Certificate.getInstance(certDer)
                    assertEquals(expectedOid, asn1Cert.signatureAlgorithm.algorithm.id)
                    assertNull(asn1Cert.signatureAlgorithm.parameters, "$alg cert signatureAlgorithm.parameters MUST be absent")
                    assertEquals(expectedOid, asn1Cert.tbsCertificate.signature.algorithm.id)
                    assertNull(asn1Cert.tbsCertificate.signature.parameters, "$alg tbsCertificate.signature.parameters MUST be absent")
                    assertEquals(expectedOid, asn1Cert.subjectPublicKeyInfo.algorithm.algorithm.id)
                    assertNull(asn1Cert.subjectPublicKeyInfo.algorithm.parameters, "$alg SPKI.algorithm.parameters MUST be absent")
                }
                val asn1Crl = BcAsn1CertificateList.getInstance(crlResult.der)
                assertEquals(expectedOid, asn1Crl.signatureAlgorithm.algorithm.id)
                assertNull(asn1Crl.signatureAlgorithm.parameters, "$alg CRL signatureAlgorithm.parameters MUST be absent")
                assertEquals(expectedOid, asn1Crl.tbsCertList.signature.algorithm.id)
                assertNull(asn1Crl.tbsCertList.signature.parameters, "$alg tbsCertList.signature.parameters MUST be absent")

                // 2. Verify with stock Bouncy Castle JCA CertificateFactory + X509Certificate / X509CRL
                val cf = CertificateFactory.getInstance("X.509", bc)
                val bcRoot = cf.generateCertificate(ByteArrayInputStream(rootCertDer)) as X509Certificate
                val bcLeaf = cf.generateCertificate(ByteArrayInputStream(leafCertDer)) as X509Certificate
                val bcCrl = cf.generateCRL(ByteArrayInputStream(crlResult.der)) as X509CRL
                bcRoot.verify(bcRoot.publicKey, bc)
                bcLeaf.verify(bcRoot.publicKey, bc)
                bcCrl.verify(bcRoot.publicKey, bc)
                assertNotNull(bcCrl.getRevokedCertificate(bcLeaf.serialNumber), "$alg CRL must contain revoked leaf serial")

                // 3. Verify JVM PKIX path validation through X509VerifyServiceJvmAdapter
                val verifyResult =
                    verifier.verifyCertificateChain(
                        X509VerificationRequest(
                            chainPEM = arrayOf(derToPem(leafCertDer)),
                            trustedCerts = arrayOf(derToPem(rootCertDer)),
                            verificationProfile = X509VerificationProfile.RFC_5280,
                            enabled = true,
                        ),
                    )
                assertFalse(verifyResult.error, "JVM PKIX path validation failed for $alg: ${verifyResult.message}")

                // Optional export for external OpenSSL 3.5+ cross-verification
                if (exportDir != null) {
                    val dirName = AlgorithmCatalog.resolve(alg.serialName)!!.id
                    val algDir = File(exportDir, dirName).apply { mkdirs() }
                    File(algDir, "ca.cert.der").writeBytes(rootCertDer)
                    File(algDir, "leaf.cert.der").writeBytes(leafCertDer)
                    File(algDir, "ca.crl.der").writeBytes(crlResult.der)
                    val msg = "VDX to OpenSSL 3.5+ Interop Message ($dirName)".encodeToByteArray()
                    val sig = provider.createRawSignature(leafKey.joseToManagedKeyInfo(KeyVisibility.PRIVATE), msg, requireX5Chain = false)
                    val leafSpki = DER.encodeToByteArray(leafKey.jose.publicJwk.toSubjectPublicKeyInfo(alg))
                    File(algDir, "leaf.pub.der").writeBytes(leafSpki)
                    File(algDir, "message.bin").writeBytes(msg)
                    File(algDir, "message.sig").writeBytes(sig)
                }
            }
        }

    // -------------------------------------------------------------------------
    // 5. OpenSSL 3.5.10 -> VDX/IDK Bidirectional Interoperability
    // -------------------------------------------------------------------------

    @Test
    fun openSsl35FixturesVerifyAndImportCleanlyInSoftwareProviderAndJvmPkix() =
        withProvider("openssl-35-interop") { _, provider ->
            val bc = ensureBc()
            DefaultCallbacks.setX509Default(X509VerifyServiceJvmAdapter())
            val verifier = X509VerifyServiceImpl()
            val message = readResourceBytes("pqc-interop/openssl-3.5/message.bin")
            val openSslVersion = readResourceText("pqc-interop/openssl-3.5/openssl-version.txt").trim()
            assertTrue(openSslVersion.startsWith("OpenSSL 3.5"), "Expected OpenSSL 3.5+ fixture, found: $openSslVersion")

            val fixtures =
                listOf(
                    "ML-DSA-44" to SignatureAlgorithm.ML_DSA_44,
                    "ML-DSA-65" to SignatureAlgorithm.ML_DSA_65,
                    "ML-DSA-87" to SignatureAlgorithm.ML_DSA_87,
                    "SLH-DSA-SHA2-128f" to SignatureAlgorithm.SLH_DSA_SHA2_128F,
                    "SLH-DSA-SHAKE-128f" to SignatureAlgorithm.SLH_DSA_SHAKE_128F,
                    "SLH-DSA-SHA2-256f" to SignatureAlgorithm.SLH_DSA_SHA2_256F,
                )

            for ((dirName, sigAlg) in fixtures) {
                val base = "pqc-interop/openssl-3.5/$dirName"
                val caCertDer = readResourceBytes("$base/ca.cert.der")
                val leafCertDer = readResourceBytes("$base/leaf.cert.der")
                val crlDer = readResourceBytes("$base/ca.crl.der")
                val leafPubDer = readResourceBytes("$base/leaf.pub.der")
                val leafKeyDer = readResourceBytes("$base/leaf.key.der")
                val sigBytes = readResourceBytes("$base/message.sig")

                // 1. Decode OpenSSL SPKI -> our AKP JWK & verify OpenSSL raw signature via SoftwareKmsProvider
                val spki = DER.decodeFromByteArray<SubjectPublicKeyInfo>(leafPubDer)
                assertEquals(sigAlg, spki.pqcSignatureAlgorithm(), "SPKI OID decode mismatch for OpenSSL $dirName")
                val leafJwk = spki.toJwk()
                assertEquals(JwaKeyType.AKP, leafJwk.kty)
                val pubInfo = KeyInfo(key = leafJwk, signatureAlgorithm = sigAlg, keyVisibility = KeyVisibility.PUBLIC)
                assertTrue(
                    provider.isValidRawSignature(pubInfo, message, sigBytes),
                    "SoftwareKmsProvider failed to verify OpenSSL 3.5.10 signature for $dirName",
                )
                val tampered = message.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
                assertFalse(
                    provider.isValidRawSignature(pubInfo, tampered, sigBytes),
                    "Tampered OpenSSL message must fail verification for $dirName",
                )

                // 2. Verify OpenSSL 3.5.10 CA -> Leaf X.509 chain via our JVM PKIX path validator
                val pkixResult =
                    verifier.verifyCertificateChain(
                        X509VerificationRequest(
                            chainPEM = arrayOf(derToPem(leafCertDer)),
                            trustedCerts = arrayOf(derToPem(caCertDer)),
                            verificationProfile = X509VerificationProfile.RFC_5280,
                            enabled = true,
                        ),
                    )
                assertFalse(pkixResult.error, "JVM PKIX path validation failed on OpenSSL 3.5.10 $dirName chain: ${pkixResult.message}")

                // 3. Verify OpenSSL 3.5.10 CRL signature with stock BC and assert leaf serial is revoked
                val cf = CertificateFactory.getInstance("X.509", bc)
                val bcCa = cf.generateCertificate(ByteArrayInputStream(caCertDer)) as X509Certificate
                val bcLeaf = cf.generateCertificate(ByteArrayInputStream(leafCertDer)) as X509Certificate
                val bcCrl = cf.generateCRL(ByteArrayInputStream(crlDer)) as X509CRL
                bcCa.verify(bcCa.publicKey, bc)
                bcLeaf.verify(bcCa.publicKey, bc)
                bcCrl.verify(bcCa.publicKey, bc)
                assertNotNull(bcCrl.getRevokedCertificate(bcLeaf.serialNumber), "OpenSSL 3.5.10 CRL missing revoked leaf for $dirName")

                // 4. Import OpenSSL 3.5.10 PKCS#8 private key into SoftwareKmsProvider, sign fresh payload, verify
                val importJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .apply { sigAlg.jose?.let { withAlg(it) } }
                        .withPub(leafJwk.pub!!)
                        .withPriv(leafKeyDer.encodeToBase64Url())
                        .build()
                val imported =
                    provider.storeKey(
                        keyInfo =
                            ResolvedKeyInfo(
                                key = importJwk,
                                signatureAlgorithm = sigAlg,
                                keyVisibility = KeyVisibility.PRIVATE,
                                keyType = KeyTypeMapping.AKP,
                            ),
                        providerId = provider.id,
                        alias = "openssl-import-$dirName",
                        certChain = null,
                    )
                val freshPayload = "Re-signed after OpenSSL PKCS#8 import ($dirName)".encodeToByteArray()
                val freshSig = provider.createRawSignature(imported, freshPayload, requireX5Chain = false)
                assertTrue(
                    provider.isValidRawSignature(pubInfo, freshPayload, freshSig),
                    "Signature from OpenSSL-imported key must verify under OpenSSL SPKI for $dirName",
                )
            }
        }

    private fun slhDsaMapping(paramSet: String): Pair<SLHDSAParameters, SignatureAlgorithm> =
        when (paramSet) {
            "SLH-DSA-SHA2-128s" -> SLHDSAParameters.sha2_128s to SignatureAlgorithm.SLH_DSA_SHA2_128S
            "SLH-DSA-SHA2-128f" -> SLHDSAParameters.sha2_128f to SignatureAlgorithm.SLH_DSA_SHA2_128F
            "SLH-DSA-SHA2-192s" -> SLHDSAParameters.sha2_192s to SignatureAlgorithm.SLH_DSA_SHA2_192S
            "SLH-DSA-SHA2-192f" -> SLHDSAParameters.sha2_192f to SignatureAlgorithm.SLH_DSA_SHA2_192F
            "SLH-DSA-SHA2-256s" -> SLHDSAParameters.sha2_256s to SignatureAlgorithm.SLH_DSA_SHA2_256S
            "SLH-DSA-SHA2-256f" -> SLHDSAParameters.sha2_256f to SignatureAlgorithm.SLH_DSA_SHA2_256F
            "SLH-DSA-SHAKE-128s" -> SLHDSAParameters.shake_128s to SignatureAlgorithm.SLH_DSA_SHAKE_128S
            "SLH-DSA-SHAKE-128f" -> SLHDSAParameters.shake_128f to SignatureAlgorithm.SLH_DSA_SHAKE_128F
            "SLH-DSA-SHAKE-192s" -> SLHDSAParameters.shake_192s to SignatureAlgorithm.SLH_DSA_SHAKE_192S
            "SLH-DSA-SHAKE-192f" -> SLHDSAParameters.shake_192f to SignatureAlgorithm.SLH_DSA_SHAKE_192F
            "SLH-DSA-SHAKE-256s" -> SLHDSAParameters.shake_256s to SignatureAlgorithm.SLH_DSA_SHAKE_256S
            "SLH-DSA-SHAKE-256f" -> SLHDSAParameters.shake_256f to SignatureAlgorithm.SLH_DSA_SHAKE_256F
            else -> error("Unexpected SLH-DSA parameter set: $paramSet")
        }
}
