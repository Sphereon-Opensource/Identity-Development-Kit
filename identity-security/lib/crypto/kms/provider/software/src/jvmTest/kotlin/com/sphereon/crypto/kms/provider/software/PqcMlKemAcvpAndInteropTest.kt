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
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.agility.AlgorithmPolicy
import com.sphereon.crypto.core.agility.AlgorithmPolicyDecision
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluationRequest
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluator
import com.sphereon.crypto.core.agility.AlgorithmPolicyRule
import com.sphereon.crypto.core.agility.AlgorithmPolicyService
import com.sphereon.crypto.core.agility.AlgorithmPolicyStatus
import com.sphereon.crypto.core.agility.AlgorithmPurposes
import com.sphereon.crypto.core.agility.CryptoAssetInspector
import com.sphereon.crypto.core.agility.LoggingAlgorithmPolicyAuditSink
import com.sphereon.crypto.core.agility.QuantumReadinessRuleset
import com.sphereon.crypto.core.agility.QuantumReadinessVerdict
import com.sphereon.crypto.core.agility.enforceDecision
import com.sphereon.crypto.core.generic.CryptoAlg
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.interop.mlKemAlgorithm
import com.sphereon.crypto.core.interop.toJwk
import com.sphereon.crypto.core.interop.toMlKemSubjectPublicKeyInfo
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.KmsProviderOperation
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.core.kms.command.GenerateKemKeyArgs
import com.sphereon.crypto.core.kms.command.KemDecapsulateArgs
import com.sphereon.crypto.core.kms.command.KemEncapsulateArgs
import com.sphereon.crypto.kms.command.GenerateKemKeyCommandImpl
import com.sphereon.crypto.kms.command.KemDecapsulateCommandImpl
import com.sphereon.crypto.kms.command.KemEncapsulateCommandImpl
import com.sphereon.crypto.kms.provider.software.testutil.SoftwareKmsTestContext
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo as BcAsn1Spki
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.io.File
import java.security.SecureRandom
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Phase C verification suite for FIPS 203 ML-KEM-512 / ML-KEM-768 / ML-KEM-1024:
 * - Official NIST ACVP FIPS 203 KeyGen, Encap, and Decap Known-Answer Tests.
 * - Software KMS provider capabilities, seed export (64-byte d||z), seed + expanded + PKCS#8 import,
 *   raw encapsulate/decapsulate round-trip, and FIPS 203 implicit rejection on tampered ciphertext.
 * - RFC 9935 SPKI (absent parameters) <-> AKP JWK and IANA HPKE KEM IDs (0x0040/0x0041/0x0042),
 *   with no invented JWE/COSE algorithm identifiers.
 * - Policy enforcement (forbidden ML-KEM-512 refused) and quantum-readiness verdict (READY).
 * - Bidirectional OpenSSL 3.5.10 interoperability.
 */
class PqcMlKemAcvpAndInteropTest {
    private val json = Json { ignoreUnknownKeys = true }

    private fun readResourceBytes(path: String): ByteArray =
        requireNotNull(this::class.java.classLoader.getResourceAsStream(path)) {
            "Missing test resource: $path"
        }.use { it.readBytes() }

    private fun readResourceText(path: String): String = readResourceBytes(path).decodeToString()

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    private class FixedSeedRandom(private val seed: ByteArray) : SecureRandom() {
        private var offset = 0

        override fun nextBytes(bytes: ByteArray) {
            require(offset + bytes.size <= seed.size)
            seed.copyInto(bytes, 0, offset, offset + bytes.size)
            offset += bytes.size
        }
    }

    private fun withProvider(
        name: String,
        block: suspend (SoftwareKmsTestContext, SoftwareKmsProvider) -> Unit,
    ) = runBlocking {
        val ctx = SoftwareKmsTestContext("mlkem-$name-${UUID.randomUUID()}", this@PqcMlKemAcvpAndInteropTest)
        try {
            val provider =
                ctx.softwareKmsProviderFactory.create(
                    SoftwareKmsProviderConfig(
                        id = "mlkem-software-${UUID.randomUUID()}",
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

    private fun bcParams(paramSet: String): Pair<MLKEMParameters, KemAlgorithm> =
        when (paramSet) {
            "ML-KEM-512" -> MLKEMParameters.ml_kem_512 to KemAlgorithm.ML_KEM_512
            "ML-KEM-768" -> MLKEMParameters.ml_kem_768 to KemAlgorithm.ML_KEM_768
            "ML-KEM-1024" -> MLKEMParameters.ml_kem_1024 to KemAlgorithm.ML_KEM_1024
            else -> error("Unexpected ML-KEM parameter set: $paramSet")
        }

    @Test
    fun nistAcvpFips203MlKemKeyGenEncapAndDecapMatchVectors() =
        withProvider("acvp-mlkem") { _, provider ->
            // 1. KeyGen KATs (ML-KEM-512, ML-KEM-768, ML-KEM-1024)
            val kgRoot = json.parseToJsonElement(readResourceText("pqc-acvp/ml-kem-keygen-fips203.json")).jsonObject
            val kgTests = kgRoot["tests"]!!.jsonArray
            assertEquals(3, kgTests.size)

            for (entry in kgTests) {
                val obj = entry.jsonObject
                val paramSet = obj["parameterSet"]!!.jsonPrimitive.content
                val d = hexToBytes(obj["d"]!!.jsonPrimitive.content)
                val z = hexToBytes(obj["z"]!!.jsonPrimitive.content)
                val expectedEk = hexToBytes(obj["ek"]!!.jsonPrimitive.content)
                val expectedDk = hexToBytes(obj["dk"]!!.jsonPrimitive.content)
                val (bcParams, kemAlg) = bcParams(paramSet)

                val gen = MLKEMKeyPairGenerator()
                gen.init(MLKEMKeyGenerationParameters(FixedSeedRandom(d + z), bcParams))
                val pair = gen.generateKeyPair()
                val ek = (pair.public as MLKEMPublicKeyParameters).encoded
                val dk = (pair.private as MLKEMPrivateKeyParameters).encoded
                assertContentEquals(expectedEk, ek, "ACVP ML-KEM KeyGen ek mismatch for $paramSet")
                assertContentEquals(expectedDk, dk, "ACVP ML-KEM KeyGen dk mismatch for $paramSet")

                // Import 64-byte (d||z) seed and expanded dk into SoftwareKmsProvider -> both normalize & match ek
                val seedJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withUse("enc")
                        .withPub(expectedEk.encodeToBase64Url())
                        .withPriv((d + z).encodeToBase64Url())
                        .build()
                val storedSeed =
                    provider.storeKey(
                        ResolvedKeyInfo(key = seedJwk, keyVisibility = KeyVisibility.PRIVATE, keyType = KeyTypeMapping.AKP),
                        providerId = provider.id,
                        alias = "acvp-kem-seed-$paramSet",
                        certChain = null,
                    )
                val storedSeedJwk = storedSeed.key as Jwk
                assertEquals(expectedEk.encodeToBase64Url(), storedSeedJwk.pub)
                assertEquals(64, storedSeedJwk.priv!!.decodeFrom(Encoding.BASE64URL).size)

                val expandedJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withUse("enc")
                        .withPub(expectedEk.encodeToBase64Url())
                        .withPriv(expectedDk.encodeToBase64Url())
                        .build()
                val storedExpanded =
                    provider.storeKey(
                        ResolvedKeyInfo(key = expandedJwk, keyVisibility = KeyVisibility.PRIVATE, keyType = KeyTypeMapping.AKP),
                        providerId = provider.id,
                        alias = "acvp-kem-expanded-$paramSet",
                        certChain = null,
                    )
                val encRes = provider.encapsulate(KeyInfo(key = storedSeedJwk.toPublicKey()), kemAlg)
                assertContentEquals(encRes.sharedSecret, provider.decapsulate(storedSeed, encRes.ciphertext, kemAlg))
                assertContentEquals(encRes.sharedSecret, provider.decapsulate(storedExpanded, encRes.ciphertext, kemAlg))
            }

            // 2. Deterministic Encapsulation + Decapsulation KATs
            val edRoot = json.parseToJsonElement(readResourceText("pqc-acvp/ml-kem-encapdecap-fips203.json")).jsonObject
            val encapTests = edRoot["encapsulation"]!!.jsonArray
            val decapTests = edRoot["decapsulation"]!!.jsonArray
            assertEquals(3, encapTests.size)
            assertEquals(3, decapTests.size)

            for (entry in encapTests) {
                val obj = entry.jsonObject
                val paramSet = obj["parameterSet"]!!.jsonPrimitive.content
                val ek = hexToBytes(obj["ek"]!!.jsonPrimitive.content)
                val m = hexToBytes(obj["m"]!!.jsonPrimitive.content)
                val expectedC = hexToBytes(obj["c"]!!.jsonPrimitive.content)
                val expectedK = hexToBytes(obj["k"]!!.jsonPrimitive.content)
                val (bcParams, _) = bcParams(paramSet)

                val secEnc = MLKEMGenerator.internalGenerateEncapsulated(MLKEMPublicKeyParameters(bcParams, ek), m)
                assertContentEquals(expectedC, secEnc.encapsulation, "ACVP ML-KEM Encap ciphertext mismatch for $paramSet")
                assertContentEquals(expectedK, secEnc.secret, "ACVP ML-KEM Encap shared secret mismatch for $paramSet")
            }

            for (entry in decapTests) {
                val obj = entry.jsonObject
                val paramSet = obj["parameterSet"]!!.jsonPrimitive.content
                val dk = hexToBytes(obj["dk"]!!.jsonPrimitive.content)
                val c = hexToBytes(obj["c"]!!.jsonPrimitive.content)
                val expectedK = hexToBytes(obj["k"]!!.jsonPrimitive.content)
                val (_, kemAlg) = bcParams(paramSet)

                val privJwk =
                    Jwk.Builder()
                        .withGenerateKid(false)
                        .withKty(JwaKeyType.AKP)
                        .withUse("enc")
                        .withPriv(dk.encodeToBase64Url())
                        .build()
                val recovered = provider.decapsulate(KeyInfo(key = privJwk, keyVisibility = KeyVisibility.PRIVATE), c, kemAlg)
                assertContentEquals(expectedK, recovered, "ACVP ML-KEM Decap shared secret mismatch for $paramSet")
            }
        }

    @Test
    fun capabilitiesRoundTripImplicitRejectionPolicyAndInventoryWork() =
        withProvider("mlkem-lifecycle") { ctx, provider ->
            val caps = provider.getCapabilities()
            assertTrue(caps.supportsOperation(KmsProviderOperation.KEM_ENCAPSULATE))
            assertTrue(caps.supportsOperation(KmsProviderOperation.KEM_DECAPSULATE))
            assertTrue(CryptoAlg.ML_KEM in caps.supportedCryptoAlgorithms)
            assertEquals(KemAlgorithm.entries.toSet(), caps.supportedKemAlgorithms.toSet())

            // Verify IANA HPKE KEM IDs and no invented JWE/COSE alg identifiers
            assertEquals(0x0040, KemAlgorithm.ML_KEM_512.hpkeKemId)
            assertEquals(0x0041, KemAlgorithm.ML_KEM_768.hpkeKemId)
            assertEquals(0x0042, KemAlgorithm.ML_KEM_1024.hpkeKemId)
            assertEquals(0x0050, KemAlgorithm.MLKEM768_P256.hpkeKemId)
            assertEquals(0x0051, KemAlgorithm.MLKEM1024_P384.hpkeKemId)
            assertEquals(0x647A, KemAlgorithm.MLKEM768_X25519.hpkeKemId)
            for (alg in KemAlgorithm.entries) {
                val desc = requireNotNull(alg.descriptor)
                assertNull(desc.joseIdentifier, "No JWE alg should be invented for ${alg.identifier}")
                assertNull(desc.coseIdentifier, "No COSE alg should be invented for ${alg.identifier}")
                assertEquals(QuantumReadinessVerdict.READY, QuantumReadinessRuleset.CURRENT.evaluate(desc).verdict)
            }

            // Generate, encapsulate, decapsulate (inline & persisted alias lookup), SPKI round-trip, & inventory verdict
            for (alg in KemAlgorithm.entries) {
                val kp = provider.generateKemKey(alg, alias = "kem-key-${alg.name}")
                val pubJwk = kp.jose.publicJwk
                val privJwk = requireNotNull(kp.jose.privateJwk)
                assertEquals(JwaKeyType.AKP, pubJwk.kty)
                assertNull(pubJwk.alg, "ML-KEM JWK must not invent an unregistered JOSE alg")
                assertEquals(alg.publicKeyBytes, pubJwk.pub!!.decodeFrom(Encoding.BASE64URL).size)
                assertEquals(alg.seedBytes, privJwk.priv!!.decodeFrom(Encoding.BASE64URL).size, "KEM private export must be ${alg.seedBytes}-byte seed")

                // Inventory inspection classifies KEM AKP key as READY
                val inspectedDesc = CryptoAssetInspector.resolveDescriptorFromJwk(pubJwk)
                assertNotNull(inspectedDesc, "Inventory must resolve descriptor for ${alg.identifier}")
                assertEquals(alg.identifier, inspectedDesc.id)
                assertEquals(QuantumReadinessVerdict.READY, QuantumReadinessRuleset.CURRENT.evaluate(inspectedDesc).verdict)

                // RFC 9935 SPKI round-trip with absent AlgorithmIdentifier.parameters (pure ML-KEMs)
                if (alg.x509Oid != null) {
                    val spkiDer = DER.encodeToByteArray(pubJwk.toMlKemSubjectPublicKeyInfo(alg))
                    val bcSpki = BcAsn1Spki.getInstance(spkiDer)
                    assertEquals(alg.x509Oid, bcSpki.algorithm.algorithm.id)
                    assertNull(bcSpki.algorithm.parameters, "RFC 9935 SPKI parameters MUST be absent for ${alg.identifier}")
                    val decodedSpki = DER.decodeFromByteArray<SubjectPublicKeyInfo>(spkiDer)
                    assertEquals(alg, decodedSpki.mlKemAlgorithm())
                    assertEquals(pubJwk.pub, decodedSpki.toJwk().pub)
                }

                // Encapsulate + Decapsulate via persisted alias
                val enc = provider.encapsulate(KeyInfo<Jwk>(alias = kp.alias, providerId = provider.id), alg)
                assertEquals(alg.ciphertextBytes, enc.ciphertext.size)
                assertEquals(32, enc.sharedSecret.size)
                assertFalse(enc.toString().contains(enc.sharedSecret.encodeToBase64Url()), "toString must redact sharedSecret")
                val dec = provider.decapsulate(KeyInfo<Jwk>(alias = kp.alias, providerId = provider.id), enc.ciphertext, alg)
                assertContentEquals(enc.sharedSecret, dec)

                // FIPS 203 implicit rejection: tampered ciphertext yields a different 32-byte secret
                val tamperedCt = enc.ciphertext.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
                val rejectedSecret = provider.decapsulate(KeyInfo<Jwk>(alias = kp.alias, providerId = provider.id), tamperedCt, alg)
                assertEquals(32, rejectedSecret.size)
                assertFalse(enc.sharedSecret.contentEquals(rejectedSecret))
            }

            // Policy enforcement: forbidding ML-KEM-512 refuses generate/encapsulate/decapsulate while ML-KEM-768 succeeds
            val kms = ctx.session.graph.asKeyManagerServiceGraph().keyManagerService
            kms.registerProvider(provider, makeDefaultKms = true)
            val tenantId = ctx.session.sessionExecution.sessionContext.context.tenant.tenantId
            val tenantPolicy =
                AlgorithmPolicy(
                    tenantId = tenantId,
                    rules =
                        listOf(
                            AlgorithmPolicyRule(
                                purpose = AlgorithmPurposes.KEY_GENERATION,
                                algorithmId = "ML-KEM-512",
                                status = AlgorithmPolicyStatus.FORBIDDEN,
                                reason = "Require ML-KEM-768 or higher",
                            ),
                            AlgorithmPolicyRule(
                                purpose = AlgorithmPurposes.KEY_AGREEMENT,
                                algorithmId = "ML-KEM-512",
                                status = AlgorithmPolicyStatus.FORBIDDEN,
                                reason = "Require ML-KEM-768 or higher",
                            ),
                        ),
                )
            val policy =
                object : AlgorithmPolicyService {
                    private val auditSink = LoggingAlgorithmPolicyAuditSink()

                    override suspend fun getPolicy(tenantId: String): IdkResult<AlgorithmPolicy, IdkError> = Ok(tenantPolicy)

                    override suspend fun evaluate(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError> =
                        Ok(AlgorithmPolicyEvaluator.evaluate(tenantPolicy, request))

                    override suspend fun enforce(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError> =
                        enforceDecision(request, AlgorithmPolicyEvaluator.evaluate(tenantPolicy, request), auditSink)
                }
            val genCmd = GenerateKemKeyCommandImpl(ctx.session.sessionExecution, kms, policy)
            val encCmd = KemEncapsulateCommandImpl(ctx.session.sessionExecution, kms, policy)
            val decCmd = KemDecapsulateCommandImpl(ctx.session.sessionExecution, kms, policy)

            assertTrue(genCmd.execute(GenerateKemKeyArgs(algorithm = KemAlgorithm.ML_KEM_512, providerId = provider.id)).isErr)
            val gen768 = genCmd.execute(GenerateKemKeyArgs(algorithm = KemAlgorithm.ML_KEM_768, providerId = provider.id, alias = "pol-768"))
            assertTrue(gen768.isOk)
            val enc768 =
                encCmd.execute(
                    KemEncapsulateArgs(
                        publicKeyInfo = KeyInfo<Jwk>(alias = "pol-768", providerId = provider.id),
                        algorithm = KemAlgorithm.ML_KEM_768,
                        providerId = provider.id,
                    ),
                )
            assertTrue(enc768.isOk)
            val dec768 =
                decCmd.execute(
                    KemDecapsulateArgs(
                        privateKeyInfo = KeyInfo<Jwk>(alias = "pol-768", providerId = provider.id),
                        ciphertext = enc768.value.ciphertext,
                        algorithm = KemAlgorithm.ML_KEM_768,
                        providerId = provider.id,
                    ),
                )
            assertTrue(dec768.isOk)
            assertContentEquals(enc768.value.sharedSecret, dec768.value.sharedSecret)
            assertTrue(
                encCmd.execute(
                    KemEncapsulateArgs(
                        publicKeyInfo = KeyInfo<Jwk>(alias = "pol-768", providerId = provider.id),
                        algorithm = KemAlgorithm.ML_KEM_512,
                        providerId = provider.id,
                    ),
                ).isErr,
            )
        }

    @Test
    fun openSsl35MlKemFixturesDecapsulateAndCrossEncapsulateCleanly() =
        withProvider("openssl-35-kem") { _, provider ->
            val version = readResourceText("pqc-interop/openssl-3.5-kem/openssl-version.txt").trim()
            assertTrue(version.startsWith("OpenSSL 3.5"), "Expected OpenSSL 3.5+, got $version")
            val exportDir =
                (System.getenv("VDX_PQC_KEM_INTEROP_EXPORT_DIR") ?: System.getProperty("pqc.kem.interop.exportDir"))
                    ?.takeIf { it.isNotBlank() }
                    ?.let { File(it) }

            for (alg in KemAlgorithm.entries.filter { !it.isHybrid }) {
                val base = "pqc-interop/openssl-3.5-kem/${alg.identifier}"
                val pubDer = readResourceBytes("$base/pub.der")
                val keyDer = readResourceBytes("$base/key.der")
                val ct = readResourceBytes("$base/ciphertext.bin")
                val expectedSecret = readResourceBytes("$base/secret.bin")

                // 1. Decode OpenSSL RFC 9935 SPKI -> AKP JWK
                val spki = DER.decodeFromByteArray<SubjectPublicKeyInfo>(pubDer)
                assertEquals(alg, spki.mlKemAlgorithm())
                val pubJwk = spki.toJwk()
                assertEquals(JwaKeyType.AKP, pubJwk.kty)
                assertEquals(alg.publicKeyBytes, pubJwk.pub!!.decodeFrom(Encoding.BASE64URL).size)

                // 2. Import OpenSSL PKCS#8 private key into SoftwareKmsProvider and decapsulate OpenSSL's ciphertext
                val importJwk =
                    Jwk.Builder()
                        .withKty(JwaKeyType.AKP)
                        .withUse("enc")
                        .withPub(pubJwk.pub!!)
                        .withPriv(keyDer.encodeToBase64Url())
                        .build()
                val imported =
                    provider.storeKey(
                        ResolvedKeyInfo(key = importJwk, keyVisibility = KeyVisibility.PRIVATE, keyType = KeyTypeMapping.AKP),
                        providerId = provider.id,
                        alias = "openssl-kem-${alg.identifier}",
                        certChain = null,
                    )
                val decapped = provider.decapsulate(imported, ct, alg)
                assertContentEquals(expectedSecret, decapped, "Decapsulation of OpenSSL 3.5.10 ${alg.identifier} ciphertext failed")

                // 3. Encapsulate using our SoftwareKmsProvider to OpenSSL's public key & export for OpenSSL decap verification
                val vdxEnc = provider.encapsulate(KeyInfo(key = pubJwk), alg)
                assertContentEquals(vdxEnc.sharedSecret, provider.decapsulate(imported, vdxEnc.ciphertext, alg))

                if (exportDir != null) {
                    val algDir = File(exportDir, alg.identifier).apply { mkdirs() }
                    File(algDir, "openssl-key.der").writeBytes(keyDer)
                    File(algDir, "vdx-ciphertext.bin").writeBytes(vdxEnc.ciphertext)
                    File(algDir, "vdx-secret.bin").writeBytes(vdxEnc.sharedSecret)
                }
            }
        }
}
