/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms.provider.aws

import aws.sdk.kotlin.runtime.auth.credentials.StaticCredentialsProvider
import aws.sdk.kotlin.services.kms.KmsClient
import aws.smithy.kotlin.runtime.net.url.Url
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.generic.CryptoAlg
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.KmsProviderOperation
import com.sphereon.crypto.core.kms.model.AccessKeyCredentialOpts
import com.sphereon.crypto.core.kms.model.AwsKmsClientConfig
import com.sphereon.crypto.core.kms.model.CredentialMode
import com.sphereon.crypto.core.kms.model.CredentialOpts
import com.sphereon.crypto.core.kms.model.KeyProviderConfig
import com.sphereon.crypto.core.kms.model.KeyProviderSettings
import com.sphereon.crypto.core.kms.model.KeyProviderType
import com.sphereon.crypto.kms.HpkeModeBase
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey
import org.bouncycastle.jcajce.interfaces.MLKEMPublicKey
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory
import java.net.InetSocketAddress
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AwsKmsPqcTest {
    private fun newSettings(): KeyProviderSettings =
        KeyProviderSettings(
            id = "aws-pqc-test",
            config =
                KeyProviderConfig(
                    type = KeyProviderType.AWS_KMS,
                    aws =
                        AwsKmsClientConfig(
                            region = "eu-west-1",
                            credentialOpts =
                                CredentialOpts(
                                    credentialMode = CredentialMode.ACCESS_KEY,
                                    accessKeyCredentialOpts =
                                        AccessKeyCredentialOpts(
                                            credentialsSecretId = "test-credentials",
                                            accessKeyId = "test-access-key",
                                            secretAccessKey = "test-secret-key",
                                        ),
                                ),
                        ),
                ),
        )

    private fun newProvider(): AwsKmsCryptoProvider = AwsKmsCryptoProvider(newSettings())

    @Test
    fun awsAdvertisesMlDsaAndMlKemAndDoesNotAdvertiseSlhDsaOrHybridKem() {
        val provider = newProvider()
        try {
            val caps = provider.getCapabilities()
            val signAlgs = caps.getOperationCapability(KmsProviderOperation.SIGN)?.signatureAlgorithms?.toSet().orEmpty()
            val verifyAlgs = caps.getOperationCapability(KmsProviderOperation.VERIFY)?.signatureAlgorithms?.toSet().orEmpty()
            val encapAlgs = caps.getOperationCapability(KmsProviderOperation.KEM_ENCAPSULATE)?.kemAlgorithms?.toSet().orEmpty()
            val decapAlgs = caps.getOperationCapability(KmsProviderOperation.KEM_DECAPSULATE)?.kemAlgorithms?.toSet().orEmpty()
            val allAlgs = caps.signatureAlgorithms.toSet()
            val keyTypes = caps.supportedKeyTypes.toSet()
            val cryptoAlgs = caps.supportedCryptoAlgorithms.toSet()

            assertTrue(SignatureAlgorithm.ML_DSA_44 in signAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_65 in signAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_87 in signAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_44 in verifyAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_65 in verifyAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_87 in verifyAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_44 in allAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_65 in allAlgs)
            assertTrue(SignatureAlgorithm.ML_DSA_87 in allAlgs)
            assertTrue(KeyTypeMapping.AKP in keyTypes)
            assertTrue(CryptoAlg.ML_DSA in cryptoAlgs)
            assertTrue(CryptoAlg.ML_KEM in cryptoAlgs)

            // AWS KMS supports pure FIPS 203 ML-KEM-512/768/1024
            val expectedKem = setOf(KemAlgorithm.ML_KEM_512, KemAlgorithm.ML_KEM_768, KemAlgorithm.ML_KEM_1024)
            assertTrue(caps.supportsOperation(KmsProviderOperation.KEM_ENCAPSULATE))
            assertTrue(caps.supportsOperation(KmsProviderOperation.KEM_DECAPSULATE))
            assertEquals(expectedKem, encapAlgs)
            assertEquals(expectedKem, decapAlgs)
            assertEquals(expectedKem, caps.supportedKemAlgorithms.toSet())

            // AWS KMS does not support SLH-DSA or PQ/T hybrid KEMs directly
            assertFalse(signAlgs.any { it.cryptoAlgorithm == CryptoAlg.SLH_DSA })
            assertFalse(allAlgs.any { it.cryptoAlgorithm == CryptoAlg.SLH_DSA })
            assertFalse(CryptoAlg.SLH_DSA in cryptoAlgs)
            assertFalse(KemAlgorithm.MLKEM768_P256 in caps.supportedKemAlgorithms)
            assertFalse(KemAlgorithm.MLKEM768_X25519 in caps.supportedKemAlgorithms)
        } finally {
            provider.close()
        }
    }

    @Test
    fun createJwkFromPublicKeyDecodesRfc9881MlDsaAndRfc9935MlKemSpkiToAkpJwk() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
        val provider = newProvider()
        try {
            val dsaSpecs =
                listOf(
                    Triple(MLDSAParameterSpec.ml_dsa_44, SignatureAlgorithm.ML_DSA_44, JwaAlgorithm.ML_DSA_44),
                    Triple(MLDSAParameterSpec.ml_dsa_65, SignatureAlgorithm.ML_DSA_65, JwaAlgorithm.ML_DSA_65),
                    Triple(MLDSAParameterSpec.ml_dsa_87, SignatureAlgorithm.ML_DSA_87, JwaAlgorithm.ML_DSA_87),
                )
            for ((spec, sigAlg, jwaAlg) in dsaSpecs) {
                val kpg = KeyPairGenerator.getInstance("ML-DSA", BouncyCastleProvider.PROVIDER_NAME)
                kpg.initialize(spec, SecureRandom())
                val pub = kpg.generateKeyPair().public as MLDSAPublicKey
                val spkiDer = pub.encoded
                val jwk = provider.createJwkFromPublicKey(spkiDer, keyId = "aws-key-${spec.name}", signatureAlgorithm = sigAlg)
                assertEquals(JwaKeyType.AKP, jwk.kty)
                assertEquals(jwaAlg, jwk.alg)
                assertEquals("aws-key-${spec.name}", jwk.kid)
                assertNotNull(jwk.pub)
                assertContentEquals(pub.publicData, jwk.pub!!.decodeFrom(Encoding.BASE64URL))
            }

            val kemSpecs =
                listOf(
                    MLKEMParameterSpec.ml_kem_512 to KemAlgorithm.ML_KEM_512,
                    MLKEMParameterSpec.ml_kem_768 to KemAlgorithm.ML_KEM_768,
                    MLKEMParameterSpec.ml_kem_1024 to KemAlgorithm.ML_KEM_1024,
                )
            for ((spec, kemAlg) in kemSpecs) {
                val kpg = KeyPairGenerator.getInstance("ML-KEM", BouncyCastleProvider.PROVIDER_NAME)
                kpg.initialize(spec, SecureRandom())
                val pub = kpg.generateKeyPair().public as MLKEMPublicKey
                val jwk = provider.createJwkFromPublicKey(pub.encoded, keyId = "aws-kem-${spec.name}")
                assertEquals(JwaKeyType.AKP, jwk.kty)
                assertEquals("enc", jwk.use)
                assertNull(jwk.alg, "ML-KEM AKP JWK must not invent an unregistered JOSE alg")
                assertEquals("aws-kem-${spec.name}", jwk.kid)
                assertNotNull(jwk.pub)
                assertEquals(kemAlg.publicKeyBytes, jwk.pub!!.decodeFrom(Encoding.BASE64URL).size)
                assertContentEquals(pub.publicData, jwk.pub!!.decodeFrom(Encoding.BASE64URL))
            }
        } finally {
            provider.close()
        }
    }

    @Test
    fun awsMlKemCreateEncapsulateDecapsulateAndHpkeRoundTripOverRealAwsSdkHttpWire() =
        runBlocking {
            data class StoredKem(
                val keyId: String,
                val arn: String,
                val keySpec: String,
                val pub: MLKEMPublicKeyParameters,
                val priv: MLKEMPrivateKeyParameters,
                val spkiDer: ByteArray,
            )

            val keysById = ConcurrentHashMap<String, StoredKem>()
            val aliasesToKeyId = ConcurrentHashMap<String, String>()
            val operations = CopyOnWriteArrayList<String>()
            val random = SecureRandom()

            fun resolveStored(keyRef: String): StoredKem {
                val direct = keysById[keyRef]
                if (direct != null) return direct
                val byAlias = aliasesToKeyId[keyRef]?.let { keysById[it] }
                if (byAlias != null) return byAlias
                val byArn = keysById.values.firstOrNull { it.arn == keyRef }
                return requireNotNull(byArn) { "Unknown KMS key reference: $keyRef" }
            }

            val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
            server.createContext("/") { exchange ->
                try {
                    val operation = exchange.requestHeaders.getFirst("X-Amz-Target")?.substringAfterLast('.') ?: error("Missing X-Amz-Target")
                    operations += operation
                    val input = Json.parseToJsonElement(exchange.requestBody.use { it.readBytes().toString(Charsets.UTF_8) }).jsonObject
                    val response =
                        when (operation) {
                            "CreateKey" -> {
                                val usage = input["KeyUsage"]!!.jsonPrimitive.content
                                val spec = input["KeySpec"]!!.jsonPrimitive.content
                                check(usage == "ENCAPSULATE_DECAPSULATE") { "Expected ENCAPSULATE_DECAPSULATE, got $usage" }
                                val bcParams =
                                    when (spec) {
                                        "ML_KEM_512" -> MLKEMParameters.ml_kem_512
                                        "ML_KEM_768" -> MLKEMParameters.ml_kem_768
                                        "ML_KEM_1024" -> MLKEMParameters.ml_kem_1024
                                        else -> error("Unexpected KeySpec: $spec")
                                    }
                                val gen = MLKEMKeyPairGenerator()
                                gen.init(MLKEMKeyGenerationParameters(random, bcParams))
                                val pair = gen.generateKeyPair()
                                val pub = pair.public as MLKEMPublicKeyParameters
                                val priv = pair.private as MLKEMPrivateKeyParameters
                                val spkiDer = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pub).encoded
                                val kid = UUID.randomUUID().toString()
                                val arn = "arn:aws:kms:eu-west-1:123456789012:key/$kid"
                                keysById[kid] = StoredKem(kid, arn, spec, pub, priv, spkiDer)
                                buildJsonObject {
                                    put(
                                        "KeyMetadata",
                                        buildJsonObject {
                                            put("KeyId", kid)
                                            put("Arn", arn)
                                            put("KeySpec", spec)
                                            put("KeyUsage", usage)
                                            put("KeyState", "Enabled")
                                            put("Enabled", true)
                                        },
                                    )
                                }
                            }
                            "CreateAlias" -> {
                                val aliasName = input["AliasName"]!!.jsonPrimitive.content
                                val targetKeyId = input["TargetKeyId"]!!.jsonPrimitive.content
                                aliasesToKeyId[aliasName] = targetKeyId
                                buildJsonObject {}
                            }
                            "GetPublicKey" -> {
                                val stored = resolveStored(input["KeyId"]!!.jsonPrimitive.content)
                                buildJsonObject {
                                    put("KeyId", stored.arn)
                                    put("KeySpec", stored.keySpec)
                                    put("KeyUsage", "ENCAPSULATE_DECAPSULATE")
                                    put("PublicKey", Base64.getEncoder().encodeToString(stored.spkiDer))
                                }
                            }
                            "Encapsulate" -> {
                                val stored = resolveStored(input["KeyId"]!!.jsonPrimitive.content)
                                val encAlg = input["EncapsulationAlgorithm"]!!.jsonPrimitive.content
                                check(encAlg == "ML_KEM") { "Expected EncapsulationAlgorithm=ML_KEM, got $encAlg" }
                                val res = MLKEMGenerator(random).generateEncapsulated(stored.pub)
                                buildJsonObject {
                                    put("KeyId", stored.arn)
                                    put("EncapsulationAlgorithm", encAlg)
                                    put("SharedSecretCiphertextBlob", Base64.getEncoder().encodeToString(res.encapsulation))
                                    put("SharedSecret", Base64.getEncoder().encodeToString(res.secret))
                                }
                            }
                            "Decapsulate" -> {
                                val stored = resolveStored(input["KeyId"]!!.jsonPrimitive.content)
                                val encAlg = input["EncapsulationAlgorithm"]!!.jsonPrimitive.content
                                check(encAlg == "ML_KEM") { "Expected EncapsulationAlgorithm=ML_KEM, got $encAlg" }
                                val ct = Base64.getDecoder().decode(input["SharedSecretCiphertextBlob"]!!.jsonPrimitive.content)
                                val ss = MLKEMExtractor(stored.priv).extractSecret(ct)
                                buildJsonObject {
                                    put("KeyId", stored.arn)
                                    put("EncapsulationAlgorithm", encAlg)
                                    put("SharedSecret", Base64.getEncoder().encodeToString(ss))
                                }
                            }
                            else -> error("Unexpected KMS operation: $operation")
                        }
                    val body = response.toString().encodeToByteArray()
                    exchange.responseHeaders.add("Content-Type", "application/x-amz-json-1.1")
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                } catch (t: Throwable) {
                    val err = """{"__type":"KMSInternalException","message":"${t.message}"}""".encodeToByteArray()
                    exchange.responseHeaders.add("Content-Type", "application/x-amz-json-1.1")
                    exchange.sendResponseHeaders(500, err.size.toLong())
                    exchange.responseBody.use { it.write(err) }
                } finally {
                    exchange.close()
                }
            }
            server.start()
            val client =
                KmsClient {
                    region = "eu-west-1"
                    credentialsProvider = StaticCredentialsProvider { accessKeyId = "test"; secretAccessKey = "test" }
                    endpointUrl = Url.parse("http://127.0.0.1:${server.address.port}")
                }
            val provider = AwsKmsCryptoProvider(newSettings(), client)
            try {
                for (alg in listOf(KemAlgorithm.ML_KEM_512, KemAlgorithm.ML_KEM_768, KemAlgorithm.ML_KEM_1024)) {
                    val alias = "aws-kem-${alg.name.lowercase()}"
                    val generated = provider.generateKemKey(alg, alias = alias)
                    assertEquals(JwaKeyType.AKP, generated.jose.publicJwk.kty)
                    assertEquals("enc", generated.jose.publicJwk.use)
                    assertNull(generated.jose.privateJwk, "AWS KMS must never expose private keys")
                    assertEquals(alg.publicKeyBytes, generated.jose.publicJwk.pub!!.decodeFrom(Encoding.BASE64URL).size)

                    val keyInfo = KeyInfo<Jwk>(alias = alias, kid = generated.kid, providerId = provider.id)
                    val encap = provider.encapsulate(keyInfo, alg)
                    assertEquals(alg.ciphertextBytes, encap.ciphertext.size)
                    assertEquals(32, encap.sharedSecret.size)

                    val decap = provider.decapsulate(keyInfo, encap.ciphertext, alg)
                    assertContentEquals(encap.sharedSecret, decap, "AWS KMS decapsulated secret mismatch for $alg")
                }

                // End-to-end RFC 9180 HPKE Mode Base backed by AWS KMS ML-KEM-768
                val hpkeKey = provider.generateKemKey(KemAlgorithm.ML_KEM_768, alias = "aws-hpke-768")
                val hpkeKeyInfo = KeyInfo<Jwk>(alias = "aws-hpke-768", kid = hpkeKey.kid, providerId = provider.id)
                val suite = HpkeCipherSuite.ML_KEM_768_HKDF_SHA256_AES_256_GCM
                val sealed =
                    HpkeModeBase.sealBase(
                        provider = provider,
                        recipientKeyInfo = hpkeKeyInfo,
                        suite = suite,
                        info = "aws-kms-hpke".encodeToByteArray(),
                        aad = "header".encodeToByteArray(),
                        plaintext = "AWS KMS HSM-backed PQC HPKE payload".encodeToByteArray(),
                    )
                val opened =
                    HpkeModeBase.openBase(
                        provider = provider,
                        recipientKeyInfo = hpkeKeyInfo,
                        encapsulatedKey = sealed.encapsulatedKey,
                        suite = suite,
                        info = "aws-kms-hpke".encodeToByteArray(),
                        aad = "header".encodeToByteArray(),
                        ciphertext = sealed.ciphertext,
                    )
                assertContentEquals("AWS KMS HSM-backed PQC HPKE payload".encodeToByteArray(), opened)

                // Hybrid KEMs are not supported natively by AWS KMS
                assertFailsWith<UnsupportedOperationException> {
                    provider.generateKemKey(KemAlgorithm.MLKEM768_P256, alias = "unsupported-hybrid")
                }
                assertTrue(operations.containsAll(listOf("CreateKey", "CreateAlias", "GetPublicKey", "Encapsulate", "Decapsulate")))
            } finally {
                provider.close()
                server.stop(0)
            }
        }
}
