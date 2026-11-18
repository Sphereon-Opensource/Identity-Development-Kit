/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.toDerEcdsaPublicKeyBytes
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.trust.eudi.wrp.WrpEvaluationStatus
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpSigningKeyReference
import com.sphereon.trust.eudi.wrp.WrpVerificationContext
import com.sphereon.trust.eudi.wrp.impl.der.Der
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Signs through the real session graph with a software KMS and verifies the result. */
class KmsWrpRegistrationCertificateSignerTest {
    private val context = WrpTestContext(this)

    @AfterTest
    fun tearDown() = context.destroy()

    private suspend fun kmsKeyWithChain(alias: String): List<Certificate> {
        context.registerSoftwareKms()
        context.kms.generateKey(alias = alias, alg = SignatureAlgorithm.ECDSA_SHA256, keyVisibility = KeyVisibility.PRIVATE)
        val managed = context.kms.getKeyResult(KeyInfo<KeyType>(alias = alias)).getOrThrow().key!!
        val spki = toDerEcdsaPublicKeyBytes(CoseJoseKeyMappingService.toJoseJwk(managed.key))
        val caKey = TestPki.newKey()
        val ca = TestPki.ca(caKey, "Test WRPRC Provider CA")
        val leaf =
            TestPki.certificate(
                subjectName = TestPki.cn("KMS WRPRC Provider"),
                issuerName = TestPki.cn("Test WRPRC Provider CA"),
                subjectSpki = spki,
                signer = caKey,
                extensions = listOf(X509CertificateExtensionSpec(WrpOids.EXT_KEY_USAGE, true, Der.namedBits(0))),
            )
        return listOf(leaf, ca)
    }

    @Test
    fun graphExposesEveryService() {
        val graph = context.wrp
        assertTrue(graph.wrpAccessCertificateParser is DefaultWrpAccessCertificateParser)
        assertTrue(graph.wrpAccessCertificateProfile is DefaultWrpAccessCertificateProfile)
        assertTrue(graph.wrpRegistrationCertificateCodec is DefaultWrpRegistrationCertificateCodec)
        assertTrue(graph.wrpRegistrationCertificateVerifier is DefaultWrpRegistrationCertificateVerifier)
        assertTrue(graph.wrpRegistrationCertificateSigner is KmsWrpRegistrationCertificateSigner)
        assertTrue(graph.wrpOverAskingEvaluator is DefaultWrpOverAskingEvaluator)
        assertTrue(graph.wrpMappers is DefaultWrpMappers)
        assertTrue(graph.wrpRegistryClient is DefaultWrpRegistryClient)
    }

    @Test
    fun signsJwtAndCwtWithTheKmsKey() =
        runBlocking {
            val world = WrpTestWorld.create()
            val chain = kmsKeyWithChain("wrprc-signer")
            val signer = context.wrp.wrpRegistrationCertificateSigner
            val graphVerifier = context.wrp.wrpRegistrationCertificateVerifier
            val trusted = DefaultWrpRegistrationCertificateVerifier(context.wrp.wrpRegistrationCertificateCodec, PassingTrust(), FixedStatus(WrpEvaluationStatus.PASSED))
            val verification = WrpVerificationContext(accessCertificate = world.accessCertificate)

            for (format in WrpRegistrationCertificateFormat.entries) {
                val serialized = signer.sign(world.payload(), WrpSigningKeyReference("wrprc-signer"), chain, format).getOrThrow()
                assertEquals(format, serialized.format)
                val accepted = trusted.verify(serialized, verification).getOrThrow()
                assertTrue(accepted.accepted, "$format: ${accepted.issues}")
                assertEquals("ES256", accepted.header.alg)
                // The graph's default trust evaluator and status resolver fail closed.
                val graphResult = graphVerifier.verify(serialized, verification).getOrThrow()
                assertTrue(graphResult.signatureValid)
                assertFalse(graphResult.accepted)
            }
        }

    @Test
    fun refusesAChainThatDoesNotCertifyTheKey() =
        runBlocking {
            val world = WrpTestWorld.create()
            kmsKeyWithChain("wrprc-signer-2")
            val result = context.wrp.wrpRegistrationCertificateSigner.sign(world.payload(), WrpSigningKeyReference("wrprc-signer-2"), world.providerChain)
            assertTrue(result.isErr)
            assertEquals("wrprc_chain_key_mismatch", result.error.code)
        }

    @Test
    fun refusesUnknownKeysAndEmptyChains() =
        runBlocking {
            val world = WrpTestWorld.create()
            val chain = kmsKeyWithChain("wrprc-signer-3")
            assertTrue(context.wrp.wrpRegistrationCertificateSigner.sign(world.payload(), WrpSigningKeyReference("no-such-key"), chain).isErr)
            assertTrue(context.wrp.wrpRegistrationCertificateSigner.sign(world.payload(), WrpSigningKeyReference("wrprc-signer-3"), emptyList()).isErr)
        }
}
