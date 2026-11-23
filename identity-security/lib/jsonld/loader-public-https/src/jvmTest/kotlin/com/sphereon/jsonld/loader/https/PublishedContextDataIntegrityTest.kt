/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.jsonld.loader.https

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.sign.SimpleSignatureService
import com.sphereon.crypto.dataintegrity.eddsardfc2022.EddsaRdfc2022Cryptosuite
import com.sphereon.crypto.dataintegrity.eddsardfc2022.EddsaRdfc2022Verifier
import com.sphereon.crypto.dataintegrity.model.DataIntegrityProof
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.crypto.dataintegrity.resolution.VerificationMethodResolution
import com.sphereon.crypto.dataintegrity.resolution.VerificationMethodResolutionPolicy
import com.sphereon.crypto.dataintegrity.resolution.VerificationMethodResolver
import com.sphereon.jsonld.loader.BuiltInOnlyJsonLdDocumentLoadingPolicy
import com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry
import com.sphereon.jsonld.loader.DefaultLinkedDataDocumentLoader
import com.sphereon.jsonld.loader.JsonLdDocumentLoadingPolicy
import com.sphereon.jsonld.loader.NoOpIntegrityPinResolver
import com.sphereon.jsonld.processor.JsonLdProcessor
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.EdECPublicKey
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A credential signed with eddsa-rdfc-2022 whose `@context` lists a context the issuer publishes on its own HTTPS host
 * (here the stub host). The signer and the verifier load that context through the default loader chain; with this
 * module's policy the proof verifies, with the built-in-only default the verifier cannot canonicalise the credential.
 */
class PublishedContextDataIntegrityTest {
    private val registry = DefaultBuiltInContextRegistry()
    private val verificationMethod = "did:example:issuer#key-1"

    @Test
    fun aCredentialCitingAPublishedContextVerifiesWhenThePolicyAllowsPublicHttps() = runTest {
        val host = host()
        val loader = loader(host, PublicHttpsJsonLdDocumentLoadingPolicy(registry))
        val signed = sign(loader)

        val verification = verifier(loader, signed.publicKey).verifyProof(credential, signed.proof, VerificationMethodResolutionPolicy.empty()).value

        assertTrue(verification.verified, "the proof verifies over the published context: ${verification.errors}")
    }

    @Test
    fun theBuiltInOnlyDefaultCannotCanonicaliseTheCredentialAndRefusesIt() = runTest {
        val signerLoader = loader(host(), PublicHttpsJsonLdDocumentLoadingPolicy(registry))
        val signed = sign(signerLoader)
        val builtInOnly = loader(host(), BuiltInOnlyJsonLdDocumentLoadingPolicy(registry))

        val verification = verifier(builtInOnly, signed.publicKey).verifyProof(credential, signed.proof, VerificationMethodResolutionPolicy.empty()).value

        assertFalse(verification.verified)
        assertTrue(verification.errors.any { "JSON-LD/RDFC transformation failed" in it }, verification.errors.toString())
    }

    private class Signed(val proof: DataIntegrityProof, val publicKey: Jwk)

    private suspend fun sign(loader: DefaultLinkedDataDocumentLoader): Signed {
        val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val unsigned = DataIntegrityProof(
            cryptosuite = EddsaRdfc2022Cryptosuite.ID,
            proofPurpose = ProofPurpose.ASSERTION_METHOD,
            verificationMethod = verificationMethod,
            proofValue = "",
            created = "2026-11-23T00:00:00Z",
        )
        val hashData = EddsaRdfc2022Cryptosuite.hashData(JsonLdProcessor(loader), credential, unsigned)
        val signature = Signature.getInstance("Ed25519").run {
            initSign(keys.private)
            update(hashData)
            sign()
        }
        val spki = keys.public.encoded
        val raw = spki.copyOfRange(spki.size - 32, spki.size)
        check(keys.public is EdECPublicKey)
        return Signed(
            proof = unsigned.copy(proofValue = EddsaRdfc2022Cryptosuite.encodeProofValue(signature)),
            publicKey = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = raw.encodeToBase64Url()),
        )
    }

    private fun verifier(loader: DefaultLinkedDataDocumentLoader, key: Jwk) =
        EddsaRdfc2022Verifier(
            verificationMethodResolver = object : VerificationMethodResolver {
                override suspend fun resolve(reference: String): IdkResult<VerificationMethodResolution, IdkErrorType> =
                    Ok(
                        VerificationMethodResolution(
                            reference = reference,
                            key = key,
                            controller = "did:example:issuer",
                            authorizedProofPurposes = setOf(ProofPurpose.ASSERTION_METHOD),
                            externalPublicMaterial = true,
                        ),
                    ).asResult()
            },
            signatureService = NoManagedKeys,
            linkedDataDocumentLoader = loader,
        )

    private object NoManagedKeys : SimpleSignatureService {
        override suspend fun createRawSignature(keyInfo: KeyInfoType<*>, input: ByteArray, requireX5Chain: Boolean): ByteArray =
            error("this test verifies external public material only")

        override suspend fun isValidRawSignature(keyInfo: KeyInfoType<*>, input: ByteArray, signature: ByteArray): Boolean =
            error("this test verifies external public material only")
    }

    private fun host() = StubContextHost(
        mapOf(
            PublicHttpsJsonLdDocumentLoadingPolicyTest.PUBLISHED_CONTEXT to
                StubContextHost.Answer(PublicHttpsJsonLdDocumentLoadingPolicyTest.CONTEXT_DOCUMENT, "application/ld+json"),
        ),
    )

    private fun loader(host: StubContextHost, policy: JsonLdDocumentLoadingPolicy) =
        DefaultLinkedDataDocumentLoader(
            httpClientFactory = host,
            cacheService = InMemoryCacheService(),
            builtInRegistry = registry,
            pinResolver = NoOpIntegrityPinResolver(),
            loadingPolicy = policy,
        )

    private val credential: JsonObject = Json.parseToJsonElement(
        """
        {
          "@context": ["https://www.w3.org/ns/credentials/v2", "${PublicHttpsJsonLdDocumentLoadingPolicyTest.PUBLISHED_CONTEXT}"],
          "type": ["VerifiableCredential"],
          "issuer": "did:example:issuer",
          "validFrom": "2026-11-23T00:00:00Z",
          "credentialSubject": {"id": "did:example:holder", "mapping": {"type": "Mapping", "mapping": "https://data.example.test/concept/1"}}
        }
        """.trimIndent(),
    ).jsonObject
}
