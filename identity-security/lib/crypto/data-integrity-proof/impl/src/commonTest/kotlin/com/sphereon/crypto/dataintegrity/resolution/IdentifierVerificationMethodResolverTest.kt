/*
 * Copyright (c) 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */

package com.sphereon.crypto.dataintegrity.resolution

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.generic.Multikey
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.jose.JoseKeyOperations
import com.sphereon.crypto.core.jose.generateJwkThumbprintUri
import com.sphereon.crypto.core.x509.X509VerificationResult
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.crypto.resolution.IIdentifierMethod
import com.sphereon.crypto.resolution.IdentifierContext
import com.sphereon.crypto.resolution.IdentifierMethodDefaults
import com.sphereon.crypto.resolution.IdentifierOptsOrResult
import com.sphereon.crypto.resolution.MultiIdentifierResolutionService
import com.sphereon.crypto.resolution.extern.ExternalIdentifierJwksUrlOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierCidOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierJwkOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierDidOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierResult
import com.sphereon.crypto.resolution.extern.ExternalIdentifierX5cOpts
import com.sphereon.crypto.resolution.extern.DIDDocument
import com.sphereon.crypto.resolution.extern.DIDResolutionResult
import com.sphereon.crypto.resolution.extern.ParsedDID
import com.sphereon.crypto.resolution.extern.VerificationMethod
import com.sphereon.crypto.resolution.managed.ManagedIdentifierKeyResult
import com.sphereon.crypto.core.ManagedKeyInfo
import com.sphereon.crypto.resolution.managed.ManagedOptsAlias
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class IdentifierVerificationMethodResolverTest {
    @Test
    fun arbitraryHttpsReferenceIsRejectedWithoutExplicitPolicy() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val resolver = IdentifierVerificationMethodResolver(service)
        val result = resolver.resolve("https://issuer.example/keys#key-1")
        val unsafeLocalUrl = resolver.resolve("http://127.0.0.1:8080/keys#key-1")
        assertTrue(result.isErr)
        assertTrue(unsafeLocalUrl.isErr, "an unadmitted private-network URL must be rejected before resolution")
        assertEquals(null, service.captured, "unadmitted references must never reach the identifier service")
    }

    @Test
    fun explicitHttpsJwksPolicyUsesCanonicalOptionsAndTrustedMetadata() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val jwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "AQ")
        val opts = ExternalIdentifierJwksUrlOpts(
            identifier = "https://issuer.example/keys",
            lookup = com.sphereon.crypto.resolution.AdditionalIdentifierLookup(kid = "key-1"),
        )
        service.result = ExternalIdentifierResult.JwksUrl(
            identifierOpts = opts,
            jwks = arrayOf<ResolvedKeyInfoType<JwkType>>(
                ResolvedKeyInfo(kid = "key-1", key = jwk),
            ),
            keyInfo = ResolvedKeyInfo(kid = "key-1", key = jwk),
            jwksUrl = opts.identifier,
            selectedKid = "key-1",
        )

        val reference = "${opts.identifier}#key-1"
        val policy = VerificationMethodResolutionPolicy.of(
            listOf(
                TrustedVerificationMethod(
                    reference = reference,
                    identifierOpts = opts,
                    controller = "https://issuer.example/",
                    authorizedProofPurposes = setOf(ProofPurpose.ASSERTION_METHOD),
                ),
            ),
        )
        val resolved = IdentifierVerificationMethodResolver(service).resolve(reference, policy)

        assertTrue(resolved.isOk)
        assertIs<ExternalIdentifierJwksUrlOpts>(service.captured)
        assertEquals(opts, service.captured)
        assertEquals("https://issuer.example/", resolved.value.controller)
        assertEquals(setOf(ProofPurpose.ASSERTION_METHOD), resolved.value.authorizedProofPurposes)
        assertTrue(resolved.value.externalPublicMaterial, "a JWKS key is external public material")
    }

    @Test
    fun exactThumbprintUrnPolicyUsesPinnedPublicJwkAndRejectsResolverKeyDrift() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val admittedJwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        val otherJwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw")
        val reference = generateJwkThumbprintUri(admittedJwk)
        val options = ExternalIdentifierJwkOpts(admittedJwk)
        val policy = VerificationMethodResolutionPolicy.of(
            listOf(
                TrustedVerificationMethod(
                    reference = reference,
                    identifierOpts = options,
                    controller = "https://issuer.example",
                    authorizedProofPurposes = setOf(ProofPurpose.ASSERTION_METHOD),
                ),
            ),
        )
        service.result = ExternalIdentifierResult.Jwk(
            identifierOpts = options,
            jwks = arrayOf(ResolvedKeyInfo(kid = reference, key = admittedJwk)),
            keyInfo = ResolvedKeyInfo(kid = reference, key = admittedJwk),
        )

        val resolver = IdentifierVerificationMethodResolver(service)
        val resolved = resolver.resolve(reference, policy)
        assertTrue(resolved.isOk)
        assertEquals(options, service.captured)
        assertEquals(reference, resolved.value.reference)
        assertEquals("https://issuer.example", resolved.value.controller)
        assertEquals(setOf(ProofPurpose.ASSERTION_METHOD), resolved.value.authorizedProofPurposes)

        val wrongOptions = ExternalIdentifierJwkOpts(otherJwk)
        service.result = ExternalIdentifierResult.Jwk(
            identifierOpts = wrongOptions,
            jwks = arrayOf(ResolvedKeyInfo(kid = reference, key = otherJwk)),
            keyInfo = ResolvedKeyInfo(kid = reference, key = otherJwk),
        )
        assertTrue(
            resolver.resolve(reference, policy).isErr,
            "a resolver result that differs from the admitted public JWK must not inherit its controller/purpose",
        )
    }

    @Test
    fun admittedIssuerPolicyRejectsPrivateSymmetricEncryptionAndMalformedKeys() {
        val publicKey = Jwk(
            kty = JwaKeyType.OKP,
            crv = JwaCurve.Ed25519,
            x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        )
        val controller = "https://issuer.example"

        assertFailsWith<IllegalArgumentException> {
            VerificationMethodResolutionPolicy.fromAdmittedIssuerPublicKeys(controller, listOf(publicKey.copy(d = "AQ")))
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationMethodResolutionPolicy.fromAdmittedIssuerPublicKeys(
                controller,
                listOf(Jwk(kty = JwaKeyType.oct, k = "AQ")),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationMethodResolutionPolicy.fromAdmittedIssuerPublicKeys(controller, listOf(publicKey.copy(use = "enc")))
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationMethodResolutionPolicy.fromAdmittedIssuerPublicKeys(
                controller,
                listOf(publicKey.copy(key_ops = arrayOf(JoseKeyOperations.ENCRYPT))),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationMethodResolutionPolicy.fromAdmittedIssuerPublicKeys(controller, listOf(publicKey.copy(x = "AQ")))
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationMethodResolutionPolicy.fromAdmittedIssuerPublicKeys(
                controller,
                listOf(publicKey.copy(crv = JwaCurve.X25519)),
            )
        }
    }

    @Test
    fun admittedIssuerCidPolicyUsesExactHttpsMethodIdsAndAssertionPurpose() {
        val admitted = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        val controller = "https://issuer.example/credentials"
        val policy = VerificationMethodResolutionPolicy.fromAdmittedIssuerCidDocument(controller, listOf(admitted))
        val reference = "$controller#key-${com.sphereon.crypto.core.jose.generateJwkThumbprint(admitted)}"
        val entry = policy.entry(reference) ?: error("expected admitted HTTPS CID method policy")
        val options = assertIs<ExternalIdentifierCidOpts>(entry.identifierOpts)

        assertEquals(controller, options.controllerDocumentUrl)
        assertEquals(reference, options.verificationMethodId)
        assertEquals(admitted, options.admittedPublicKey)
        assertEquals(controller, entry.controller)
        assertEquals(setOf(ProofPurpose.ASSERTION_METHOD), entry.authorizedProofPurposes)
        assertEquals(null, policy.entry("$controller#key-other"))
    }

    @Test
    fun admittedIssuerCidPolicyRejectsNoncanonicalOrNonHttpsPrimaryUrls() {
        val admitted = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        listOf(
            "http://issuer.example/credentials",
            "https://issuer.example/credentials#fragment",
            "https://issuer.example/credentials?query=1",
            " https://issuer.example/credentials",
            "https://user@issuer.example/credentials",
        ).forEach { url ->
            assertFailsWith<IllegalArgumentException>(url) {
                VerificationMethodResolutionPolicy.fromAdmittedIssuerCidDocument(url, listOf(admitted))
            }
        }
    }

    @Test
    fun cidDocumentIdMustMatchTheAdmittedController() = kotlinx.coroutines.test.runTest {
        assertCidEvidenceRejected(CidEvidence(documentId = "https://attacker.example/credentials"))
    }

    @Test
    fun cidVerificationMethodIdMustMatchTheExactRequestedReference() = kotlinx.coroutines.test.runTest {
        assertCidEvidenceRejected(CidEvidence(methodId = "https://issuer.example/credentials#key-other"))
    }

    @Test
    fun cidControllerMustMatchTheAdmittedController() = kotlinx.coroutines.test.runTest {
        assertCidEvidenceRejected(CidEvidence(controller = "https://attacker.example"))
    }

    @Test
    fun cidMethodMustAppearInAssertionMethodRelationship() = kotlinx.coroutines.test.runTest {
        assertCidEvidenceRejected(CidEvidence(assertionMethod = emptyList()))
    }

    @Test
    fun cidMethodPublicKeyMustMatchTheAdmittedIssuerKey() = kotlinx.coroutines.test.runTest {
        assertCidEvidenceRejected(
            CidEvidence(key = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw")),
        )
    }

    private suspend fun assertCidEvidenceRejected(evidence: CidEvidence) {
        val controller = "https://issuer.example/credentials"
        val admitted = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        val reference = "$controller#key-${com.sphereon.crypto.core.jose.generateJwkThumbprint(admitted)}"
        val policy = VerificationMethodResolutionPolicy.fromAdmittedIssuerCidDocument(controller, listOf(admitted))
        val options = policy.entry(reference)!!.identifierOpts as ExternalIdentifierCidOpts
        val validMultikey = Multikey.fromPublicKey(admitted).value
        val service = CapturingIdentifierService()
        service.result = ExternalIdentifierResult.Cid(
            identifierOpts = options,
            jwks = arrayOf(ResolvedKeyInfo(kid = reference, key = evidence.key)),
            keyInfo = ResolvedKeyInfo(kid = reference, key = evidence.key),
            documentId = evidence.documentId ?: controller,
            verificationMethodId = evidence.methodId ?: reference,
            controller = evidence.controller ?: controller,
            verificationMethodType = "Multikey",
            publicKeyMultibase = validMultikey,
            assertionMethod = evidence.assertionMethod ?: listOf(reference),
        )
        val resolved = IdentifierVerificationMethodResolver(service).resolve(reference, policy)
        assertTrue(resolved.isErr, "untrusted CID evidence must not authorize $evidence")
    }

    private data class CidEvidence(
        val documentId: String? = null,
        val methodId: String? = null,
        val controller: String? = null,
        val assertionMethod: List<String>? = null,
        val key: Jwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"),
    )

    @Test
    fun jwksPolicyRejectsResolverResultWithDifferentKid() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val opts = ExternalIdentifierJwksUrlOpts(
            identifier = "https://issuer.example/keys",
            lookup = com.sphereon.crypto.resolution.AdditionalIdentifierLookup(kid = "key-1"),
        )
        val jwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "AQ")
        service.result = ExternalIdentifierResult.JwksUrl(
            identifierOpts = opts,
            jwks = arrayOf(ResolvedKeyInfo(kid = "key-2", key = jwk)),
            keyInfo = ResolvedKeyInfo(kid = "key-2", key = jwk),
            jwksUrl = opts.identifier,
            selectedKid = "key-2",
        )
        val result = IdentifierVerificationMethodResolver(service).resolve(
            "https://issuer.example/keys#key-1",
            trustedPolicy("https://issuer.example/keys#key-1", opts),
        )
        assertTrue(result.isErr)
    }

    @Test
    fun explicitX509PolicyUsesX5cOptions() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val reference = "https://issuer.example/verification-methods/x509-1"
        val policy = trustedPolicy(reference, ExternalIdentifierX5cOpts(listOf("MIIB-test-certificate")))
        val result = IdentifierVerificationMethodResolver(service).resolve(reference, policy)
        assertTrue(result.isErr)
        assertIs<ExternalIdentifierX5cOpts>(service.captured)
        assertEquals(listOf("MIIB-test-certificate"), (service.captured as ExternalIdentifierX5cOpts).identifier)
    }

    @Test
    fun verifiedX509ChainCanBackAnExactPublicVerificationMethodUrl() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val reference = "https://issuer.example/verification-methods/x509-1"
        val opts = ExternalIdentifierX5cOpts(listOf("MIIB-test-certificate"))
        val jwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "AQ")
        service.result = ExternalIdentifierResult.X5c(
            identifierOpts = opts,
            jwks = arrayOf(ResolvedKeyInfo(kid = reference, key = jwk)),
            keyInfo = ResolvedKeyInfo(kid = reference, key = jwk),
            x5c = opts.identifier,
            verificationResult = X509VerificationResult(
                certificateChain = emptyArray(),
                publicKey = jwk,
                critical = false,
                message = "certificate chain verified",
                error = false,
            ),
            certificates = emptyList(),
        )

        val result = IdentifierVerificationMethodResolver(service).resolve(
            reference,
            trustedPolicy(reference, opts),
        )

        assertTrue(result.isOk)
        assertEquals(reference, result.value.reference)
        assertEquals("https://issuer.example/", result.value.controller)
    }

    @Test
    fun x509VerificationFailureIsNeverPromotedToAResolvedMethod() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val reference = "https://issuer.example/verification-methods/x509-1"
        val opts = ExternalIdentifierX5cOpts(listOf("MIIB-test-certificate"))
        val jwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "AQ")
        service.result = ExternalIdentifierResult.X5c(
            identifierOpts = opts,
            jwks = arrayOf(ResolvedKeyInfo(kid = reference, key = jwk)),
            keyInfo = ResolvedKeyInfo(kid = reference, key = jwk),
            x5c = opts.identifier,
            verificationResult = X509VerificationResult(
                certificateChain = emptyArray(),
                publicKey = jwk,
                critical = true,
                message = "certificate validation failed",
                error = true,
            ),
            certificates = emptyList(),
        )
        val result = IdentifierVerificationMethodResolver(service).resolve(reference, trustedPolicy(reference, opts))
        assertTrue(result.isErr)
    }

    @Test
    fun managedAliasPolicyUsesCanonicalManagedOptionsAndTrustedMetadata() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val jwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "AQ")
        service.result = ManagedIdentifierKeyResult(
            context = IdentifierContext(),
            keyInfo = ManagedKeyInfo(
                alias = "issuer-signing-key",
                providerId = "test-kms",
                resolvedKeyInfo = ResolvedKeyInfo(key = jwk),
            ),
            identifier = jwk,
        )

        val reference = "https://issuer.example/verification-methods/managed-1"
        val policy = trustedPolicy(reference, ManagedOptsAlias("issuer-signing-key"))
        val resolved = IdentifierVerificationMethodResolver(service).resolve(reference, policy)

        assertTrue(resolved.isOk)
        assertIs<ManagedOptsAlias>(service.captured)
        assertEquals("issuer-signing-key", (service.captured as ManagedOptsAlias).identifier)
        assertEquals("https://issuer.example/", resolved.value.controller)
        assertEquals(setOf(ProofPurpose.ASSERTION_METHOD), resolved.value.authorizedProofPurposes)
        assertEquals(false, resolved.value.externalPublicMaterial, "a managed key keeps the KMS signature command")
    }

    @Test
    fun didResolutionDerivesControllerAndProofPurposesFromDidDocument() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val reference = "did:example:issuer#key-1"
        val jwk = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "AQ")
        service.result = ExternalIdentifierResult.Did(
            identifierOpts = ExternalIdentifierDidOpts(reference),
            jwks = arrayOf(ResolvedKeyInfo(kid = reference, key = jwk)),
            keyInfo = ResolvedKeyInfo(kid = reference, key = jwk),
            did = "did:example:issuer",
            didDocument = DIDDocument(
                id = "did:example:issuer",
                verificationMethod = listOf(VerificationMethod(reference, "JsonWebKey", "did:example:issuer", publicKeyJwk = jwk)),
                assertionMethod = listOf(reference),
                authentication = listOf(reference),
            ),
            didResolutionResult = DIDResolutionResult(),
            didParsed = ParsedDID("did:example:issuer", "example", "issuer", fragment = "key-1"),
        )
        val resolved = IdentifierVerificationMethodResolver(service).resolve(reference)
        assertTrue(resolved.isOk)
        assertEquals("did:example:issuer", resolved.value.controller)
        assertEquals(setOf(ProofPurpose.ASSERTION_METHOD, ProofPurpose.AUTHENTICATION), resolved.value.authorizedProofPurposes)
        assertTrue(resolved.value.externalPublicMaterial, "a DID document key is external public material")
    }

    @Test
    fun policyIsExactAndDoesNotAllowControllerOrPurposeMetadataToDrift() = kotlinx.coroutines.test.runTest {
        val service = CapturingIdentifierService()
        val configured = "https://issuer.example/keys#key-1"
        val policy = trustedPolicy(
            configured,
            ExternalIdentifierJwksUrlOpts("https://issuer.example/keys", lookup = com.sphereon.crypto.resolution.AdditionalIdentifierLookup(kid = "key-1")),
        )
        val resolver = IdentifierVerificationMethodResolver(service)
        assertTrue(resolver.resolve("https://issuer.example/keys#other", policy).isErr)
        assertFailsWith<IllegalArgumentException> {
            TrustedVerificationMethod(configured, policy.entry(configured)!!.identifierOpts, "", setOf(ProofPurpose.ASSERTION_METHOD))
        }
    }

    private fun trustedPolicy(reference: String, options: IdentifierOptsOrResult): VerificationMethodResolutionPolicy =
        VerificationMethodResolutionPolicy.of(
            listOf(
                TrustedVerificationMethod(
                    reference = reference,
                    identifierOpts = options,
                    controller = "https://issuer.example/",
                    authorizedProofPurposes = setOf(ProofPurpose.ASSERTION_METHOD),
                ),
            ),
        )
}

private class CapturingIdentifierService : MultiIdentifierResolutionService {
    var captured: IdentifierOptsOrResult? = null
    var result: IdentifierOptsOrResult? = null
    override val supportedIdentifierMethods: List<IIdentifierMethod> = IdentifierMethodDefaults.entries

    override suspend fun isSupportedIdentifier(identifier: Any): Boolean = true
    override suspend fun isSupportedIdentifierMethod(identifierMethod: IIdentifierMethod): Boolean = true
    override suspend fun isSupportedOpts(opts: IdentifierOptsOrResult): Boolean = true
    override suspend fun asSupportedOpts(opts: IdentifierOptsOrResult): IdkResult<IdentifierOptsOrResult, IdkErrorType> = com.sphereon.core.api.Ok(opts)
    override suspend fun resolve(opts: IdentifierOptsOrResult): IdkResult<out IdentifierOptsOrResult, IdkErrorType> {
        captured = opts
        result?.let { return Ok(it) }
        return Err(IdkError.NOT_FOUND_ERROR(resource = opts.identifier.toString(), message = "test capture"))
    }
}
