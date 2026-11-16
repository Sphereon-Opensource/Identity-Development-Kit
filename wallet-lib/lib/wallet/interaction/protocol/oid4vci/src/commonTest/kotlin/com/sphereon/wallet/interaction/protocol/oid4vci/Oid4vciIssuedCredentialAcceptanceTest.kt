/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.api.Err
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.jose.jws.JwsCompact
import com.sphereon.crypto.jose.jws.JwsJsonGeneralWithIdentifiers
import com.sphereon.crypto.jose.jws.JwsValidationResult
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.jose.jws.command.VerifyJwsCommand
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.crypto.resolution.extern.ExternalIdentifierCidOpts
import com.sphereon.openid.oid4vp.verifier.AuthenticatedDataIntegrityProof
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerificationArgs
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerificationResult
import com.sphereon.openid.oid4vp.verifier.VcdmDataIntegrityVerifier
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationProvenance
import com.sphereon.wallet.interaction.WalletIssuerAuthenticationResult
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.IssuanceDiagnosticCode
import com.sphereon.sdjwt.DeterministicSaltProvider
import com.sphereon.sdjwt.Disclosure
import com.sphereon.sdjwt.DisclosureDigest
import com.sphereon.wallet.impl.CredentialSubjectExtractorImpl
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

/**
 * Focused unit coverage for [Oid4vciIssuedCredentialAcceptance], for format-specific paths not
 * exercised end-to-end by [WalletStoreOid4vciCredentialResponseReceiverTest] (JWT/W3C type
 * derivation, mdoc mismatch diagnostics, malformed-mdoc rejection). SD-JWT
 * verification/reconciliation/subject-population are covered at the receiver entry point instead;
 * see that test class for the corresponding coverage (verification rejection, type-ref mismatch,
 * missing payload type refs, format-scoped expected refs, subject population, append equivalence).
 */
class Oid4vciIssuedCredentialAcceptanceTest {
    @Test
    fun credentialIssuerDataIntegrityProjectionDoesNotChangeLegacySerializedShape() {
        val issuer = "https://issuer.example"
        val (legacy, _, publicKey) = thumbprintIssuerAuthentication(issuer)
        val encoder = Json { encodeDefaults = true }
        val oldShape = encoder.encodeToJsonElement(WalletIssuerAuthenticationResult.serializer(), legacy).jsonObject
        val diShape = encoder.encodeToJsonElement(
            WalletIssuerAuthenticationResult.serializer(),
            legacy.copy(credentialIssuerPublicKeys = listOf(publicKey)),
        ).jsonObject

        assertFalse("credentialIssuerPublicKeys" in oldShape)
        assertTrue("credentialIssuerPublicKeys" in diShape)
    }

    @Test
    fun verificationRefusalsRetainDistinctReasonsAndOriginalProviderCause() = runTest {
        val issuer = "https://issuer.example"
        val raw = buildTestJwtVc(
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"}}""",
            headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
        )
        val authentication = WalletIssuerAuthenticationResult(
            issuer = issuer,
            trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-test"}]}""").jsonObject,
            provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")),
        )
        val providerFailure = IdkError.fromString(code = "TEST_PROVIDER_REFUSED", message = "private-provider-details")
        val cases = listOf(
            Triple(false, true, true) to IssuedCredentialVerificationReason.JWS_INVALID,
            Triple(true, false, true) to IssuedCredentialVerificationReason.JWS_UNTRUSTED,
            Triple(true, true, false) to IssuedCredentialVerificationReason.JWS_CRYPTO_UNVERIFIED,
        )
        for ((flags, reason) in cases) {
            val verifier = RecordingVerifyJwsCommand(valid = flags.first, trusted = flags.second, crypto = flags.third)
            val result = testAcceptance(verifyJws = verifier).verify(
                "employee", CredentialFormat.VC_JWT,
                listOf(testInstance(raw, CredentialFormat.VC_JWT)), authentication,
            )
            assertTrue(result.isErr)
            assertEquals(reason, (result.error as IssuedCredentialVerificationError).reason)
        }
        val failed = testAcceptance(verifyJws = RecordingVerifyJwsCommand(failure = providerFailure)).verify(
            "employee", CredentialFormat.VC_JWT,
            listOf(testInstance(raw, CredentialFormat.VC_JWT)), authentication,
        )
        assertTrue(failed.isErr)
        assertEquals(IssuedCredentialVerificationReason.JWS_COMMAND_FAILED, (failed.error as IssuedCredentialVerificationError).reason)
        assertTrue(failed.error.causes.single() === providerFailure, "retain provider error identity for diagnosis")
    }

    @Test
    fun verifyVcdm11JwtRejectsMalformedCredentialAfterClassification() =
        runTest {
            val verify = RecordingVerifyJwsCommand()
            val acceptance = testAcceptance(verifyJws = verify)
            val issuer = "https://issuer.example"
            // This is compact-JWS shaped and classifies as a VCDM 1.1 credential, but its
            // semantic VC is missing the required credentialSubject property.
            val raw = buildTestJwtVc(
                """{"iss":"$issuer","nbf":1767225600,"vc":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer"}}""",
            )

            val result = acceptance.verify(
                credentialConfigurationId = "employee",
                credentialFormat = CredentialFormat.JWT_VC_JSON,
                instances = listOf(testInstance(raw, CredentialFormat.JWT_VC_JSON)),
                issuerAuthentication = WalletIssuerAuthenticationResult(
                    issuer = issuer,
                    trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-1"}]}""").jsonObject,
                    provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain", "issuer.example")),
                ),
            )

            assertTrue(result.isErr, "a malformed VCDM 1.1 credential must be rejected at acceptance")
            assertEquals(null, verify.lastArgs, "profile-invalid credentials must not reach JWS verification")
        }

    @Test
    fun verifyVcdm20JwtRejectsMalformedCredentialAfterClassification() =
        runTest {
            val verify = RecordingVerifyJwsCommand()
            val acceptance = testAcceptance(verifyJws = verify)
            val issuer = "https://issuer.example"
            // This is compact-JWS shaped and classifies as a VCDM 2.0 credential, but its
            // semantic VC is missing the required issuer property.
            val raw = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"credentialSubject":{"id":"did:example:holder"}}""",
                headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
            )

            val result = acceptance.verify(
                credentialConfigurationId = "employee",
                credentialFormat = CredentialFormat.VC_JWT,
                instances = listOf(testInstance(raw, CredentialFormat.VC_JWT)),
                issuerAuthentication = WalletIssuerAuthenticationResult(
                    issuer = issuer,
                    trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-1"}]}""").jsonObject,
                    provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain", "issuer.example")),
                ),
            )

            assertTrue(result.isErr, "a malformed VCDM 2.0 credential must be rejected at acceptance")
            assertEquals(null, verify.lastArgs, "profile-invalid credentials must not reach JWS verification")
        }

    @Test
    fun verifyVcdm11JwtUsesIssuerPinnedJwksAndChecksIssuerBinding() =
        runTest {
            val issuer = "https://issuer.example"
            val trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-1"}]}""").jsonObject
            val verify = RecordingVerifyJwsCommand()
            val acceptance = testAcceptance(verifyJws = verify)
            val raw = buildTestJwtVc(
                """{"iss":"$issuer","sub":"did:example:holder","nbf":1767225600,"vc":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder","role":"employee"}}}""",
            )

            val result = acceptance.verify(
                credentialConfigurationId = "employee",
                credentialFormat = CredentialFormat.JWT_VC_JSON,
                instances = listOf(testInstance(raw, CredentialFormat.JWT_VC_JSON)),
                issuerAuthentication = WalletIssuerAuthenticationResult(
                    issuer = issuer,
                    trustedJwks = trustedJwks,
                    provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain", "issuer.example")),
                ),
            )

            assertTrue(result.isOk, "pinned issuer-authentication should admit a valid VCDM 1.1 JWT VC: $result")
            assertEquals(trustedJwks, verify.lastArgs?.trustedJwks)
            assertEquals(raw, (verify.lastArgs?.jws as JwsCompact).value)
        }

    @Test
    fun verifyVcdm20JwtFailsClosedWithoutIssuerAuthentication() =
        runTest {
            val acceptance = testAcceptance(verifyJws = RecordingVerifyJwsCommand())
            val raw = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"https://issuer.example","credentialSubject":{"id":"did:example:holder","role":"employee"}}""",
                headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
            )

            val result = acceptance.verify(
                credentialConfigurationId = "employee",
                credentialFormat = CredentialFormat.VC_JWT,
                instances = listOf(testInstance(raw, CredentialFormat.VC_JWT)),
            )

            assertTrue(result.isErr, "a JWT VC must not be accepted without resolved issuer keys")
        }

    @Test
    fun verifyVcdm20JwtUsesIssuerPinnedJwks() =
        runTest {
            val issuer = "https://issuer.example"
            val trustedJwks = Json.parseToJsonElement(
                """{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-2"}]}""",
            ).jsonObject
            val verify = RecordingVerifyJwsCommand()
            val acceptance = testAcceptance(verifyJws = verify)
            val raw = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder","role":"employee"}}""",
                headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
            )

            val result = acceptance.verify(
                credentialConfigurationId = "employee",
                credentialFormat = CredentialFormat.VC_JWT,
                instances = listOf(testInstance(raw, CredentialFormat.VC_JWT)),
                issuerAuthentication = WalletIssuerAuthenticationResult(
                    issuer = issuer,
                    trustedJwks = trustedJwks,
                    provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")),
                ),
                expectedIssuer = issuer,
            )

            assertTrue(result.isOk, "VCDM 2.0 JWT VC should verify with issuer-pinned keys: $result")
            assertEquals(trustedJwks, verify.lastArgs?.trustedJwks)
        }

    @Test
    fun verifyJwtRejectsPrivateIssuerKeyEvenWhenTrustResultShapeIsValid() =
        runTest {
            val issuer = "https://issuer.example"
            val acceptance = testAcceptance(verifyJws = RecordingVerifyJwsCommand())
            val raw = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"}}""",
                headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
            )
            val result = acceptance.verify(
                credentialConfigurationId = "employee",
                credentialFormat = CredentialFormat.VC_JWT,
                instances = listOf(testInstance(raw, CredentialFormat.VC_JWT)),
                issuerAuthentication = WalletIssuerAuthenticationResult(
                    issuer = issuer,
                    trustedJwks = Json.parseToJsonElement(
                        """{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","d":"private","kid":"issuer-1"}]}""",
                    ).jsonObject,
                    provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain", issuer)),
                ),
            )
            assertTrue(result.isErr, "issuer trust results must pass the same public signing-key admission")
        }

    @Test
    fun verifyJwtRejectsCredentialIssuerDifferentFromPinnedIssuer() =
        runTest {
            val verify = RecordingVerifyJwsCommand()
            val acceptance = testAcceptance(verifyJws = verify)
            val raw = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"https://attacker.example","credentialSubject":{"id":"did:example:holder","role":"employee"}}""",
                headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
            )
            val auth = WalletIssuerAuthenticationResult(
                issuer = "https://issuer.example",
                trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y"}]}""").jsonObject,
                provenance = listOf(WalletIssuerAuthenticationProvenance("did", "did:example:issuer")),
            )

            val result = acceptance.verify(
                credentialConfigurationId = "employee",
                credentialFormat = CredentialFormat.VC_JWT,
                instances = listOf(testInstance(raw, CredentialFormat.VC_JWT)),
                issuerAuthentication = auth,
            )

            assertTrue(result.isErr, "credential issuer must match the pinned issuer identity")
        }

    @Test
    fun verifiedSdJwtMetadataPinsRemainPerInstanceAndComeFromVerifiedPayload() = runTest {
        val verify = FakeVerifySdJwtVcCommand(verifiedPayload = { raw ->
            if (raw == "first") Json.parseToJsonElement("""{"vct":"https://example.test/a","vct#integrity":"sha256-first"}""").jsonObject
            else if (raw == "second") Json.parseToJsonElement("""{"vct":"https://example.test/b","vct#integrity":"sha256-second"}""").jsonObject
            else Json.parseToJsonElement("""{"vct":"https://example.test/c","vct#integrity":123}""").jsonObject
        })
        val acceptance = Oid4vciIssuedCredentialAcceptance(verifySdJwtVcCommand = verify, subjectExtractor = CredentialSubjectExtractorImpl(), identityResolver = TestPassThroughWalletIdentityResolver)
        val first = testInstance("first", CredentialFormat.SD_JWT_VC, "first-id")
        val second = testInstance("second", CredentialFormat.SD_JWT_VC, "second-id")
        val third = testInstance("third", CredentialFormat.SD_JWT_VC, "third-id")
        // SD-JWT receipt verifies only against admitted issuer keys, so the metadata pins are taken from a verified issuance.
        val authentication = WalletIssuerAuthenticationResult(
            issuer = "https://issuer.example",
            trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-1"}]}""").jsonObject,
            provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain", "issuer.example")),
        )
        val result = acceptance.verify("config", CredentialFormat.SD_JWT_VC, listOf(first, second, third), authentication).value
        assertEquals(first.id, result.verifiedSdJwtMetadata[0].instanceId)
        assertEquals("https://example.test/a", result.verifiedSdJwtMetadata[0].vct)
        assertEquals("sha256-first", result.verifiedSdJwtMetadata[0].integrity)
        assertEquals(second.id, result.verifiedSdJwtMetadata[1].instanceId)
        assertEquals("sha256-second", result.verifiedSdJwtMetadata[1].integrity)
        assertEquals(third.id, result.verifiedSdJwtMetadata[2].instanceId)
        assertEquals(null, result.verifiedSdJwtMetadata[2].integrity)
    }

    @Test
    fun verifySkipsNonSdJwtFormatsWithoutCallingTheVerificationCommand() =
        runTest {
            val verify = FakeVerifySdJwtVcCommand(accept = false)
            val acceptance =
                Oid4vciIssuedCredentialAcceptance(
                    verifySdJwtVcCommand = verify,
                    subjectExtractor = CredentialSubjectExtractorImpl(),
                    identityResolver = TestPassThroughWalletIdentityResolver,
                )
            val instance = testInstance(raw = "mdoc-raw-does-not-matter", format = CredentialFormat.MSO_MDOC)

            val result = acceptance.verify("SomeConfig", CredentialFormat.MSO_MDOC, listOf(instance))

            assertTrue(result.isOk, "non-SD-JWT formats must not be gated by issuer-signature verification")
            assertEquals(null, verify.lastVerified, "the verification command must never be invoked for a non-SD-JWT format")
        }

    @Test
    fun verifyLdpVcClassifiesBareVcdmAndDelegatesCryptographicVerification() =
        runTest {
            val verifier = RecordingVcdmDataIntegrityVerifier(accept = true)
            val acceptance = testAcceptance(vcdmDataIntegrityVerifier = verifier)
            val issuer = "https://issuer.example"
            val (authentication, verificationMethod, admittedJwk) = thumbprintIssuerAuthentication(issuer)
            verifier.evidence = assertionEvidence(verificationMethod, issuer)
            val raw =
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"https://holder.example/subject"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$verificationMethod","created":"2026-08-26T10:00:00Z","proofValue":"zvalid"}}"""

            val result = acceptance.verify(
                credentialConfigurationId = "employee-ldp-vc",
                credentialFormat = CredentialFormat.VC,
                instances = listOf(testInstance(raw, CredentialFormat.VC)),
                issuerAuthentication = authentication,
                expectedIssuer = issuer,
            )

            assertTrue(result.isOk, "bare ldp_vc must be delegated to the DI verifier: $result")
            assertEquals(issuer, verifier.lastArgs?.expectedController)
            assertEquals(ProofPurpose.ASSERTION_METHOD, verifier.lastArgs?.expectedProofPurpose)
            assertEquals("https://holder.example/subject", verifier.lastArgs?.document?.get("credentialSubject")?.jsonObject?.get("id")?.jsonPrimitive?.content)
            val policyEntry = assertNotNull(verifier.lastArgs?.verificationMethodResolutionPolicy?.entry(verificationMethod))
            assertEquals(issuer, policyEntry.controller)
            assertEquals(setOf(ProofPurpose.ASSERTION_METHOD), policyEntry.authorizedProofPurposes)
            val cidOptions = assertIs<ExternalIdentifierCidOpts>(policyEntry.identifierOpts)
            assertEquals(issuer, cidOptions.controllerDocumentUrl)
            assertEquals(verificationMethod, cidOptions.verificationMethodId)
            assertEquals(admittedJwk, cidOptions.admittedPublicKey)
        }

    @Test
    fun verifyLdpVcAcceptsKidlessIssuerKeyOnlyFromTheDataIntegrityProjection() = runTest {
        val issuer = "https://issuer.example"
        val (_, verificationMethod, admittedJwk) = thumbprintIssuerAuthentication(issuer)
        val authentication = WalletIssuerAuthenticationResult(
            issuer = issuer,
            trustedJwks = Json.parseToJsonElement("""{"keys":[]}""").jsonObject,
            provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain.credential-issuer", "issuer-anchor")),
            credentialIssuerPublicKeys = listOf(admittedJwk),
        )
        val raw =
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$verificationMethod","proofValue":"zvalid"}}"""
        val verifier = RecordingVcdmDataIntegrityVerifier(accept = true)
        verifier.evidence = assertionEvidence(verificationMethod, issuer)

        val result = testAcceptance(vcdmDataIntegrityVerifier = verifier).verify(
            "employee-ldp-vc", CredentialFormat.VC,
            listOf(testInstance(raw, CredentialFormat.VC)),
            issuerAuthentication = authentication,
            expectedIssuer = issuer,
        )

        assertTrue(result.isOk, "kidless issuer material admitted for CID Data Integrity should verify: $result")
        val entry = assertNotNull(verifier.lastArgs?.verificationMethodResolutionPolicy?.entry(verificationMethod))
        assertEquals(admittedJwk, (entry.identifierOpts as ExternalIdentifierCidOpts).admittedPublicKey)
    }

    @Test
    fun verifyJwtVcDoesNotUseTheDataIntegrityOnlyIssuerKeyProjection() = runTest {
        val issuer = "https://issuer.example"
        val (_, _, admittedJwk) = thumbprintIssuerAuthentication(issuer)
        val authentication = WalletIssuerAuthenticationResult(
            issuer = issuer,
            trustedJwks = Json.parseToJsonElement("""{"keys":[]}""").jsonObject,
            provenance = listOf(WalletIssuerAuthenticationProvenance("trust-domain.credential-issuer", "issuer-anchor")),
            credentialIssuerPublicKeys = listOf(admittedJwk),
        )
        val raw = buildTestJwtVc(
            """{"iss":"$issuer","vc":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"}}}""",
        )
        val verifier = RecordingVerifyJwsCommand()

        val result = testAcceptance(verifyJws = verifier).verify(
            "employee", CredentialFormat.JWT_VC_JSON,
            listOf(testInstance(raw, CredentialFormat.JWT_VC_JSON)),
            issuerAuthentication = authentication,
            expectedIssuer = issuer,
        )

        assertTrue(result.isErr, "DI-only public keys must not be promoted into JOSE trusted JWKS")
        assertEquals(null, verifier.lastArgs)
    }

    @Test
    fun verifyLdpVcRequiresIssuerAdmissionAndRejectsAuthenticationForAnotherController() = runTest {
        val issuer = "https://issuer.example"
        val (authentication, verificationMethod) = thumbprintIssuerAuthentication(issuer)
        val raw =
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$verificationMethod","proofValue":"zvalid"}}"""
        val verifier = RecordingVcdmDataIntegrityVerifier(accept = true)
        val acceptance = testAcceptance(vcdmDataIntegrityVerifier = verifier)

        val missingAdmission = acceptance.verify(
            "employee-ldp-vc", CredentialFormat.VC,
            listOf(testInstance(raw, CredentialFormat.VC)), expectedIssuer = issuer,
        )
        assertTrue(missingAdmission.isErr, "LDP receipt must fail closed without admitted issuer authentication")

        val wrongController = acceptance.verify(
            "employee-ldp-vc", CredentialFormat.VC,
            listOf(testInstance(raw, CredentialFormat.VC)),
            issuerAuthentication = authentication.copy(issuer = "https://unrelated.example"),
            expectedIssuer = issuer,
        )
        assertTrue(wrongController.isErr, "a key admitted for another issuer cannot authorize this credential")
    }

    @Test
    fun verifyLdpVcRequiresTheVerifierResultToAuthenticateTheExpectedController() = runTest {
        val issuer = "https://issuer.example"
        val (authentication, _) = thumbprintIssuerAuthentication(issuer)
        val raw =
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"${thumbprintIssuerAuthentication(issuer).second}","proofValue":"zvalid"}}"""
        val verifier = RecordingVcdmDataIntegrityVerifier(accept = true, authenticatedControllers = setOf("https://unrelated.example"))

        val result = testAcceptance(vcdmDataIntegrityVerifier = verifier).verify(
            "employee-ldp-vc", CredentialFormat.VC,
            listOf(testInstance(raw, CredentialFormat.VC)),
            issuerAuthentication = authentication,
            expectedIssuer = issuer,
        )

        assertTrue(result.isErr, "a successful cryptographic result with another authenticated controller must be refused")
        assertEquals(issuer, verifier.lastArgs?.expectedController)
    }

    @Test
    fun verifyLdpVcDoesNotUnionAuthenticatedControllersAcrossCredentialInstances() = runTest {
        val issuer = "https://issuer.example"
        val (authentication, method) = thumbprintIssuerAuthentication(issuer)
        val raw =
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$method","proofValue":"zvalid"}}"""
        val verifier = RecordingVcdmDataIntegrityVerifier(
            accept = true,
            authenticatedControllerResults = listOf(setOf("https://other.example"), setOf(issuer)),
        )

        val result = testAcceptance(vcdmDataIntegrityVerifier = verifier).verify(
            "employee-ldp-vc", CredentialFormat.VC,
            listOf(
                testInstance(raw, CredentialFormat.VC, instanceId = "instance-untrusted-controller"),
                testInstance(raw, CredentialFormat.VC, instanceId = "instance-trusted-controller"),
            ),
            issuerAuthentication = authentication,
            expectedIssuer = issuer,
        )

        assertTrue(result.isErr, "each credential's proof must authenticate the expected issuer independently")
    }

    @Test
    fun verifyLdpVcRejectsPrivateIssuerKeyMaterialBeforeCallingDataIntegrityVerifier() = runTest {
        val issuer = "https://issuer.example"
        val (authentication, verificationMethod) = thumbprintIssuerAuthentication(issuer)
        val invalidAuthentications = listOf(
            authentication.copy(
                trustedJwks = Json.parseToJsonElement(
                    """{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"AQ","kid":"$verificationMethod"}]}""",
                ).jsonObject,
            ),
            authentication.copy(
                trustedJwks = Json.parseToJsonElement(
                    """{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","oth":[{}],"kid":"$verificationMethod"}]}""",
                ).jsonObject,
            ),
        )
        val raw =
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$verificationMethod","proofValue":"zvalid"}}"""

        for (invalidAuthentication in invalidAuthentications) {
            val verifier = RecordingVcdmDataIntegrityVerifier(accept = true)
            val result = testAcceptance(vcdmDataIntegrityVerifier = verifier).verify(
                "employee-ldp-vc", CredentialFormat.VC,
                listOf(testInstance(raw, CredentialFormat.VC)),
                issuerAuthentication = invalidAuthentication,
                expectedIssuer = issuer,
            )

            assertTrue(result.isErr, "private issuer key material must not be promoted to public verification policy")
            assertEquals(null, verifier.lastArgs, "invalid admission must be rejected before cryptographic verification")
        }
    }

    @Test
    fun verifyLdpVcAcceptsVcdm11BareCredential() =
        runTest {
            val issuer = "did:example:issuer"
            val acceptance = testAcceptance(
                vcdmDataIntegrityVerifier = RecordingVcdmDataIntegrityVerifier(accept = true).apply {
                    evidence = assertionEvidence("$issuer#assertion", issuer)
                },
            )
            val raw =
                """{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$issuer#assertion","proofValue":"zvalid"}}"""

            val result = acceptance.verify(
                credentialConfigurationId = "employee-ldp-vc-11",
                credentialFormat = CredentialFormat.LDP_VC,
                instances = listOf(testInstance(raw, CredentialFormat.LDP_VC)),
                issuerAuthentication = didIssuerAuthentication(issuer),
                expectedIssuer = issuer,
            )

            assertTrue(result.isOk, "bare VCDM 1.1 ldp_vc must be accepted after DI verification: $result")
        }

    @Test
    fun verifyLdpVcRejectsTamperWrongIssuerAndUnsupportedContextBeforeStorage() =
        runTest {
            val issuer = "https://issuer.example"
            val tamperVerifier = RecordingVcdmDataIntegrityVerifier(accept = false)
            val acceptance = testAcceptance(vcdmDataIntegrityVerifier = tamperVerifier)
            val (authentication, verificationMethod) = thumbprintIssuerAuthentication(issuer)
            val valid =
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"https://holder.example/subject"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$verificationMethod","created":"2026-08-26T10:00:00Z","proofValue":"ztampered"}}"""
            val wrongIssuer = valid.replace(issuer, "https://attacker.example")
            val unsupported = valid.replace("https://www.w3.org/ns/credentials/v2", "https://example.com/unsupported-vcdm")

            val tamperResult = acceptance.verify("employee-ldp-vc", CredentialFormat.VC, listOf(testInstance(valid, CredentialFormat.VC)), issuerAuthentication = authentication, expectedIssuer = issuer)
            val wrongIssuerResult = acceptance.verify("employee-ldp-vc", CredentialFormat.VC, listOf(testInstance(wrongIssuer, CredentialFormat.VC)), issuerAuthentication = authentication, expectedIssuer = issuer)
            val unsupportedResult = acceptance.verify("employee-ldp-vc", CredentialFormat.VC, listOf(testInstance(unsupported, CredentialFormat.VC)), issuerAuthentication = authentication, expectedIssuer = issuer)

            assertTrue(tamperResult.isErr, "cryptographic DI rejection must block storage")
            assertTrue(wrongIssuerResult.isErr, "credential issuer must match the resolved issuer")
            assertTrue(unsupportedResult.isErr, "unsupported VCDM context must be rejected")
        }

    @Test
    fun ldpVcDerivesPayloadTypeAndSubjectReferencesFromBareJson() =
        runTest {
            val acceptance = testAcceptance(vcdmDataIntegrityVerifier = RecordingVcdmDataIntegrityVerifier(accept = true))
            val raw =
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"https://issuer.example","credentialSubject":{"id":"https://holder.example/subject"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"https://issuer.example/keys#assertion","created":"2026-08-26T10:00:00Z","proofValue":"zvalid"}}"""
            val instance = testInstance(raw, CredentialFormat.VC)

            val refs = acceptance.actualTypeRefs("employee-ldp-vc", CredentialFormat.VC, listOf(instance))
            val subjects = acceptance.resolveSubjects(CredentialFormat.VC, raw)

            assertTrue(refs.isOk)
            assertEquals(setOf("VerifiableCredential", "EmployeeCredential"), refs.value.map { it.value }.toSet())
            assertTrue(subjects.isOk)
            assertEquals(listOf("https://holder.example/subject"), subjects.value.map { it.value })
        }

    @Test
    fun actualTypeRefsDerivesW3cTypesFromJwtVcPayloadAndDiagnosticsRecordsMismatch() =
        runTest {
            val expectedType = "EmployeeCredential"
            val actualType = "EmployeeBadgeCredential"
            val acceptance = testAcceptance()
            val raw =
                buildTestJwtVc(
                    """{"iss":"https://issuer.example","sub":"did:example:holder-jwt-vc","nbf":1767225600,"vc":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","$actualType"],"credentialSubject":{"id":"did:example:holder-jwt-vc"}}}""",
                )
            val instance = testInstance(raw = raw, format = CredentialFormat.JWT_VC_JSON)

            val actualResult = acceptance.actualTypeRefs("JwtConfig", CredentialFormat.JWT_VC_JSON, listOf(instance))
            assertTrue(actualResult.isOk, "actualTypeRefs should succeed: ${if (actualResult.isErr) actualResult.error else ""}")
            val actual = actualResult.value
            assertEquals(setOf("VerifiableCredential", actualType), actual.map { it.value }.toSet())
            assertTrue(actual.all { it.source == CredentialTypeRefSource.CREDENTIAL_PAYLOAD })

            val expected =
                setOf(
                    CredentialTypeRef(
                        format = CredentialFormat.JWT_VC_JSON,
                        kind = CredentialTypeRefKind.W3C_VC_TYPE,
                        value = "VerifiableCredential",
                        source = CredentialTypeRefSource.ISSUER_METADATA,
                    ),
                    CredentialTypeRef(
                        format = CredentialFormat.JWT_VC_JSON,
                        kind = CredentialTypeRefKind.W3C_VC_TYPE,
                        value = expectedType,
                        source = CredentialTypeRefSource.ISSUER_METADATA,
                        primary = true,
                    ),
                )
            val diagnostics = acceptance.diagnostics(expected, actual, Clock.System.now())
            assertEquals(1, diagnostics.size)
            assertEquals(IssuanceDiagnosticCode.CREDENTIAL_TYPE_REF_MISMATCH, diagnostics.single().code)
            assertEquals(setOf("VerifiableCredential", actualType), diagnostics.single().actualCredentialTypeRefs.map { it.value }.toSet())
        }

    @Test
    fun actualTypeRefsDistinguishesVcdm20RootAndVcdm11WrappedCredentials() =
        runTest {
            val acceptance = testAcceptance()
            val v2Type = "UniversityDegreeCredential"
            val v1Type = "EmployeeCredential"
            val v2 =
                buildTestJwtVc(
                    """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","$v2Type"],"issuer":"did:example:issuer","validFrom":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:v2-holder","degree":"BSc"}}""",
                    headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
                )
            val v1 =
                buildTestJwtVc(
                    """{"iss":"did:example:issuer","sub":"did:example:v1-holder","nbf":1767225600,"vc":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","$v1Type"],"issuer":"did:example:issuer","issuanceDate":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:v1-holder","role":"employee"}}}""",
                )

            val v2Result = acceptance.actualTypeRefs("v2", CredentialFormat.VC_JWT, listOf(testInstance(v2, CredentialFormat.VC_JWT)))
            val v1Result = acceptance.actualTypeRefs("v1", CredentialFormat.JWT_VC_JSON, listOf(testInstance(v1, CredentialFormat.JWT_VC_JSON)))

            assertTrue(v2Result.isOk, "VCDM 2.0 root credential should be recognized")
            assertTrue(v1Result.isOk, "VCDM 1.1 wrapped credential should be recognized")
            assertEquals(setOf("VerifiableCredential", v2Type), v2Result.value.map { it.value }.toSet())
            assertEquals(setOf("VerifiableCredential", v1Type), v1Result.value.map { it.value }.toSet())
            assertTrue(v2Result.value.all { it.format == CredentialFormat.VC_JWT })
            assertTrue(v1Result.value.all { it.format == CredentialFormat.JWT_VC_JSON })
        }

    @Test
    fun actualTypeRefsRejectsMalformedNoneAlgorithmAndWrongVcdmShape() =
        runTest {
            val acceptance = testAcceptance()
            val malformed = "not-a-jwt"
            val noneAlgorithm = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"credentialSubject":{"id":"did:example:holder"}}""",
                headerJson = """{"alg":"none","typ":"vc+jwt"}""",
            )
            val v2WithV1Wrapper = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"vc":{"type":["VerifiableCredential","EmployeeCredential"],"credentialSubject":{"id":"did:example:holder"}}}""",
            )
            val v1WithoutWrapper = buildTestJwtVc(
                """{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],"credentialSubject":{"id":"did:example:holder"}}""",
            )

            listOf(
                CredentialFormat.VC_JWT to malformed,
                CredentialFormat.VC_JWT to noneAlgorithm,
                CredentialFormat.VC_JWT to v2WithV1Wrapper,
                CredentialFormat.JWT_VC_JSON to v1WithoutWrapper,
            ).forEach { (format, raw) ->
                val result = acceptance.actualTypeRefs("invalid", format, listOf(testInstance(raw, format)))
                assertTrue(result.isErr, "invalid VCDM shape must be rejected for $format")
            }
        }

    @Test
    fun resolveSubjectsPreservesVcdm20RootAndVcdm11WrappedSubjectIds() =
        runTest {
            val acceptance = testAcceptance()
            val v2 = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"did:example:issuer","credentialSubject":{"id":"did:example:v2-holder"}}""",
                headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
            )
            val v1 = buildTestJwtVc(
                """{"iss":"did:example:issuer","sub":"did:example:v1-holder","nbf":1767225600,"vc":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],"credentialSubject":{"id":"did:example:v1-holder"}}}""",
            )

            val v2Result = acceptance.resolveSubjects(CredentialFormat.VC_JWT, v2)
            val v1Result = acceptance.resolveSubjects(CredentialFormat.JWT_VC_JSON, v1)

            assertTrue(v2Result.isOk)
            assertTrue(v1Result.isOk)
            assertEquals(listOf("did:example:v2-holder"), v2Result.value.map { it.value })
            assertEquals(listOf("did:example:v1-holder"), v1Result.value.map { it.value })
        }

    @Test
    fun vcdm20DataIntegrityCredentialIsStoredAsVcAndNeverAsLdpVc() =
        runTest {
            val issuer = "https://issuer.example"
            val verifier = RecordingVcdmDataIntegrityVerifier(accept = true)
            val acceptance = testAcceptance(vcdmDataIntegrityVerifier = verifier)
            val (authentication, verificationMethod) = thumbprintIssuerAuthentication(issuer)
            verifier.evidence = assertionEvidence(verificationMethod, issuer)
            val raw =
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"https://holder.example/subject"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$verificationMethod","created":"2026-08-26T10:00:00Z","proofValue":"zvalid"}}"""

            val asVc = acceptance.verify("employee", CredentialFormat.VC, listOf(testInstance(raw, CredentialFormat.VC)), authentication, issuer)
            assertTrue(asVc.isOk, "a VCDM 2.0 Data Integrity credential is accepted as vc: $asVc")
            assertEquals(1, verifier.calls)

            val asLdp = acceptance.verify("employee", CredentialFormat.LDP_VC, listOf(testInstance(raw, CredentialFormat.LDP_VC)), authentication, issuer)
            assertTrue(asLdp.isErr, "a VCDM 2.0 credential declared as ldp_vc is refused, not remapped")
            assertEquals(IssuedCredentialVerificationReason.FORMAT_VERSION_MISMATCH, (asLdp.error as IssuedCredentialVerificationError).reason)
            assertEquals(1, verifier.calls, "a version mismatch is refused before any cryptographic verification")
            assertTrue(acceptance.actualTypeRefs("employee", CredentialFormat.LDP_VC, listOf(testInstance(raw, CredentialFormat.LDP_VC))).isErr)
            assertTrue(acceptance.resolveSubjects(CredentialFormat.LDP_VC, raw).isErr)

            val vc = acceptance.actualTypeRefs("employee", CredentialFormat.VC, listOf(testInstance(raw, CredentialFormat.VC)))
            assertTrue(vc.isOk)
            assertTrue(vc.value.all { it.format == CredentialFormat.VC })
            assertEquals(listOf("https://holder.example/subject"), acceptance.resolveSubjects(CredentialFormat.VC, raw).value.map { it.value })
        }

    @Test
    fun vcdm11DataIntegrityCredentialDeclaredAsVcIsRefused() =
        runTest {
            val issuer = "did:example:issuer"
            val verifier = RecordingVcdmDataIntegrityVerifier(accept = true).apply { evidence = assertionEvidence("$issuer#assertion", issuer) }
            val acceptance = testAcceptance(vcdmDataIntegrityVerifier = verifier)
            val raw =
                """{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","proofPurpose":"assertionMethod","verificationMethod":"$issuer#assertion","proofValue":"zvalid"}}"""

            val result = acceptance.verify("employee", CredentialFormat.VC, listOf(testInstance(raw, CredentialFormat.VC)), didIssuerAuthentication(issuer), issuer)

            assertTrue(result.isErr)
            assertEquals(IssuedCredentialVerificationReason.FORMAT_VERSION_MISMATCH, (result.error as IssuedCredentialVerificationError).reason)
            assertEquals(0, verifier.calls)
        }

    @Test
    fun vcPlusJwtIsAcceptedAtThePayloadRootAndOnlyForVcdm20() =
        runTest {
            val issuer = "https://issuer.example"
            val trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-3"}]}""").jsonObject
            val authentication = WalletIssuerAuthenticationResult(
                issuer = issuer,
                trustedJwks = trustedJwks,
                provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")),
            )
            val verify = RecordingVerifyJwsCommand()
            val acceptance = testAcceptance(verifyJws = verify)
            val vcdm20 = buildTestJwtVc(
                """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"}}""",
                headerJson = """{"alg":"ES256","typ":"vc+jwt"}""",
            )
            val vcdm11 = buildTestJwtVc(
                """{"iss":"$issuer","sub":"did:example:holder","nbf":1767225600,"vc":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"}}}""",
            )

            assertTrue(acceptance.verify("employee", CredentialFormat.VC_JWT, listOf(testInstance(vcdm20, CredentialFormat.VC_JWT)), authentication, issuer).isOk)
            assertEquals(listOf("did:example:holder"), acceptance.resolveSubjects(CredentialFormat.VC_JWT, vcdm20).value.map { it.value })
            verify.lastArgs = null

            // VCDM 2.0 under the VCDM 1.1 identifiers, and VCDM 1.1 under vc+jwt, are refused before JWS verification.
            for ((format, raw) in listOf(
                CredentialFormat.JWT_VC_JSON to vcdm20,
                CredentialFormat.JWT_VC_JSON_LD to vcdm20,
                CredentialFormat.VC_JWT to vcdm11,
            )) {
                val result = acceptance.verify("employee", format, listOf(testInstance(raw, format)), authentication, issuer)
                assertTrue(result.isErr, "$format must refuse a document of the other VCDM version")
                assertEquals(IssuedCredentialVerificationReason.FORMAT_VERSION_MISMATCH, (result.error as IssuedCredentialVerificationError).reason)
                assertTrue(acceptance.actualTypeRefs("employee", format, listOf(testInstance(raw, format))).isErr)
            }
            assertEquals(null, verify.lastArgs, "version-mismatched credentials must not reach JWS verification")
        }

    @Test
    fun jwtVcJsonLdIsAVcdm11JwtWithTheVcClaim() =
        runTest {
            val issuer = "https://issuer.example"
            val trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-4"}]}""").jsonObject
            val verify = RecordingVerifyJwsCommand()
            val acceptance = testAcceptance(verifyJws = verify)
            val raw = buildTestJwtVc(
                """{"iss":"$issuer","sub":"did:example:holder","nbf":1767225600,"vc":{"@context":["https://www.w3.org/2018/credentials/v1","https://www.w3.org/2018/credentials/examples/v1"],"type":["VerifiableCredential","EmployeeCredential"],"issuer":"$issuer","credentialSubject":{"id":"did:example:holder"}}}""",
            )
            val authentication = WalletIssuerAuthenticationResult(
                issuer = issuer,
                trustedJwks = trustedJwks,
                provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")),
            )

            val result = acceptance.verify("employee", CredentialFormat.JWT_VC_JSON_LD, listOf(testInstance(raw, CredentialFormat.JWT_VC_JSON_LD)), authentication, issuer)

            assertTrue(result.isOk, "a VCDM 1.1 JSON-LD JWT with a vc claim is accepted as jwt_vc_json-ld: $result")
            assertEquals(trustedJwks, verify.lastArgs?.trustedJwks)
            val refs = acceptance.actualTypeRefs("employee", CredentialFormat.JWT_VC_JSON_LD, listOf(testInstance(raw, CredentialFormat.JWT_VC_JSON_LD)))
            assertTrue(refs.value.all { it.format == CredentialFormat.JWT_VC_JSON_LD })
            assertEquals(listOf("did:example:holder"), acceptance.resolveSubjects(CredentialFormat.JWT_VC_JSON_LD, raw).value.map { it.value })
        }

    @Test
    fun vcPlusCoseReceiptFailsClosedWithoutIssuerAuthenticationOrCoseVerifier() =
        runTest {
            val acceptance = testAcceptance()
            val instances = listOf(testInstance("irrelevant", CredentialFormat.VC_COSE))
            val withoutAuthentication = acceptance.verify("employee", CredentialFormat.VC_COSE, instances)
            assertTrue(withoutAuthentication.isErr)
            assertEquals(IssuedCredentialVerificationReason.ISSUER_KEYS_MISSING, (withoutAuthentication.error as IssuedCredentialVerificationError).reason)

            val authentication = WalletIssuerAuthenticationResult(
                issuer = "https://issuer.example",
                trustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-cose"}]}""").jsonObject,
                provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")),
            )
            val withoutVerifier = acceptance.verify("employee", CredentialFormat.VC_COSE, instances, authentication)
            assertTrue(withoutVerifier.isErr)
            assertEquals(IssuedCredentialVerificationReason.COSE_VERIFIER_MISSING, (withoutVerifier.error as IssuedCredentialVerificationError).reason)
        }

    private val sdIssuer = "https://issuer.example"
    private val sdTrustedJwks = Json.parseToJsonElement("""{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","kid":"issuer-sd"}]}""").jsonObject
    private val sdAuthentication =
        WalletIssuerAuthenticationResult(
            issuer = sdIssuer,
            trustedJwks = sdTrustedJwks,
            provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-policy")),
        )

    private suspend fun verifyVcSdJwt(
        raw: String,
        verify: VerifyJwsCommand = RecordingVerifyJwsCommand(),
        authentication: WalletIssuerAuthenticationResult? = sdAuthentication,
    ): IdkResult<IssuedCredentialAcceptanceResult, IdkError> =
        testAcceptance(verifyJws = verify)
            .verify("diploma", CredentialFormat.W3C_VC_SD_JWT, listOf(testInstance(raw, CredentialFormat.W3C_VC_SD_JWT)), authentication, sdIssuer)

    private fun assertSdJwtRefusal(result: IdkResult<IssuedCredentialAcceptanceResult, IdkError>, reason: IssuedCredentialVerificationReason, message: String) {
        assertTrue(result.isErr, message)
        assertEquals(reason, (result.error as IssuedCredentialVerificationError).reason, message)
    }

    @Test
    fun vcPlusSdJwtIsAcceptedAfterTheIssuerSignatureDisclosuresAndVcdm20DocumentAreVerified() =
        runTest {
            val fixture = VcSdJwtFixture(sdIssuer)
            val verify = RecordingVerifyJwsCommand()
            val raw = fixture.compact()

            val result = testAcceptance(verifyJws = verify)
                .verify("diploma", CredentialFormat.W3C_VC_SD_JWT, listOf(testInstance(raw, CredentialFormat.W3C_VC_SD_JWT)), sdAuthentication, sdIssuer)

            assertTrue(result.isOk, "a valid vc+sd-jwt is accepted: ${if (result.isErr) result.error.message.defaultMessage else ""}")
            assertEquals(sdTrustedJwks, verify.lastArgs?.trustedJwks, "the signature is verified against the admitted issuer keys")
            assertEquals(raw.substringBefore('~'), (verify.lastArgs?.jws as JwsCompact).value, "only the issuer-signed JWT is verified")

            val acceptance = testAcceptance()
            val refs = acceptance.actualTypeRefs("diploma", CredentialFormat.W3C_VC_SD_JWT, listOf(testInstance(raw, CredentialFormat.W3C_VC_SD_JWT)))
            assertTrue(refs.isOk, "${if (refs.isErr) refs.error.message.defaultMessage else ""}")
            assertEquals(setOf("VerifiableCredential", "DiplomaCredential"), refs.value.map { it.value }.toSet())
            assertTrue(refs.value.all { it.format == CredentialFormat.W3C_VC_SD_JWT && it.kind == CredentialTypeRefKind.W3C_VC_TYPE })
            assertEquals(listOf("did:example:holder"), acceptance.resolveSubjects(CredentialFormat.W3C_VC_SD_JWT, raw).value.map { it.value })
            val document = acceptance.profileDocument(CredentialFormat.W3C_VC_SD_JWT, raw)
            assertEquals(null, document, "no profile recogniser is applied to SD-JWT secured documents yet")
        }

    @Test
    fun vcPlusSdJwtWithOnlySomeDisclosuresPresentedIsStillAValidCredential() =
        runTest {
            val fixture = VcSdJwtFixture(sdIssuer)
            val raw = fixture.compact(presented = fixture.disclosures.take(1).map { it.encoded })
            val result = testAcceptance().verify("diploma", CredentialFormat.W3C_VC_SD_JWT, listOf(testInstance(raw, CredentialFormat.W3C_VC_SD_JWT)), sdAuthentication, sdIssuer)
            assertTrue(result.isOk, "unrevealed claims stay hidden: ${if (result.isErr) result.error.message.defaultMessage else ""}")
        }

    @Test
    fun vcPlusSdJwtIsRefusedWithoutAdmittedIssuerKeysOrWithAnUntrustedOrInvalidSignature() = runTest {
        val raw = VcSdJwtFixture(sdIssuer).compact()
        assertSdJwtRefusal(verifyVcSdJwt(raw, authentication = null), IssuedCredentialVerificationReason.ISSUER_KEYS_MISSING, "no issuer keys")
        assertSdJwtRefusal(verifyVcSdJwt(raw, verify = RecordingVerifyJwsCommand(trusted = false)), IssuedCredentialVerificationReason.JWS_UNTRUSTED, "wrong issuer key")
        assertSdJwtRefusal(verifyVcSdJwt(raw, verify = RecordingVerifyJwsCommand(valid = false)), IssuedCredentialVerificationReason.JWS_INVALID, "bad signature")
        assertSdJwtRefusal(verifyVcSdJwt(raw, verify = RecordingVerifyJwsCommand(crypto = false)), IssuedCredentialVerificationReason.JWS_CRYPTO_UNVERIFIED, "unverified crypto")
    }

    @Test
    fun vcPlusSdJwtOfAnotherIssuerThanTheAdmittedOneIsRefused() = runTest {
        val other = VcSdJwtFixture("https://attacker.example").compact()
        assertSdJwtRefusal(verifyVcSdJwt(other), IssuedCredentialVerificationReason.CREDENTIAL_ISSUER_MISMATCH, "document issuer differs from the admitted issuer")
        val iss = VcSdJwtFixture(sdIssuer).compact(payloadTransform = { JsonObject(it + ("iss" to JsonPrimitive("https://attacker.example"))) })
        assertSdJwtRefusal(verifyVcSdJwt(iss), IssuedCredentialVerificationReason.CREDENTIAL_ISSUER_MISMATCH, "iss differs from the admitted issuer")
    }

    @Test
    fun vcPlusSdJwtWithATamperedOrUnreferencedDisclosureIsRefused() = runTest {
        val fixture = VcSdJwtFixture(sdIssuer)
        val salts = DeterministicSaltProvider("tamper")
        val changedValue = Disclosure.objectProperty(salts, "name", JsonPrimitive("Mallory")).encoded
        val tampered = fixture.compact(presented = listOf(changedValue) + fixture.disclosures.drop(1).map { it.encoded })
        assertSdJwtRefusal(verifyVcSdJwt(tampered), IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED, "a disclosure whose digest is not signed")
        val extra = fixture.compact(presented = fixture.disclosures.map { it.encoded } + changedValue)
        assertSdJwtRefusal(verifyVcSdJwt(extra), IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED, "an additional unreferenced disclosure")
        val duplicated = fixture.compact(presented = fixture.disclosures.map { it.encoded } + fixture.disclosures.first().encoded)
        assertSdJwtRefusal(verifyVcSdJwt(duplicated), IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED, "a duplicated disclosure")
    }

    @Test
    fun vcPlusSdJwtWithATamperedPayloadIsRefusedBecauseTheSignatureCoversIt() = runTest {
        val raw = VcSdJwtFixture(sdIssuer).compact()
        // The signature is checked over the received JWT: a verifier that reports an invalid signature rejects the edit.
        assertSdJwtRefusal(verifyVcSdJwt(raw, verify = RecordingVerifyJwsCommand(valid = false)), IssuedCredentialVerificationReason.JWS_INVALID, "edited payload")
    }

    @Test
    fun vcPlusSdJwtMustCarryTheVcSdJwtTypAndTheVcContentType() = runTest {
        for (header in listOf("""{"alg":"ES256","typ":"dc+sd-jwt"}""", """{"alg":"ES256","typ":"vc+jwt"}""", """{"alg":"ES256","typ":"JWT"}""", """{"alg":"ES256","typ":"vc+sd-jwt","cty":"application/json"}""")) {
            assertSdJwtRefusal(verifyVcSdJwt(VcSdJwtFixture(sdIssuer, header = header).compact()), IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED, header)
        }
        for (header in listOf("""{"alg":"ES256","typ":"vc+sd-jwt","cty":"vc"}""", """{"alg":"ES256","typ":"application/vc+sd-jwt","cty":"application/vc"}""", """{"alg":"ES256"}""")) {
            assertTrue(verifyVcSdJwt(VcSdJwtFixture(sdIssuer, header = header).compact()).isOk, header)
        }
    }

    @Test
    fun vcPlusSdJwtOfVcdm11OrWithoutAVcdmDocumentIsRefused() = runTest {
        val v11 = VcSdJwtFixture(sdIssuer, context = "https://www.w3.org/2018/credentials/v1").compact()
        assertSdJwtRefusal(verifyVcSdJwt(v11), IssuedCredentialVerificationReason.FORMAT_VERSION_MISMATCH, "VCDM 1.1 document")
        val noContext = VcSdJwtFixture(sdIssuer).compact(payloadTransform = { JsonObject(it - "@context") })
        assertTrue(verifyVcSdJwt(noContext).isErr, "no VCDM base context")
        val ietf = VcSdJwtFixture(sdIssuer).compact(payloadTransform = { JsonObject(it - "@context" - "issuer" - "credentialSubject" + ("vct" to JsonPrimitive("urn:vct"))) })
        assertTrue(verifyVcSdJwt(ietf).isErr, "an IETF SD-JWT VC is not a VCDM document")
    }

    @Test
    fun vcPlusSdJwtWithAHiddenDocumentLevelClaimOrAKeyBindingJwtIsRefused() = runTest {
        val fixture = VcSdJwtFixture(sdIssuer)
        // The issuer hides the credential issuer behind a digest: protected document claims must be in the signed payload.
        val hidden = Disclosure.objectProperty(DeterministicSaltProvider("h"), "issuer", JsonPrimitive(sdIssuer))
        val raw = fixture.compact(
            presented = fixture.disclosures.map { it.encoded } + hidden.encoded,
            payloadTransform = {
                JsonObject(it - "issuer" + ("_sd" to JsonArray(listOf(JsonPrimitive(DisclosureDigest.calculateDigest(hidden.encoded))))))
            },
        )
        assertTrue(verifyVcSdJwt(raw).isErr, "a selectively disclosable document-level claim is refused")

        val withKeyBinding = fixture.compact() + "e30.e30.c2ln"
        assertSdJwtRefusal(verifyVcSdJwt(withKeyBinding), IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED, "a key binding JWT does not belong to an issued credential")
    }

    @Test
    fun vcPlusSdJwtWithAnUnsupportedDigestAlgorithmIsRefused() = runTest {
        val raw = VcSdJwtFixture(sdIssuer).compact(payloadTransform = { JsonObject(it + ("_sd_alg" to JsonPrimitive("sha-512"))) })
        assertSdJwtRefusal(verifyVcSdJwt(raw), IssuedCredentialVerificationReason.SD_JWT_VERIFICATION_FAILED, "only sha-256 is supported")
    }

    @Test
    fun actualTypeRefsDerivesMdocDoctypeFromIssuedPayloadAndDiagnosticsRecordsMismatch() =
        runTest {
            val expectedDoctype = "org.iso.18013.5.1.mDL"
            val actualDoctype = "eu.europa.ec.eudi.pid.1"
            val acceptance = testAcceptance()
            val raw = buildTestMdocCredential(actualDoctype)
            val instance = testInstance(raw = raw, format = CredentialFormat.MSO_MDOC)

            val actualResult = acceptance.actualTypeRefs("MdocConfig", CredentialFormat.MSO_MDOC, listOf(instance))
            assertTrue(actualResult.isOk, "actualTypeRefs should succeed: ${if (actualResult.isErr) actualResult.error else ""}")
            val actual = actualResult.value
            assertEquals(setOf(actualDoctype), actual.map { it.value }.toSet())

            val expected =
                setOf(
                    CredentialTypeRef(
                        format = CredentialFormat.MSO_MDOC,
                        kind = CredentialTypeRefKind.MDOC_DOCTYPE,
                        value = expectedDoctype,
                        source = CredentialTypeRefSource.ISSUER_METADATA,
                        primary = true,
                    ),
                )
            val diagnostics = acceptance.diagnostics(expected, actual, Clock.System.now())
            assertEquals(1, diagnostics.size)
            assertEquals(setOf(expectedDoctype), diagnostics.single().expectedCredentialTypeRefs.map { it.value }.toSet())
            assertEquals(setOf(actualDoctype), diagnostics.single().actualCredentialTypeRefs.map { it.value }.toSet())
        }

    @Test
    fun actualTypeRefsRejectsUnparseableMdocPayload() =
        runTest {
            // Defensive coverage: a payload that is not valid base64url CBOR must be REJECTED
            // (Err), not silently accepted with zero type refs.
            val acceptance = testAcceptance()
            val instance = testInstance(raw = "not-a-valid-mdoc-cbor-payload", format = CredentialFormat.MSO_MDOC)

            val result = acceptance.actualTypeRefs("MdocConfig", CredentialFormat.MSO_MDOC, listOf(instance))

            assertTrue(result.isErr, "an unparseable mdoc payload must not silently produce zero type refs")
        }

    @Test
    fun resolveSubjectsReturnsEmptyForMdocFormat() =
        runTest {
            // ISO 18013-5 carries no globally scoped subject URI (CredentialSubjectExtractorImpl).
            val acceptance = testAcceptance()

            val result = acceptance.resolveSubjects(CredentialFormat.MSO_MDOC, "some-cbor-bytes")

            assertTrue(result.isOk)
            assertEquals(emptyList(), result.value)
        }

    @Test
    fun anSdJwtVcClaimsTheIssuerOfItsIssuerSignedJwt() {
        // A DID-signed SD-JWT VC delivered through an HTTPS offer names its DID in `iss`; the receiver resolves that
        // DID's keys instead of the offer's, exactly as for a DID-signed VCDM credential.
        fun sdJwt(payload: String) =
            "${"""{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteArray().encodeToBase64Url()}.${payload.encodeToByteArray().encodeToBase64Url()}.fakesig~WyJzIiwibiIsInYiXQ~"
        val did = "did:web:issuer.example"
        val acceptance = testAcceptance()
        val one = testInstance(sdJwt("""{"iss":"$did","vct":"https://issuer.example/vct/badge"}"""), CredentialFormat.SD_JWT_VC)
        val two = testInstance(sdJwt("""{"iss":"$did","vct":"https://issuer.example/vct/badge"}"""), CredentialFormat.SD_JWT_VC, "instance-2")
        val other = testInstance(sdJwt("""{"iss":"did:web:other.example","vct":"https://issuer.example/vct/badge"}"""), CredentialFormat.SD_JWT_VC, "instance-3")
        val noIssuer = testInstance(sdJwt("""{"vct":"https://issuer.example/vct/badge"}"""), CredentialFormat.SD_JWT_VC)
        assertEquals(did, acceptance.claimedVcdmIssuer(CredentialFormat.SD_JWT_VC, listOf(one, two)))
        assertNull(acceptance.claimedVcdmIssuer(CredentialFormat.SD_JWT_VC, listOf(one, other)))
        assertNull(acceptance.claimedVcdmIssuer(CredentialFormat.SD_JWT_VC, listOf(noIssuer)))
        assertNull(acceptance.claimedVcdmIssuer(CredentialFormat.SD_JWT_VC, listOf(testInstance("not-a-jwt", CredentialFormat.SD_JWT_VC))))
    }

    @Test
    fun anSdJwtVcNamesItsIssuersFederationEntityInFed() {
        // DIIP v5 Appendix B: `fed` names the federation entity whose vc_issuer keys may admit the DID issuer.
        fun sdJwt(payload: String) =
            "${"""{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteArray().encodeToBase64Url()}.${payload.encodeToByteArray().encodeToBase64Url()}.fakesig~"
        val entity = "https://issuer.example/oid4vci/issuer"
        val acceptance = testAcceptance()
        val named = testInstance(sdJwt("""{"iss":"did:web:issuer.example","fed":"$entity"}"""), CredentialFormat.SD_JWT_VC)
        assertEquals(entity, acceptance.claimedFederationEntity(CredentialFormat.SD_JWT_VC, listOf(named)))
        assertNull(acceptance.claimedFederationEntity(CredentialFormat.SD_JWT_VC, listOf(testInstance(sdJwt("""{"iss":"did:web:issuer.example"}"""), CredentialFormat.SD_JWT_VC))))
        assertNull(acceptance.claimedFederationEntity(CredentialFormat.SD_JWT_VC, listOf(testInstance(sdJwt("""{"fed":"http://issuer.example"}"""), CredentialFormat.SD_JWT_VC))))
        assertNull(
            acceptance.claimedFederationEntity(
                CredentialFormat.SD_JWT_VC,
                listOf(named, testInstance(sdJwt("""{"fed":"https://other.example"}"""), CredentialFormat.SD_JWT_VC, "instance-2")),
            ),
        )
        assertNull(acceptance.claimedFederationEntity(CredentialFormat.VC_JWT, listOf(named)))
    }
}

private fun buildTestJwtVc(payloadJson: String, headerJson: String = """{"alg":"ES256","typ":"JWT"}"""): String {
    val header = headerJson.encodeToByteArray().encodeToBase64Url()
    val payload = payloadJson.encodeToByteArray().encodeToBase64Url()
    return "$header.$payload.fakesig"
}

/**
 * A `vc+sd-jwt` laid out as the SD-JWT library lays it out: the VCDM 2.0 document is the JWT payload, the subject claims
 * `name` and `degree` sit behind `_sd` digests, and the disclosures follow the JWT. The signature is a placeholder; the
 * tests decide through the JWS verification command whether the issuer signature counts.
 */
private class VcSdJwtFixture(
    private val issuer: String,
    private val header: String = """{"alg":"ES256","typ":"vc+sd-jwt","cty":"vc"}""",
    private val context: String = "https://www.w3.org/ns/credentials/v2",
) {
    private val salts = DeterministicSaltProvider("fixture")
    val disclosures: List<Disclosure> =
        listOf(
            Disclosure.objectProperty(salts, "name", JsonPrimitive("Alice")),
            Disclosure.objectProperty(salts, "degree", JsonPrimitive("BSc")),
        )

    fun compact(
        presented: List<String> = disclosures.map { it.encoded },
        payloadTransform: (JsonObject) -> JsonObject = { it },
    ): String {
        val payload =
            payloadTransform(
                JsonObject(
                    mapOf(
                        "@context" to JsonArray(listOf(JsonPrimitive(context))),
                        "type" to JsonArray(listOf(JsonPrimitive("VerifiableCredential"), JsonPrimitive("DiplomaCredential"))),
                        "issuer" to JsonPrimitive(issuer),
                        "validFrom" to JsonPrimitive("2030-01-01T00:00:00Z"),
                        "iss" to JsonPrimitive(issuer),
                        "credentialSubject" to
                            JsonObject(
                                mapOf(
                                    "id" to JsonPrimitive("did:example:holder"),
                                    "_sd" to JsonArray(disclosures.map { DisclosureDigest.calculateDigest(it.encoded) }.sorted().map { JsonPrimitive(it) }),
                                ),
                            ),
                        "_sd_alg" to JsonPrimitive("sha-256"),
                    ),
                ),
            )
        val jwt = "${header.encodeToByteArray().encodeToBase64Url()}.${payload.toString().encodeToByteArray().encodeToBase64Url()}.fakesig"
        return jwt + presented.joinToString("") { "~$it" } + "~"
    }
}

private fun testInstance(
    raw: String,
    format: CredentialFormat,
    instanceId: String = "instance-1",
): CredentialInstance {
    val now = Clock.System.now()
    return CredentialInstance(
        id = instanceId,
        walletUnitId = "wallet-unit-acceptance-test",
        credentialRecordId = "record-1",
        format = format,
        raw = raw,
        bodyStorageRef =
            BodyStorageRef(
                kind = BodyStorageKind.WALLET_STORE,
                path = "wallet-units/wallet-unit-acceptance-test/credentials/record-1/instances/$instanceId/body",
            ),
        lifecycleState = CredentialLifecycleState.ACTIVE,
        storedAt = now,
        updatedAt = now,
    )
}

private fun testAcceptance(
    verifyJws: VerifyJwsCommand = RecordingVerifyJwsCommand(),
    vcdmDataIntegrityVerifier: VcdmDataIntegrityVerifier? = null,
): Oid4vciIssuedCredentialAcceptance =
    Oid4vciIssuedCredentialAcceptance(
        verifySdJwtVcCommand = FakeVerifySdJwtVcCommand(accept = true),
        verifyJwsCommand = verifyJws,
        subjectExtractor = CredentialSubjectExtractorImpl(),
        identityResolver = TestPassThroughWalletIdentityResolver,
        vcdmDataIntegrityVerifier = vcdmDataIntegrityVerifier,
    )

private fun thumbprintIssuerAuthentication(issuer: String): Triple<WalletIssuerAuthenticationResult, String, Jwk> {
    val publicJwkJson = JsonObject(
        mapOf(
            "kty" to JsonPrimitive("OKP"),
            "crv" to JsonPrimitive("Ed25519"),
            "x" to JsonPrimitive("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"),
        ),
    )
    val jwk = Jwk.fromJsonObject(publicJwkJson)
    val reference = "$issuer#key-${generateJwkThumbprint(jwk)}"
    val admittedJwkJson = JsonObject(publicJwkJson + ("kid" to JsonPrimitive(reference)))
    return Triple(
        WalletIssuerAuthenticationResult(
            issuer = issuer,
            trustedJwks = JsonObject(mapOf("keys" to JsonArray(listOf(admittedJwkJson)))),
            provenance = listOf(WalletIssuerAuthenticationProvenance("pinned-jwks", "issuer-signing-key")),
        ),
        reference,
        jwk,
    )
}

private fun didIssuerAuthentication(issuer: String): WalletIssuerAuthenticationResult =
    WalletIssuerAuthenticationResult(
        issuer = issuer,
        trustedJwks = Json.parseToJsonElement(
            """{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"$issuer#assertion"}]}""",
        ).jsonObject,
        provenance = listOf(WalletIssuerAuthenticationProvenance("did.assertionMethod", issuer)),
    )

private class RecordingVerifyJwsCommand(
    private val valid: Boolean = true,
    private val trusted: Boolean = true,
    private val crypto: Boolean = true,
    private val failure: IdkError? = null,
) : VerifyJwsCommand {
    override val commandId: String = VerifyJwsCommand.COMMAND_ID
    override val inputTypeToken: TypeToken<VerifyJwsArgs> = typeToken<VerifyJwsArgs>()
    override val outputTypeToken: TypeToken<JwsValidationResult> = typeToken<JwsValidationResult>()
    override val isEnabled: Boolean = true
    var lastArgs: VerifyJwsArgs? = null

    override suspend fun supports(args: Any): Boolean = args is VerifyJwsArgs

    override suspend fun execute(args: VerifyJwsArgs): IdkResult<JwsValidationResult, IdkError> {
        lastArgs = args
        failure?.let { return Err(it) }
        val jws = args.jws ?: return IdkResult.err(IdkError.fromString("missing jws"))
        return Ok(
            JwsValidationResult(
                jws = JwsJsonGeneralWithIdentifiers(payload = "", signatures = emptyList()),
                isValid = valid,
                trustEstablished = trusted,
                cryptoVerified = crypto,
                parsedPayload = Json.parseToJsonElement((jws as JwsCompact).value.split(".")[1].decodeFromBase64Url().decodeToString()).jsonObject,
            ),
        )
    }
}

private class RecordingVcdmDataIntegrityVerifier(
    private val accept: Boolean,
    private val authenticatedControllers: Set<String>? = null,
    private val authenticatedControllerResults: List<Set<String>>? = null,
) : VcdmDataIntegrityVerifier {
    var lastArgs: VcdmDataIntegrityVerificationArgs? = null
    var calls: Int = 0
    /**
     * Explicit per-proof evidence by exact verification-method reference. Empty means no proof is authenticated;
     * the fake never derives method, purpose or controller from the document, the URI or expectedController.
     */
    var evidence: Map<String, AuthenticatedDataIntegrityProof> = emptyMap()

    override suspend fun verify(
        args: VcdmDataIntegrityVerificationArgs,
    ): IdkResult<VcdmDataIntegrityVerificationResult, IdkError> {
        lastArgs = args
        val resultControllers = authenticatedControllerResults?.getOrNull(calls)
        calls++
        return if (accept) {
            Ok(
                VcdmDataIntegrityVerificationResult(
                    verifiedDocument = JsonObject(args.document - "proof"),
                    proofCount = 1,
                    authenticatedControllers = resultControllers ?: authenticatedControllers ?: setOfNotNull(args.expectedController),
                    authenticatedProofs = proofMethods(args.document).mapNotNull { method -> evidence[method] },
                ),
            )
        } else {
            Err(IdkError.fromString(code = "DATA_INTEGRITY_VERIFICATION_FAILED", message = "fake: signature mismatch"))
        }
    }
}

private fun proofMethods(document: JsonObject): List<String> {
    val proofs = when (val proof = document["proof"]) {
        is JsonObject -> listOf(proof)
        is kotlinx.serialization.json.JsonArray -> proof.mapNotNull { it as? JsonObject }
        else -> emptyList()
    }
    return proofs.mapNotNull { (it["verificationMethod"] as? kotlinx.serialization.json.JsonPrimitive)?.content }
}

private fun assertionEvidence(verificationMethod: String, controller: String) =
    mapOf(verificationMethod to AuthenticatedDataIntegrityProof(verificationMethod, controller, ProofPurpose.ASSERTION_METHOD))
