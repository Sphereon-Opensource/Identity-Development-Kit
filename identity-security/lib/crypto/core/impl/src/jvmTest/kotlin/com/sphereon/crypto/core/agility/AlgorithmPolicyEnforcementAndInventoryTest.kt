/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.core.agility

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.model.Origin
import com.sphereon.crypto.certificate.persistence.CertificateReferenceKind
import com.sphereon.crypto.certificate.persistence.CertificateReferenceRecord
import com.sphereon.crypto.certificate.persistence.CertificateReferenceSource
import com.sphereon.crypto.certificate.persistence.CertificateReferenceStore
import com.sphereon.crypto.core.KeyBinding
import com.sphereon.crypto.core.KeyBindingScope
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ManagedKeyReferenceFilter
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.json.CryptoJsonSupport
import com.sphereon.crypto.core.kms.ContentEncryptionAlgorithm
import com.sphereon.crypto.core.kms.KeyAgreementAlgorithm
import com.sphereon.crypto.core.kms.KeyWrapAlgorithm
import com.sphereon.crypto.core.kms.KmsProviderRegistry
import com.sphereon.crypto.core.kms.X509CertificateIssuanceRequest
import com.sphereon.crypto.core.kms.X509IssuerSpec
import com.sphereon.crypto.core.kms.command.CreateRawSignatureArgs
import com.sphereon.crypto.core.kms.command.EncryptArgs
import com.sphereon.crypto.core.kms.command.GenerateKeyArgs
import com.sphereon.crypto.core.kms.command.PerformKeyAgreementArgs
import com.sphereon.crypto.core.kms.command.StoreKeyArgs
import com.sphereon.crypto.core.kms.command.VerifyRawSignatureArgs
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.core.kms.command.WrapKeyArgs
import com.sphereon.crypto.core.testutil.createCryptoTestAppGraph
import com.sphereon.crypto.core.x509.X509CertificateProfile
import com.sphereon.crypto.core.x509.X509NameAttribute
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.KeyReferenceStore
import com.sphereon.crypto.kms.CertificateAuthorityServiceImpl
import com.sphereon.crypto.kms.InMemoryIssuedCertificateStore
import com.sphereon.crypto.kms.command.CreateRawSignatureCommandImpl
import com.sphereon.crypto.kms.command.EncryptCommandImpl
import com.sphereon.crypto.kms.command.GenerateKeyCommandImpl
import com.sphereon.crypto.kms.command.PerformKeyAgreementCommandImpl
import com.sphereon.crypto.kms.command.StoreKeyCommandImpl
import com.sphereon.crypto.kms.command.VerifyRawSignatureCommandImpl
import com.sphereon.crypto.kms.command.WrapKeyCommandImpl
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.di.context.PrincipalType
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class AlgorithmPolicyEnforcementAndInventoryTest {
    private data class CryptoTestHarness(
        val sessionExecution: SessionExecution,
        val keyManagerService: KeyManagerService,
    )

    private fun createCryptoTestSetup(sessionId: String): CryptoTestHarness {
        val app = createCryptoTestAppGraph(this)
        val session =
            app.userContextManager
                .getAnonymous()
                .sessionContextManager
                .createOrGetFromId(sessionId, principalType = PrincipalType.USER)
        val execution = session.asCoreApiServiceGraph().serviceExecution
        val config = SoftwareKmsProviderConfig(id = "agility-test-provider", cryptographyProvider = CryptographyProvider.Default.name)
        app as SoftwareKmsProviderFactoryImpl.Graph
        val provider = app.softwareKmsProvider.create(config, execution)
        val kms = session.graph.asKeyManagerServiceGraph().keyManagerService
        kms.registerProvider(provider, makeDefaultKms = true)
        return CryptoTestHarness(sessionExecution = execution, keyManagerService = kms)
    }
    private class RecordingAuditSink : AlgorithmPolicyAuditSink {
        val deprecatedEvents = mutableListOf<Pair<AlgorithmPolicyEvaluationRequest, AlgorithmPolicyDecision>>()
        val refusalEvents = mutableListOf<Triple<AlgorithmPolicyEvaluationRequest, AlgorithmPolicyDecision, String>>()

        override suspend fun recordDeprecatedUse(
            request: AlgorithmPolicyEvaluationRequest,
            decision: AlgorithmPolicyDecision,
        ) {
            deprecatedEvents += request to decision
        }

        override suspend fun recordPolicyRefusal(
            request: AlgorithmPolicyEvaluationRequest,
            decision: AlgorithmPolicyDecision,
            errorCode: String,
        ) {
            refusalEvents += Triple(request, decision, errorCode)
        }
    }

    private class InMemoryAlgorithmPolicyService(
        private val policies: MutableMap<String, AlgorithmPolicy> = mutableMapOf(),
        private val auditSink: AlgorithmPolicyAuditSink,
    ) : AlgorithmPolicyService {
        fun setPolicy(policy: AlgorithmPolicy) {
            policies[policy.tenantId] = policy
        }

        override suspend fun getPolicy(tenantId: String): IdkResult<AlgorithmPolicy, IdkError> =
            Ok(policies[tenantId] ?: AlgorithmPolicy.permissive(tenantId))

        override suspend fun evaluate(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError> {
            val policy = policies[request.tenantId] ?: AlgorithmPolicy.permissive(request.tenantId)
            return Ok(AlgorithmPolicyEvaluator.evaluate(policy, request))
        }

        override suspend fun enforce(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError> {
            val policy = policies[request.tenantId] ?: AlgorithmPolicy.permissive(request.tenantId)
            val decision = AlgorithmPolicyEvaluator.evaluate(policy, request)
            return enforceDecision(request, decision, auditSink)
        }
    }

    private class InMemoryTestKeyReferenceStore : KeyReferenceStore {
        val records = mutableListOf<KeyReferenceRecord>()

        override suspend fun save(record: KeyReferenceRecord): IdkResult<KeyReferenceRecord, IdkError> {
            records += record
            return Ok(record)
        }

        override suspend fun upsert(record: KeyReferenceRecord): IdkResult<KeyReferenceRecord, IdkError> {
            records.removeAll { it.tenantId == record.tenantId && it.alias == record.alias && it.providerId == record.providerId }
            records += record
            return Ok(record)
        }

        override suspend fun findById(tenantId: String, id: String): IdkResult<KeyReferenceRecord?, IdkError> =
            Ok(records.firstOrNull { it.tenantId == tenantId && it.id == id })

        override suspend fun findByKid(tenantId: String, kid: String, providerId: String?): IdkResult<KeyReferenceRecord?, IdkError> =
            Ok(records.firstOrNull { it.tenantId == tenantId && it.kid == kid && (providerId == null || it.providerId == providerId) })

        override suspend fun findByAlias(tenantId: String, alias: String, providerId: String?): IdkResult<KeyReferenceRecord?, IdkError> =
            Ok(records.firstOrNull { it.tenantId == tenantId && it.alias == alias && (providerId == null || it.providerId == providerId) })

        override suspend fun findAll(tenantId: String, filter: ManagedKeyReferenceFilter?): IdkResult<List<KeyReferenceRecord>, IdkError> =
            Ok(records.filter { it.tenantId == tenantId })

        override suspend fun delete(tenantId: String, alias: String, providerId: String): IdkResult<Boolean, IdkError> =
            Ok(records.removeAll { it.tenantId == tenantId && it.alias == alias && it.providerId == providerId })

        override suspend fun deleteByKid(tenantId: String, kid: String, providerId: String?): IdkResult<Boolean, IdkError> =
            Ok(records.removeAll { it.tenantId == tenantId && it.kid == kid })

        override suspend fun exists(tenantId: String, alias: String, providerId: String): IdkResult<Boolean, IdkError> =
            Ok(records.any { it.tenantId == tenantId && it.alias == alias && it.providerId == providerId })
    }

    private class InMemoryTestCertificateReferenceStore : CertificateReferenceStore {
        val records = mutableListOf<CertificateReferenceRecord>()

        override suspend fun save(record: CertificateReferenceRecord): IdkResult<CertificateReferenceRecord, IdkError> {
            records += record
            return Ok(record)
        }

        override suspend fun upsert(record: CertificateReferenceRecord): IdkResult<CertificateReferenceRecord, IdkError> {
            records.removeAll { it.id == record.id }
            records += record
            return Ok(record)
        }

        override suspend fun findById(tenantId: String, id: String): IdkResult<CertificateReferenceRecord?, IdkError> =
            Ok(records.firstOrNull { it.tenantId == tenantId && it.id == id })

        override suspend fun findByAlias(
            tenantId: String,
            alias: String,
            providerId: String,
            kind: CertificateReferenceKind,
        ): IdkResult<CertificateReferenceRecord?, IdkError> =
            Ok(records.firstOrNull { it.tenantId == tenantId && it.alias == alias && it.providerId == providerId && it.kind == kind })

        override suspend fun findByProviderCertificateId(
            tenantId: String,
            providerId: String,
            providerCertificateId: String,
        ): IdkResult<List<CertificateReferenceRecord>, IdkError> = Ok(emptyList())

        override suspend fun findByLinkedKeyReferenceId(
            tenantId: String,
            linkedKeyReferenceId: String,
        ): IdkResult<List<CertificateReferenceRecord>, IdkError> = Ok(emptyList())

        override suspend fun findAll(
            tenantId: String,
            providerId: String?,
            kind: CertificateReferenceKind?,
            source: CertificateReferenceSource?,
        ): IdkResult<List<CertificateReferenceRecord>, IdkError> =
            Ok(
                records.filter {
                    it.tenantId == tenantId &&
                        (providerId == null || it.providerId == providerId) &&
                        (kind == null || it.kind == kind) &&
                        (source == null || it.source == source)
                },
            )

        override suspend fun delete(
            tenantId: String,
            alias: String,
            providerId: String,
            kind: CertificateReferenceKind,
        ): IdkResult<Boolean, IdkError> = Ok(false)

        override suspend fun deleteById(tenantId: String, id: String): IdkResult<Boolean, IdkError> = Ok(false)
    }

    @Test
    fun policyEnforcementRefusesForbiddenAuditsDeprecatedAndHonoursVerifyAcceptList() =
        runTest {
            val setup = createCryptoTestSetup("policy-enforcement-test")
            val execution: SessionExecution = setup.sessionExecution
            val tenantId = execution.sessionContext.context.tenant.tenantId
            val registry: KmsProviderRegistry = setup.keyManagerService
            val auditSink = RecordingAuditSink()
            val policyService = InMemoryAlgorithmPolicyService(auditSink = auditSink)
            val keyRefStore = InMemoryTestKeyReferenceStore()

            // First generate an ES256 key and an ES384 key while permissive so we have keys to test signing/verifying
            val permissiveGen = GenerateKeyCommandImpl(execution, registry, keyRefStore, policyService)
            val es256Pair = permissiveGen.execute(GenerateKeyArgs(alias = "sign-es256", alg = SignatureAlgorithm.ECDSA_SHA256)).getOrThrow().keyPair!!
            val es384Pair = permissiveGen.execute(GenerateKeyArgs(alias = "sign-es384", alg = SignatureAlgorithm.ECDSA_SHA384)).getOrThrow().keyPair!!

            // Create a valid ES256 signature before forbidding ES256 signing
            val signCmd = CreateRawSignatureCommandImpl(execution, registry, policyService)
            val payload = "crypto-agility-payload".encodeToByteArray()
            val es256Sig = signCmd.execute(CreateRawSignatureArgs(keyInfo = es256Pair.joseToManagedKeyInfo(KeyVisibility.PRIVATE), input = payload)).getOrThrow().signature

            // Now configure strict policy:
            // - ES256 forbidden for key_generation, sign, key_import, certificate_issuance
            // - ES384 deprecated for sign (sunset 2029-01-01)
            // - A128GCM forbidden for encrypt, RSA1_5 forbidden for encrypt, ECDH-ES forbidden for key_agreement
            // - Verification accept list STILL accepts ES256, rejects ES512
            policyService.setPolicy(
                AlgorithmPolicy(
                    tenantId = tenantId,
                    rules =
                        listOf(
                            AlgorithmPolicyRule(AlgorithmPurposes.KEY_GENERATION, "ES256", AlgorithmPolicyStatus.FORBIDDEN, reason = "ES256 keygen banned"),
                            AlgorithmPolicyRule(AlgorithmPurposes.KEY_IMPORT, "ES256", AlgorithmPolicyStatus.FORBIDDEN, reason = "ES256 import banned"),
                            AlgorithmPolicyRule(AlgorithmPurposes.SIGN, "ES256", AlgorithmPolicyStatus.FORBIDDEN, reason = "ES256 signing banned"),
                            AlgorithmPolicyRule(AlgorithmPurposes.SIGN, "ES384", AlgorithmPolicyStatus.DEPRECATED, sunsetDate = "2029-01-01", reason = "ES384 deprecated"),
                            AlgorithmPolicyRule(AlgorithmPurposes.ENCRYPT, "A128GCM", AlgorithmPolicyStatus.FORBIDDEN, reason = "AES-128 banned"),
                            AlgorithmPolicyRule(AlgorithmPurposes.ENCRYPT, "RSA1_5", AlgorithmPolicyStatus.FORBIDDEN, reason = "RSA1_5 banned"),
                            AlgorithmPolicyRule(AlgorithmPurposes.KEY_AGREEMENT, "ECDH-ES", AlgorithmPolicyStatus.FORBIDDEN, reason = "ECDH-ES banned"),
                            AlgorithmPolicyRule(AlgorithmPurposes.CERTIFICATE_ISSUANCE, "ES256", AlgorithmPolicyStatus.FORBIDDEN, reason = "ES256 CA certs banned"),
                        ),
                    verificationAcceptList =
                        listOf(
                            AlgorithmPolicyRule(AlgorithmPurposes.VERIFY, "ES256", AlgorithmPolicyStatus.ALLOWED),
                            AlgorithmPolicyRule(AlgorithmPurposes.VERIFY, "ES384", AlgorithmPolicyStatus.ALLOWED),
                        ),
                    enforceVerificationAcceptList = true,
                ),
            )

            // 1. Key generation refused (no silent downgrade)
            val genForbidden = permissiveGen.execute(GenerateKeyArgs(alias = "blocked-es256", alg = SignatureAlgorithm.ECDSA_SHA256))
            assertTrue(genForbidden.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, genForbidden.error.code)

            // 2. Key import refused
            val storeCmd = StoreKeyCommandImpl(execution, setup.keyManagerService, policyService)
            val importForbidden =
                storeCmd.execute(
                    StoreKeyArgs(
                        keyInfo = ResolvedKeyInfo(key = es256Pair.jose.privateJwk!!, signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256),
                        providerId = setup.keyManagerService.defaultProviderId(),
                        alias = "imported-blocked",
                    ),
                )
            assertTrue(importForbidden.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, importForbidden.error.code)

            // 3. Signing with ES256 refused; signing with deprecated ES384 succeeds and audits
            val signForbidden = signCmd.execute(CreateRawSignatureArgs(keyInfo = es256Pair.joseToManagedKeyInfo(KeyVisibility.PRIVATE), input = payload))
            assertTrue(signForbidden.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, signForbidden.error.code)

            val signDeprecated = signCmd.execute(CreateRawSignatureArgs(keyInfo = es384Pair.joseToManagedKeyInfo(KeyVisibility.PRIVATE), input = payload))
            assertTrue(signDeprecated.isOk)
            assertTrue(auditSink.deprecatedEvents.any { it.second.algorithmId == "ES384" && it.second.sunsetDate == "2029-01-01" })

            // 4. Verification of existing ES256 signature SUCCEEDS via separate verification accept list!
            val verifyCmd = VerifyRawSignatureCommandImpl(execution, registry, policyService)
            val verifyOldSig =
                verifyCmd.execute(
                    VerifyRawSignatureArgs(
                        keyInfo = es256Pair.joseToManagedKeyInfo(),
                        input = payload,
                        signature = es256Sig,
                    ),
                )
            assertTrue(verifyOldSig.isOk)
            assertTrue(verifyOldSig.value.isValid)

            // Verification of algorithm NOT in accept list (ES512) is refused with typed error
            val verifyNotAccepted =
                verifyCmd.execute(
                    VerifyRawSignatureArgs(
                        keyInfo = KeyInfo<KeyType>(alias = "es512-key", signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA512),
                        input = payload,
                        signature = byteArrayOf(1, 2, 3),
                    ),
                )
            assertTrue(verifyNotAccepted.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.VERIFICATION_ALGORITHM_NOT_ACCEPTED, verifyNotAccepted.error.code)

            // 5. Encryption, key wrap, and key agreement refusals
            val encryptCmd = EncryptCommandImpl(execution, registry, policyService)
            val encForbidden =
                encryptCmd.execute(
                    EncryptArgs(
                        keyInfo = es256Pair.joseToManagedKeyInfo(),
                        plaintext = payload,
                        algorithm = ContentEncryptionAlgorithm.A128GCM,
                    ),
                )
            assertTrue(encForbidden.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, encForbidden.error.code)

            val wrapCmd = WrapKeyCommandImpl(execution, registry, policyService)
            val wrapForbidden =
                wrapCmd.execute(
                    WrapKeyArgs(
                        wrappingKeyInfo = es256Pair.joseToManagedKeyInfo(),
                        keyToWrap = ByteArray(32) { 1 },
                        algorithm = KeyWrapAlgorithm.RSA1_5,
                    ),
                )
            assertTrue(wrapForbidden.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, wrapForbidden.error.code)

            val kaCmd = PerformKeyAgreementCommandImpl(execution, registry, policyService)
            val kaForbidden =
                kaCmd.execute(
                    PerformKeyAgreementArgs(
                        privateKeyInfo = es256Pair.joseToManagedKeyInfo(),
                        publicKeyInfo = es256Pair.joseToManagedKeyInfo(),
                        algorithm = KeyAgreementAlgorithm.ECDH_ES,
                    ),
                )
            assertTrue(kaForbidden.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, kaForbidden.error.code)

            // 6. Certificate issuance refused when issuer or subject uses forbidden ES256
            val issuedStore = InMemoryIssuedCertificateStore()
            val caService = CertificateAuthorityServiceImpl(setup.keyManagerService, issuedStore, execution, signCmd, policyService)
            val now = Clock.System.now()
            val caResult =
                caService.issue(
                    X509CertificateIssuanceRequest(
                        issuer = X509IssuerSpec(keyInfo = es256Pair.joseToManagedKeyInfo(), selfSigned = true),
                        subjectPublicKey = es256Pair.joseToManagedKeyInfo(),
                        subject = listOf(X509NameAttribute("CN", "Blocked CA")),
                        notBefore = now,
                        notAfter = now + 30.days,
                        profile = X509CertificateProfile.EMPTY,
                    ),
                )
            assertTrue(caResult.isErr)
            assertEquals(AlgorithmPolicyErrorCodes.ALGORITHM_FORBIDDEN, caResult.error.code)
            assertTrue(auditSink.refusalEvents.isNotEmpty())
        }

    @Test
    fun inventoryMixedEstateProducesExpectedVerdictsAndSummary() =
        runTest {
            val setup = createCryptoTestSetup("inventory-mixed-estate-test")
            val execution: SessionExecution = setup.sessionExecution
            val tenantId = execution.sessionContext.context.tenant.tenantId
            val now = Clock.System.now()

            val keyRefStore = InMemoryTestKeyReferenceStore()
            val certRefStore = InMemoryTestCertificateReferenceStore()
            val issuedStore = InMemoryIssuedCertificateStore()
            val auditSink = RecordingAuditSink()
            val policyService = InMemoryAlgorithmPolicyService(auditSink = auditSink)

            // Mark ES256 as DEPRECATED and RS256 as FORBIDDEN for signing
            policyService.setPolicy(
                AlgorithmPolicy(
                    tenantId = tenantId,
                    rules =
                        listOf(
                            AlgorithmPolicyRule(AlgorithmPurposes.SIGN, "ES256", AlgorithmPolicyStatus.DEPRECATED, sunsetDate = "2028-06-30"),
                            AlgorithmPolicyRule(AlgorithmPurposes.SIGN, "RS256", AlgorithmPolicyStatus.FORBIDDEN),
                        ),
                ),
            )

            // Generate real EC P-256 and Ed25519 keys + issue a real P-256 certificate
            val ecPair = setup.keyManagerService.generateKey(alias = "inv-ec", alg = SignatureAlgorithm.ECDSA_SHA256)
            val edPair = setup.keyManagerService.generateKey(alias = "inv-ed", alg = SignatureAlgorithm.ED25519)
            val signCmd = CreateRawSignatureCommandImpl(execution, setup.keyManagerService, PermissiveAlgorithmPolicyService())
            val caService = CertificateAuthorityServiceImpl(setup.keyManagerService, issuedStore, execution, signCmd, PermissiveAlgorithmPolicyService())
            val issuedCert =
                caService
                    .issue(
                        X509CertificateIssuanceRequest(
                            issuer = X509IssuerSpec(keyInfo = ecPair.joseToManagedKeyInfo(), selfSigned = true),
                            subjectPublicKey = ecPair.joseToManagedKeyInfo(),
                            subject = listOf(X509NameAttribute("CN", "Inventory Test CA")),
                            notBefore = now,
                            notAfter = now + 30.days,
                            profile = X509CertificateProfile.EMPTY,
                        ),
                    ).getOrThrow()

            // Populate mixed key estate: RSA, EC, EdDSA, and ML-DSA (via JWK alg metadata)
            keyRefStore.save(
                KeyReferenceRecord(
                    id = "key-rsa",
                    tenantId = tenantId,
                    alias = "legacy-rsa",
                    kid = "kid-rsa",
                    providerId = "software",
                    origin = Origin.MANAGED,
                    keyType = KeyTypeMapping.RSA,
                    signatureAlgorithm = SignatureAlgorithm.RSA_SHA256,
                    createdAt = now,
                    updatedAt = now,
                ),
            )
            keyRefStore.save(
                KeyReferenceRecord(
                    id = "key-ec",
                    tenantId = tenantId,
                    alias = "inv-ec",
                    kid = ecPair.kid,
                    providerId = ecPair.providerId,
                    origin = Origin.MANAGED,
                    keyType = KeyTypeMapping.EC,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    publicKeyJwk = CryptoJsonSupport.serializer.encodeToString(Jwk.serializer(), ecPair.jose.publicJwk),
                    createdAt = now,
                    updatedAt = now,
                    bindings = listOf(KeyBinding(scope = KeyBindingScope.CREDENTIAL_ISSUER, purpose = "issuer-signing")),
                ),
            )
            keyRefStore.save(
                KeyReferenceRecord(
                    id = "key-ed",
                    tenantId = tenantId,
                    alias = "inv-ed",
                    kid = edPair.kid,
                    providerId = edPair.providerId,
                    origin = Origin.MANAGED,
                    keyType = KeyTypeMapping.OKP,
                    signatureAlgorithm = SignatureAlgorithm.ED25519,
                    publicKeyJwk = CryptoJsonSupport.serializer.encodeToString(Jwk.serializer(), edPair.jose.publicJwk),
                    createdAt = now,
                    updatedAt = now,
                ),
            )
            keyRefStore.save(
                KeyReferenceRecord(
                    id = "key-mldsa",
                    tenantId = tenantId,
                    alias = "pqc-mldsa-65",
                    kid = "kid-mldsa",
                    providerId = "software",
                    origin = Origin.MANAGED,
                    publicKeyJwk = """{"kty":"OKP","alg":"ML-DSA-65","x":"AAAA"}""",
                    createdAt = now,
                    updatedAt = now,
                ),
            )

            // Registered key certificate chain + trusted certificate reference
            val certDer = issuedCert.certificate.der
            val certFp = CertificateReferenceRecord.certificateFingerprintOf(certDer)
            certRefStore.save(
                CertificateReferenceRecord(
                    id = "cert-reg-1",
                    tenantId = tenantId,
                    alias = "registered-chain",
                    providerId = "software",
                    kind = CertificateReferenceKind.KEY_CERTIFICATE_CHAIN,
                    source = CertificateReferenceSource.STORED_PUBLIC_MATERIAL,
                    linkedKeyReferenceId = "key-ec",
                    certificateChainDer = CertificateReferenceRecord.encodeCertificateChain(listOf(certDer)),
                    certificateFingerprint = certFp,
                    publicKeyFingerprint = certFp,
                    createdAt = now,
                    updatedAt = now,
                ),
            )
            certRefStore.save(
                CertificateReferenceRecord(
                    id = "cert-trust-1",
                    tenantId = tenantId,
                    alias = "trusted-root",
                    providerId = "software",
                    kind = CertificateReferenceKind.TRUSTED_CERTIFICATE,
                    source = CertificateReferenceSource.STORED_PUBLIC_MATERIAL,
                    certificateChainDer = CertificateReferenceRecord.encodeCertificateChain(listOf(certDer)),
                    certificateFingerprint = certFp,
                    publicKeyFingerprint = certFp,
                    createdAt = now,
                    updatedAt = now,
                ),
            )

            val inventoryCmd =
                GetCryptoInventoryCommandImpl(
                    execution = execution,
                    keyReferenceStore = keyRefStore,
                    certificateReferenceStore = certRefStore,
                    issuedCertificateStore = issuedStore,
                    trustedCertificateSource = EmptyTrustedCertificateInventorySource(),
                    algorithmPolicyService = policyService,
                )

            val report = inventoryCmd.execute(GetCryptoInventoryArgs()).getOrThrow()
            assertEquals(tenantId, report.tenantId)
            assertEquals(QuantumReadinessRuleset.CURRENT_VERSION, report.rulesetVersion)
            assertEquals(7, report.summary.totalAssets)
            assertEquals(4, report.summary.keyCount)
            assertEquals(1, report.summary.issuedCertificateCount)
            assertEquals(1, report.summary.registeredCertificateCount)
            assertEquals(1, report.summary.trustedCertificateCount)
            assertEquals(1, report.summary.readyCount)
            assertEquals(6, report.summary.notReadyCount)

            val rsaItem = report.items.first { it.assetId == "key-rsa" }
            assertEquals(QuantumReadinessVerdict.NOT_READY, rsaItem.quantumReadiness)
            assertEquals(AlgorithmPolicyStatus.FORBIDDEN, rsaItem.policyStatus)

            val ecItem = report.items.first { it.assetId == "key-ec" }
            assertEquals(QuantumReadinessVerdict.NOT_READY, ecItem.quantumReadiness)
            assertEquals(AlgorithmPolicyStatus.DEPRECATED, ecItem.policyStatus)
            assertEquals("2028-06-30", ecItem.policySunsetDate)
            assertEquals("issuer-signing", ecItem.purpose)

            val edItem = report.items.first { it.assetId == "key-ed" }
            assertEquals(QuantumReadinessVerdict.NOT_READY, edItem.quantumReadiness)

            val mldsaItem = report.items.first { it.assetId == "key-mldsa" }
            assertEquals("ML-DSA-65", mldsaItem.algorithmId)
            assertEquals(AlgorithmFamily.ML_DSA, mldsaItem.algorithmFamily)
            assertEquals(QuantumReadinessVerdict.READY, mldsaItem.quantumReadiness)
            assertEquals(AlgorithmPolicyStatus.ALLOWED, mldsaItem.policyStatus)

            // Filtering by quantumReadiness=READY returns only the ML-DSA key
            val readyOnly = inventoryCmd.execute(GetCryptoInventoryArgs(quantumReadiness = QuantumReadinessVerdict.READY)).getOrThrow()
            assertEquals(1, readyOnly.items.size)
            assertEquals("key-mldsa", readyOnly.items.single().assetId)
        }
}
