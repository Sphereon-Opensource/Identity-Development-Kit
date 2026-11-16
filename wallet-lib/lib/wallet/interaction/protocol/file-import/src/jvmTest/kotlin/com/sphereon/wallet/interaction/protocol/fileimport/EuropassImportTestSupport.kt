/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.fileimport

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.x509.X509VerifyService
import com.sphereon.wallet.credential.CredentialMetadata
import com.sphereon.wallet.credential.CredentialMetadataFilter
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialSealVerifier
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.interaction.ProtocolExecutionOwner
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionDiagnostics
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSensitiveInputAuthority
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletTrustDomainAdmission
import com.sphereon.wallet.interaction.WalletTrustDomainAdmissionOutcome
import com.sphereon.wallet.interaction.WalletTrustDomainPosture
import com.sphereon.wallet.interaction.WalletTrustPolicyAction
import com.sphereon.wallet.interaction.WalletTrustSource
import com.sphereon.wallet.interaction.WalletTrustSourceType
import com.sphereon.wallet.interaction.WalletTrustStatus
import com.sphereon.wallet.wscd.crypto.SoftwareWscdCredentialSealVerifier
import com.sphereon.wallet.wscd.software.KmsProviderBootstrap
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date
import kotlin.time.Clock

/**
 * Seals a credential the way the European Commission seals Europass files, at JAdES baseline B:
 * JWS JSON general serialization, unencoded payload (`b64: false`), RS256 over
 * `protected + "." + payload`, `sigT` signing time, `x5c` and `x5t#S256`, and an unprotected
 * `etsiU` header. A fresh certificate and key are generated for every sealer.
 */
internal class EuropassTestSealer {
    private val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private val certificate: X509Certificate = run {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name("C=BE,O=Test Seal Authority,CN=Test Seal CA"), BigInteger.valueOf(now),
            Date(now - 60_000), Date(now + 86_400_000),
            X500Name("C=NL,O=Test University,CN=Test University seal"), keyPair.public,
        ).addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)))
    }

    /** The `x5c` chain the seal carries: base64 DER, leaf first. */
    val x5c: List<String> = listOf(Base64.getEncoder().encodeToString(certificate.encoded))

    fun seal(
        payload: String,
        unencodedPayload: Boolean = true,
        signingTime: String = "2025-02-12T12:09:45Z",
    ): String {
        val header = buildJsonObject {
            put("alg", "RS256")
            put("typ", "jose+json")
            put("cty", "octet-stream")
            put("b64", !unencodedPayload)
            putJsonArray("crit") {
                add("b64")
                add("sigT")
            }
            put("sigT", signingTime)
            putJsonArray("x5c") { x5c.forEach { add(it) } }
            put("x5t#S256", base64Url(MessageDigest.getInstance("SHA-256").digest(certificate.encoded)))
            put("kid", "test-university-seal")
        }
        val protectedSegment = base64Url(header.toString().encodeToByteArray())
        val payloadPart = if (unencodedPayload) payload else base64Url(payload.encodeToByteArray())
        val signature = Signature.getInstance("SHA256withRSA").run {
            initSign(keyPair.private)
            update("$protectedSegment.$payloadPart".encodeToByteArray())
            sign()
        }
        return buildJsonObject {
            put("payload", payloadPart)
            putJsonArray("signatures") {
                addJsonObject {
                    put("protected", protectedSegment)
                    putJsonObject("header") { putJsonArray("etsiU") { add("eyJhcmNUc3QiOnt9fQ") } }
                    put("signature", base64Url(signature))
                }
            }
        }.toString()
    }

    private fun base64Url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}

/** A structurally valid ELM EDC 3.3 credential. Overrides replace or remove (null) top-level members. */
internal fun europassCredential(overrides: Map<String, String?> = emptyMap()): String {
    val members = linkedMapOf(
        "@context" to """["https://www.w3.org/2018/credentials/v1","http://data.europa.eu/snb/model/context/edc-ap"]""",
        "id" to "\"urn:epass:certificate:7f1c2a9e\"",
        "type" to """["VerifiableCredential","EuropeanDigitalCredential"]""",
        "credentialSchema" to """[{"id":"http://data.europa.eu/snb/model/ap/edc-generic-full","type":"ShaclValidator2017"}]""",
        "issuer" to """{"id":"did:ebsi:zTestUniversity","type":"Organisation","legalName":{"en":"Test University"}}""",
        "issuanceDate" to "\"2025-02-12T12:00:00Z\"",
        "expirationDate" to "\"2099-01-01T00:00:00Z\"",
        "credentialSubject" to """{"id":"urn:epass:person:5d0b","type":"Person","givenName":{"en":"Ada"}}""",
        "displayParameter" to """{"title":{"en":"Master of Data Literacy"}}""",
    )
    overrides.forEach { (name, value) -> if (value == null) members.remove(name) else members[name] = value }
    return members.entries.joinToString(prefix = "{", postfix = "}", separator = ",") { (name, value) -> "\"$name\":$value" }
}

/**
 * The production [SoftwareWscdCredentialSealVerifier] with its raw-signature primitive answered by
 * a JCA verification against the leaf of the `x5c` chain it passes in. Everything else
 * (serialization, `b64`, `crit`, `x5t#S256`, signing time) is the production code path.
 */
internal fun productionSealVerifier(): CredentialSealVerifier {
    val keyManagerService = mockk<KeyManagerService>()
    coEvery { keyManagerService.isValidRawSignature(any(), any(), any()) } coAnswers {
        val keyInfo = firstArg<KeyInfoType<*>>()
        val leaf = Base64.getDecoder().decode(requireNotNull(keyInfo.x5c).first())
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(leaf.inputStream())
        Signature.getInstance("SHA256withRSA").run {
            initVerify(certificate.publicKey)
            update(secondArg<ByteArray>())
            verify(thirdArg<ByteArray>())
        }
    }
    return SoftwareWscdCredentialSealVerifier(
        keyManagerService = keyManagerService,
        x509VerifyService = mockk<X509VerifyService>(relaxed = true),
        execution = mockk<SessionExecution>(relaxed = true),
        // The key manager above is a test double, so there is no software KMS provider to register.
        providerRegistrar = object : KmsProviderBootstrap {
            override suspend fun ensureRegistered() = Unit
        },
    )
}

/** Answers every trust question with [summary] and records the requests it was asked. */
internal class RecordingTrustResolver(
    private val summary: (WalletCounterpartyTrustRequest) -> WalletCounterpartyTrustSummary,
) : WalletCounterpartyTrustResolver {
    val requests = mutableListOf<WalletCounterpartyTrustRequest>()

    override suspend fun resolve(input: WalletCounterpartyTrustRequest): WalletCounterpartyTrustSummary {
        requests += input
        return summary(input)
    }

    companion object {
        fun admittedBy(domainId: String) =
            RecordingTrustResolver { request ->
                WalletCounterpartyTrustSummary(
                    counterparty = request.counterparty,
                    status = WalletTrustStatus.TRUSTED,
                    policyAction = WalletTrustPolicyAction.ALLOW,
                    sources = listOf(WalletTrustSource(WalletTrustSourceType.TRUST_DOMAIN, "trust-domain:$domainId")),
                    domainAdmission = WalletTrustDomainAdmission(
                        WalletTrustDomainPosture.CUSTOM,
                        WalletTrustDomainAdmissionOutcome.ADMITTED_NAMED_DOMAIN,
                        domainId,
                    ),
                )
            }

        fun notAdmitted() =
            RecordingTrustResolver { request ->
                WalletCounterpartyTrustSummary(
                    counterparty = request.counterparty,
                    status = WalletTrustStatus.UNKNOWN,
                    domainAdmission = WalletTrustDomainAdmission(WalletTrustDomainPosture.CUSTOM, WalletTrustDomainAdmissionOutcome.NOT_ADMITTED),
                )
            }

        fun unresolved() = RecordingTrustResolver { request -> WalletCounterpartyTrustSummary(request.counterparty, WalletTrustStatus.UNKNOWN) }
    }
}

internal class InMemoryCredentialStore : WalletCredentialStore {
    val records = linkedMapOf<String, CredentialRecord>()

    override suspend fun putCredential(walletUnitId: String, record: CredentialRecord): IdkResult<CredentialRecord, IdkError> {
        records[record.id] = record
        return Ok(record).asResult()
    }

    override suspend fun getCredential(walletUnitId: String, credentialRecordId: String): IdkResult<CredentialRecord?, IdkError> =
        Ok(records[credentialRecordId]).asResult()

    override suspend fun getMetadata(walletUnitId: String, credentialRecordId: String): IdkResult<CredentialMetadata?, IdkError> =
        Ok(records[credentialRecordId]?.metadata(Clock.System.now())).asResult()

    override suspend fun listMetadata(walletUnitId: String, filter: CredentialMetadataFilter): IdkResult<List<CredentialMetadata>, IdkError> =
        Ok(records.values.map { it.metadata(Clock.System.now()) }).asResult()

    override suspend fun findByCredentialTypeRef(walletUnitId: String, ref: CredentialTypeRef): IdkResult<List<CredentialMetadata>, IdkError> =
        Ok(records.values.filter { record -> record.credentialTypeRefs.any { it.sameReference(ref) } }.map { it.metadata(Clock.System.now()) }).asResult()

    override suspend fun deleteCredential(walletUnitId: String, credentialRecordId: String): IdkResult<Boolean, IdkError> =
        Ok(records.remove(credentialRecordId) != null).asResult()
}

internal class InMemoryPrivateSessionStore : WalletInteractionPrivateSessionStore {
    private val data = mutableMapOf<Pair<WalletInteractionSessionId, String>, WalletInteractionPrivateSessionData>()

    override suspend fun put(sessionId: WalletInteractionSessionId, data: WalletInteractionPrivateSessionData) {
        this.data[sessionId to data.namespace] = data
    }

    override suspend fun get(sessionId: WalletInteractionSessionId, namespace: String): WalletInteractionPrivateSessionData? = data[sessionId to namespace]

    override suspend fun remove(sessionId: WalletInteractionSessionId, namespace: String) {
        data.remove(sessionId to namespace)
    }

    override suspend fun removeSession(sessionId: WalletInteractionSessionId) {
        data.keys.filter { it.first == sessionId }.forEach(data::remove)
    }
}

internal class RecordingDiagnostics : WalletInteractionDiagnostics {
    val warnings = mutableListOf<Pair<String, Map<String, String>>>()

    override fun warn(event: String, sessionId: WalletInteractionSessionId?, details: Map<String, String>) {
        warnings += event to details
    }
}

internal fun importContext(
    sessionName: String,
    trustResolver: WalletCounterpartyTrustResolver,
    privateSessionStore: WalletInteractionPrivateSessionStore = InMemoryPrivateSessionStore(),
    diagnostics: WalletInteractionDiagnostics = RecordingDiagnostics(),
) = WalletInteractionContext(
    sessionId = WalletInteractionSessionId(sessionName),
    walletUnitId = WALLET_UNIT_ID,
    executionOwner = ProtocolExecutionOwner.WALLET_APP,
    trustResolver = trustResolver,
    privateSessionStore = privateSessionStore,
    sensitiveInputAuthority = mockk<WalletInteractionSensitiveInputAuthority>(relaxed = true),
    diagnostics = diagnostics,
)

internal const val WALLET_UNIT_ID = "wallet-unit-file-import"

internal fun sha256Hex(text: String): String =
    MessageDigest.getInstance("SHA-256").digest(text.encodeToByteArray()).joinToString("") { "%02x".format(it) }
