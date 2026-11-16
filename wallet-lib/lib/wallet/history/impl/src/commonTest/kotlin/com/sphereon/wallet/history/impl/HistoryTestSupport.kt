/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.data.store.kv.InMemoryKvStoreConfig
import com.sphereon.data.store.kv.KvStore
import com.sphereon.data.store.kv.KvStoreScopeBinding
import com.sphereon.data.store.kv.memory.InMemoryKvBackingStorageImpl
import com.sphereon.data.store.kv.memory.InMemoryKvStoreFactoryImpl
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialBindingRef
import com.sphereon.wallet.credential.CredentialClaimDisplay
import com.sphereon.wallet.credential.CredentialClaimMetadata
import com.sphereon.wallet.credential.CredentialDisplayMetadata
import com.sphereon.wallet.credential.CredentialDisplayProperties
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialLogoProperties
import com.sphereon.wallet.credential.CredentialMetadata
import com.sphereon.wallet.credential.CredentialMetadataFilter
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.CredentialValidityWindow
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.IssuanceProvenance
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.store.WalletCredentialBodyProtector
import com.sphereon.wallet.credential.store.WalletCredentialProtectedDocumentRole
import com.sphereon.wallet.history.WalletRecordClaimValueSource
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Clock
import kotlin.time.Instant

internal const val UNIT = "wallet-unit-a"

/** A self-signed test certificate (CN=sphereon.com, valid 2025 to 2035), base64 DER. */
internal val TEST_CERTIFICATE: String =
    """
    MIID6jCCAtKgAwIBAgIUZDoXRc6UwR/4DSF119w7ZYM2UrQwDQYJKoZIhvcNAQEL
    BQAwfjELMAkGA1UEBhMCTkwxFjAUBgNVBAgMDU5vcnRoIEhvbGxhbmQxEjAQBgNV
    BAcMCUFtc3RlcmRhbTEZMBcGA1UECgwQU3BoZXJlb24gSUQgVGVjaDERMA8GA1UE
    CwwISWRlbnRpdHkxFTATBgNVBAMMDHNwaGVyZW9uLmNvbTAeFw0yNTA0MjIxMTUw
    NDhaFw0zNTA0MjAxMTUwNDhaMH4xCzAJBgNVBAYTAk5MMRYwFAYDVQQIDA1Ob3J0
    aCBIb2xsYW5kMRIwEAYDVQQHDAlBbXN0ZXJkYW0xGTAXBgNVBAoMEFNwaGVyZW9u
    IElEIFRlY2gxETAPBgNVBAsMCElkZW50aXR5MRUwEwYDVQQDDAxzcGhlcmVvbi5j
    b20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDTPZOWQJQCJRMh1eSB
    HS9LurbxQMgwYHgiip0ioMz3vxNEB/fJ7yt03StY/h3IHNfxfxQ3VSzzqzWlaAmF
    LrOHMOIlwXS8WikUViB1i/IaLd5R5g+eYTA9ReclNnT3+0+1oZIyZ5dHKtWZUIgR
    37ieH0ZvLWydWr7MpqUkSk5yCsl0CMSvbGdjf+eDTgmiYiNVH4HkB3TYahwOjptE
    rib7qwNWP7doXx22WjMxbsnsPdx8I5VtbMlZtrzMbLxKf74HptrNd6ZzQ/0OXDH1
    MkYGu4E/bbVHCJERUXbVnwIDKpoArhSBoE8iroiYuW3aRqsJJuzPinsPp7Q+Uvrn
    vrExAgMBAAGjYDBeMB0GA1UdDgQWBBQpQI0OZ367uIV3MtEQQCt0kvyQRTAfBgNV
    HSMEGDAWgBQpQI0OZ367uIV3MtEQQCt0kvyQRTAPBgNVHRMBAf8EBTADAQH/MAsG
    A1UdDwQEAwIDODANBgkqhkiG9w0BAQsFAAOCAQEAgWlUg9cgIyzM2fyu5yRcAheY
    pQm7dKFDxdzuy2YzNiWXCRAhsT3YDxiTyoBBOCdrA2eYRqkLlFzA1aFVcRhCPobM
    ENgyEeVN7SGlLRZ1b0XbmViVafuG+WCP4Lh9Q14accpsEcOAM98coVAoskrs6HgR
    441AzVJJEaf7NqLv7SjHw/T4meS4mdB+wyLQnrZwRPfPO63kVDZiuiM04OwAhbk5
    3kMxqLt0TV63iimNnjLhmqP+ktXhueWKHqPbwEO4wdkVkQx/W8Y5sk/l/1STsdYE
    AoC+D6BQFQ4qD5dRu4JbNaH78Fhw7wEoDplA6k9R2t39KuqlPJHAanRDsVN1gQ==
    """.trimIndent().replace("\n", "")

internal fun memoryKv(backing: InMemoryKvBackingStorageImpl = InMemoryKvBackingStorageImpl()): KvStore =
    InMemoryKvStoreFactoryImpl(backing).create(
        InMemoryKvStoreConfig(id = "wallet-history-test", scopeBinding = KvStoreScopeBinding.APP),
        execution = null,
    )

internal class SteppingClock(
    private var epochSeconds: Long = 1_793_000_000,
) : Clock {
    override fun now(): Instant = Instant.fromEpochSeconds(epochSeconds)

    fun advance(seconds: Long) {
        epochSeconds += seconds
    }
}

/**
 * Content protection that binds the envelope to its full context, so opening under another record
 * or role fails like the real protectors do.
 */
internal object ContextBoundTestProtector : WalletCredentialBodyProtector {
    private fun context(
        walletUnitId: String,
        credentialRecordId: String,
        credentialInstanceId: String,
        role: WalletCredentialProtectedDocumentRole,
    ) = "$walletUnitId|$credentialRecordId|$credentialInstanceId|${role.name}"

    override suspend fun protect(
        walletUnitId: String,
        credentialRecordId: String,
        credentialInstanceId: String,
        plaintext: ByteArray,
        documentRole: WalletCredentialProtectedDocumentRole,
    ): IdkResult<ByteArray, IdkError> =
        Ok((context(walletUnitId, credentialRecordId, credentialInstanceId, documentRole) + "#" + plaintext.reversedArray().encodeToBase64Url()).encodeToByteArray())

    override suspend fun open(
        walletUnitId: String,
        credentialRecordId: String,
        credentialInstanceId: String,
        protectedBody: ByteArray,
        documentRole: WalletCredentialProtectedDocumentRole,
    ): IdkResult<ByteArray, IdkError> {
        val text = protectedBody.decodeToString()
        val expected = context(walletUnitId, credentialRecordId, credentialInstanceId, documentRole) + "#"
        if (!text.startsWith(expected)) return Err(IdkError.FORBIDDEN_ERROR(message = "context_mismatch"))
        return Ok(text.removePrefix(expected).decodeFromBase64Url().reversedArray())
    }
}

/** Map-backed credential store for history tests; it implements the store contract the history reads. */
internal class TestCredentialStore : WalletCredentialStore {
    val records = linkedMapOf<String, CredentialRecord>()

    /** When set, the next deletions fail with this error and keep the record. */
    var deleteFailure: IdkError? = null

    /** When set, deletions remove the record and then fail with this error (a timeout after the write). */
    var deleteThenFail: IdkError? = null

    /** When set, reads fail with this error. */
    var readFailure: IdkError? = null

    /** When set, a deletion makes every later read fail with this error. */
    var failReadsAfterDelete: IdkError? = null

    override suspend fun putCredential(
        walletUnitId: String,
        record: CredentialRecord,
    ): IdkResult<CredentialRecord, IdkError> {
        records[record.id] = record
        return Ok(record)
    }

    override suspend fun getCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialRecord?, IdkError> =
        readFailure?.let { Err(it) } ?: Ok(records[credentialRecordId]?.takeIf { it.walletUnitId == walletUnitId })

    override suspend fun getMetadata(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialMetadata?, IdkError> = Ok(records[credentialRecordId]?.metadata(Clock.System.now()))

    override suspend fun listMetadata(
        walletUnitId: String,
        filter: CredentialMetadataFilter,
    ): IdkResult<List<CredentialMetadata>, IdkError> =
        Ok(records.values.filter { it.walletUnitId == walletUnitId }.map { it.metadata(Clock.System.now()) })

    override suspend fun findByCredentialTypeRef(
        walletUnitId: String,
        ref: CredentialTypeRef,
    ): IdkResult<List<CredentialMetadata>, IdkError> = Ok(emptyList())

    override suspend fun deleteCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<Boolean, IdkError> {
        deleteFailure?.let { return Err(it) }
        val removed = records.remove(credentialRecordId) != null
        failReadsAfterDelete?.let { readFailure = it }
        deleteThenFail?.let { return Err(it) }
        return Ok(removed)
    }
}

/** Claim values as a wallet would read them from the instance body. */
internal class TestClaimValues(
    private val values: Map<String, Map<String, JsonElement>>,
) : WalletRecordClaimValueSource {
    override suspend fun claimValues(
        walletUnitId: String,
        credentialRecordId: String,
        instanceId: String?,
    ): Map<String, JsonElement>? = values[credentialRecordId]
}

internal val ADL_VALUES: Map<String, JsonElement> =
    mapOf(
        "assessment_result" to JsonPrimitive("Passed with distinction"),
        "level" to JsonPrimitive("Niveau 3"),
        "student_number" to JsonPrimitive("204118"),
    )

internal fun instance(
    credentialRecordId: String,
    id: String,
    sessionId: String,
    validUntil: Instant? = null,
    presentedIn: String? = null,
): CredentialInstance =
    CredentialInstance(
        id = id,
        walletUnitId = UNIT,
        credentialRecordId = credentialRecordId,
        format = CredentialFormat.SD_JWT_VC,
        bodyStorageRef = BodyStorageRef(BodyStorageKind.WALLET_STORE, "credentials/$id"),
        lifecycleState = CredentialLifecycleState.ACTIVE,
        validity = CredentialValidityWindow(validUntil = validUntil),
        bindingRefs =
            listOfNotNull(
                presentedIn?.let {
                    CredentialBindingRef(IdentifierRef(IdentifierType("verifier"), "x509_san_dns:verifier.example"), Instant.fromEpochSeconds(1_793_000_100), "adl", it)
                },
            ),
        issuedAt = Instant.fromEpochSeconds(1_793_000_000),
        issuanceSessionId = sessionId,
        storedAt = Instant.fromEpochSeconds(1_793_000_000),
        updatedAt = Instant.fromEpochSeconds(1_793_000_000),
    )

internal fun adlRecord(
    id: String = "adl",
    instances: List<CredentialInstance>,
    subject: String = "did:example:student-204118",
): CredentialRecord =
    CredentialRecord(
        id = id,
        walletUnitId = UNIT,
        issuerRef = IdentifierRef(IdentifierType("url"), "https://kw1c.example/oid4vci"),
        subjectRefs = listOf(IdentifierRef(IdentifierType("did"), subject)),
        format = CredentialFormat.SD_JWT_VC,
        credentialTypeRefs =
            setOf(
                CredentialTypeRef(
                    CredentialFormat.SD_JWT_VC,
                    CredentialTypeRefKind.SD_JWT_VCT,
                    "https://kw1c.example/adl",
                    CredentialTypeRefSource.ISSUER_METADATA,
                    primary = true,
                ),
            ),
        display =
            CredentialDisplayMetadata(
                issuerDisplay = listOf(CredentialDisplayProperties(name = "Koning Willem I College", logo = CredentialLogoProperties("https://kw1c.example/logo.svg"))),
                credentialDisplay =
                    listOf(
                        CredentialDisplayProperties(
                            name = "ADL achievement",
                            description = "Zorg en welzijn",
                            logo = CredentialLogoProperties("https://kw1c.example/adl.svg"),
                            backgroundColor = "#1f5f9e",
                        ),
                    ),
                claims =
                    listOf(
                        CredentialClaimMetadata(path = listOf(ClaimPathSegment.Property("assessment_result")), display = listOf(CredentialClaimDisplay("Assessment result"))),
                        CredentialClaimMetadata(path = listOf(ClaimPathSegment.Property("level")), display = listOf(CredentialClaimDisplay("Achievement level"))),
                    ),
            ),
        instances = instances,
        issuanceProvenance =
            IssuanceProvenance(
                issuanceSessionId = instances.firstOrNull()?.issuanceSessionId,
                credentialIssuerUrl = "https://kw1c.example/oid4vci",
                credentialConfigurationId = "adl_achievement_sd_jwt",
                issuedAt = Instant.fromEpochSeconds(1_793_000_000),
            ),
        createdAt = Instant.fromEpochSeconds(1_793_000_000),
        updatedAt = Instant.fromEpochSeconds(1_793_000_000),
    )

/**
 * Stands in for the wallet's trust evaluation (trust domains: trusted lists or a federation): a
 * certificate chain is trusted through a trusted list only when its leaf is listed.
 */
internal class TrustedLeaves(
    private val trusted: Set<String>,
    private val blocked: Set<String> = emptySet(),
) : com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver {
    val requests = mutableListOf<com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest>()

    override suspend fun resolve(
        input: com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest,
    ): com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary {
        requests += input
        val leaf = input.clientAuthentication?.certificateChain?.firstOrNull()
        return when (leaf) {
            in blocked ->
                com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary(
                    counterparty = input.counterparty,
                    status = com.sphereon.wallet.interaction.WalletTrustStatus.BLOCKED,
                    diagnostics = listOf("trusted_list_service_withdrawn"),
                )
            in trusted ->
                com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary(
                    counterparty = input.counterparty,
                    status = com.sphereon.wallet.interaction.WalletTrustStatus.TRUSTED,
                    sources =
                        listOf(
                            com.sphereon.wallet.interaction.WalletTrustSource(
                                com.sphereon.wallet.interaction.WalletTrustSourceType.EUDI_TRUSTED_LIST,
                                "https://lotl.example/nl",
                                displayName = "NL trusted list",
                            ),
                        ),
                )
            else ->
                com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary(
                    counterparty = input.counterparty,
                    status = com.sphereon.wallet.interaction.WalletTrustStatus.UNKNOWN,
                    diagnostics = listOf("wallet.interaction.trust.no_matching_anchor"),
                )
        }
    }
}
