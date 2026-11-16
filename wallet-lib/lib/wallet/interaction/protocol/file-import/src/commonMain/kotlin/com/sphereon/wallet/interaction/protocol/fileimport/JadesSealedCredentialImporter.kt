/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.fileimport

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.Uuid
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialDisplayMetadata
import com.sphereon.wallet.credential.CredentialDisplayProperties
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialReceipt
import com.sphereon.wallet.credential.CredentialReceiptChannel
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialSealStatus
import com.sphereon.wallet.credential.CredentialSealVerifier
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.CredentialValidityWindow
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.RecognisedCredentialProfile
import com.sphereon.wallet.credential.SealChainTrust
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.profile.CredentialProfileRecogniser
import com.sphereon.wallet.credential.profile.CredentialProfileRecognition
import com.sphereon.wallet.credential.profile.CredentialSecuringMechanism
import com.sphereon.wallet.credential.profile.StandardCredentialProfileRecogniser
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletTrustDomainAdmissionOutcome
import com.sphereon.wallet.interaction.WalletTrustStatus
import com.sphereon.wallet.interaction.selfAssertedDisplayNameSource
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull

/**
 * A sealed credential file that passed every check and is ready to be stored. [fileText] is the
 * file exactly as received; it is what the wallet stores and what [receipt] digests.
 */
data class InspectedSealedCredential(
    val fileText: String,
    val credential: JsonObject,
    val issuer: WalletCounterpartySummary,
    val trust: WalletCounterpartyTrustSummary,
    val profile: RecognisedCredentialProfile,
    val seal: CredentialSealStatus,
    val validity: CredentialValidityWindow,
    val issuedAt: Instant?,
    val displayName: String,
    val sha256: String,
)

/**
 * Imports a W3C VCDM credential that arrives as a file sealed with JAdES (ETSI TS 119 182-1) in
 * JWS JSON general serialization with an unencoded payload (RFC 7797, `b64: false`), as the
 * European Commission delivers Europass European Digital Credentials.
 *
 * Checks, in order, and refuses the file with a stable rule identifier at the first failure:
 *  1. the file is a JWS JSON general serialization with exactly one signature, `b64: false` and an
 *     `x5c` chain ([RULE_SERIALIZATION], [RULE_UNENCODED_PAYLOAD]);
 *  2. the seal: the signature over the exact payload with the `x5c` leaf, plus the protected
 *     headers (critical headers, `x5t#S256`, signing time). Certificate chain validation is off
 *     here so the result describes the seal itself ([RULE_SIGNATURE_INVALID], [RULE_SEAL_HEADER_INVALID]);
 *  3. the payload is typed `EuropeanDigitalCredential` ([RULE_EDC_TYPE_MISSING]) and conforms
 *     structurally to ELM EDC 3.3 (the `@context`, an `edc-generic-full` or `edc-accredited` ShaclValidator2017 schema and
 *     subject rules of [StandardCredentialProfileRecogniser]);
 *  4. the validity dates parse. An expired credential is NOT refused: it is stored with its
 *     validity window and reads as expired.
 *
 * Whether the seal certificate chain is trusted is asked of the [WalletCounterpartyTrustResolver]
 * separately and recorded as [CredentialSealStatus.chainTrust]; an untrusted chain does not refuse
 * the file. The seal level reported is [SEAL_LEVEL_BASELINE_B]: archive timestamps and revocation
 * material in the unprotected header are not verified, so no long-term level is ever claimed.
 */
class JadesSealedCredentialImporter internal constructor(
    private val sealVerifier: CredentialSealVerifier,
    private val credentialStore: WalletCredentialStore,
    private val profileRecogniser: CredentialProfileRecogniser,
    private val clock: Clock,
) {
    /**
     * The importer over the wallet's [CredentialSealVerifier]. Checking the seal signature is a
     * key-manager operation, which this holder-facing code never performs itself: the verifier
     * belongs to the wallet's secure-component side.
     */
    constructor(
        sealVerifier: CredentialSealVerifier,
        credentialStore: WalletCredentialStore,
    ) : this(
        sealVerifier = sealVerifier,
        credentialStore = credentialStore,
        profileRecogniser = StandardCredentialProfileRecogniser(),
        clock = Clock.System,
    )

    /** Validates [fileText] and resolves seal chain trust without storing anything. */
    suspend fun inspect(
        fileText: String,
        trustResolver: WalletCounterpartyTrustResolver,
    ): IdkResult<InspectedSealedCredential, IdkError> {
        val envelope = parseEnvelope(fileText).getOrElse { return Err(it) }

        val validation = sealVerifier.verifyJadesSeal(fileText.encodeToByteArray())
        if (!validation.signatureValid) {
            return reject(RULE_SIGNATURE_INVALID, "The JAdES seal signature does not verify over the credential payload with the x5c signing certificate")
        }
        if (!validation.valid) {
            return reject(RULE_SEAL_HEADER_INVALID, "The JAdES seal headers are not acceptable: ${validation.errors.joinToString("; ")}")
        }

        val credential =
            runCatching { Json.parseToJsonElement(envelope.payload) }.getOrNull() as? JsonObject
                ?: return reject(RULE_PAYLOAD_NOT_JSON, "The sealed payload is not a JSON credential object")
        if (StandardCredentialProfileRecogniser.ELM_EDC_TYPE !in stringList(credential["type"])) {
            return reject(
                RULE_EDC_TYPE_MISSING,
                "The sealed credential is not typed ${StandardCredentialProfileRecogniser.ELM_EDC_TYPE}",
            )
        }
        val profile =
            when (val recognition = profileRecogniser.recognise(credential, CredentialSecuringMechanism.JADES_SEAL)) {
                is CredentialProfileRecognition.Recognised -> recognition.profile
                is CredentialProfileRecognition.Rejected -> return reject(recognition.rule, recognition.reason)
                CredentialProfileRecognition.NotApplicable ->
                    return reject(
                        RULE_EDC_TYPE_MISSING,
                        "The sealed credential is not a recognised European Digital Credential",
                    )
            }
        if (profile.id != StandardCredentialProfileRecogniser.ELM_EDC_ID) {
            return reject(RULE_EDC_TYPE_MISSING, "The sealed credential was recognised as ${profile.id}, not as a European Digital Credential")
        }

        val issuerId =
            identifier(credential["issuer"])
                ?: return reject(RULE_ISSUER_MISSING, "The sealed credential names no issuer")
        val validFrom = instantAt(credential, "validFrom", "issuanceDate").getOrElse { return Err(it) }
        val validUntil = instantAt(credential, "validUntil", "expirationDate").getOrElse { return Err(it) }
        val issuedAt = instantAt(credential, "issued", "issuanceDate").getOrElse { return Err(it) }

        val issuerDisplayName = issuerName(credential["issuer"])
        val issuer =
            WalletCounterpartySummary(
                role = WalletCounterpartyRole.ISSUER,
                identifier = issuerId,
                displayName = issuerDisplayName,
                // The name comes from the credential itself; the seal authenticates the file, not this name.
                displayNameSource = selfAssertedDisplayNameSource(issuerDisplayName),
            )
        val trust =
            trustResolver.resolve(
                WalletCounterpartyTrustRequest(
                    counterparty = issuer,
                    protocol = WalletProtocol.CUSTOM,
                    certificateChain = envelope.x5c,
                ),
            )
        val seal =
            CredentialSealStatus(
                signatureValid = true,
                chainTrust = trust.sealChainTrust(),
                trustSource = trust.trustSourceName(),
                signingTime = validation.signingTime,
                level = SEAL_LEVEL_BASELINE_B,
            )
        return Ok(
            InspectedSealedCredential(
                fileText = fileText,
                credential = credential,
                issuer = issuer,
                trust = trust,
                profile = profile,
                seal = seal,
                validity = CredentialValidityWindow(validFrom = validFrom, validUntil = validUntil),
                issuedAt = issuedAt ?: validFrom,
                displayName = displayName(credential),
                sha256 = sha256Hex(fileText),
            ),
        )
    }

    /** Stores an inspected file as a new credential record in [walletUnitId]. */
    suspend fun store(
        walletUnitId: String,
        inspected: InspectedSealedCredential,
    ): IdkResult<CredentialRecord, IdkError> {
        val now = clock.now()
        val recordId = Uuid.v4String()
        val instanceId = Uuid.v4String()
        val instance =
            CredentialInstance(
                id = instanceId,
                walletUnitId = walletUnitId,
                credentialRecordId = recordId,
                format = CredentialFormat.JADES_VC_JSON,
                raw = inspected.fileText,
                bodyStorageRef =
                    BodyStorageRef(
                        kind = BodyStorageKind.WALLET_STORE,
                        path = "wallet-units/$walletUnitId/credentials/$recordId/instances/$instanceId/body",
                    ),
                lifecycleState = CredentialLifecycleState.ACTIVE,
                validity = inspected.validity,
                issuedAt = inspected.issuedAt,
                storedAt = now,
                updatedAt = now,
                receipt =
                    CredentialReceipt(
                        sha256 = inspected.sha256,
                        channel = CredentialReceiptChannel.FILE_IMPORT,
                        profile = inspected.profile,
                        receivedAt = now,
                        seal = inspected.seal,
                    ),
            )
        val record =
            CredentialRecord(
                id = recordId,
                walletUnitId = walletUnitId,
                issuerRef = identifierRef(inspected.issuer.identifier),
                subjectRefs = subjectIds(inspected.credential["credentialSubject"]).map(::identifierRef),
                format = CredentialFormat.JADES_VC_JSON,
                credentialTypeRefs =
                    setOf(
                        CredentialTypeRef(
                            format = CredentialFormat.JADES_VC_JSON,
                            kind = CredentialTypeRefKind.W3C_VC_TYPE,
                            value = StandardCredentialProfileRecogniser.ELM_EDC_TYPE,
                            source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                            primary = true,
                        ),
                    ),
                display =
                    CredentialDisplayMetadata(
                        issuerDisplay = listOfNotNull(inspected.issuer.displayName?.let { CredentialDisplayProperties(name = it) }),
                        credentialDisplay = listOf(CredentialDisplayProperties(name = inspected.displayName)),
                    ),
                instances = listOf(instance),
                createdAt = now,
                updatedAt = now,
            )
        return credentialStore.putCredential(walletUnitId, record)
    }

    private data class SealedEnvelope(
        val payload: String,
        val x5c: List<String>,
    )

    private fun parseEnvelope(fileText: String): IdkResult<SealedEnvelope, IdkError> {
        val root =
            runCatching { Json.parseToJsonElement(fileText) }.getOrNull() as? JsonObject
                ?: return reject(RULE_SERIALIZATION, "The file is not a JSON object")
        if (root.containsKey("protected") || root.containsKey("signature") || root.containsKey("header")) {
            return reject(RULE_SERIALIZATION, "The file is a flattened JWS; a JAdES JSON general serialization is required")
        }
        val payload =
            (root["payload"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotEmpty() }
                ?: return reject(RULE_SERIALIZATION, "The file carries no attached payload")
        val signatures = root["signatures"] as? JsonArray
        if (signatures == null || signatures.size != 1) {
            return reject(RULE_SERIALIZATION, "A JAdES JSON general serialization with exactly one signature is required")
        }
        val signature = signatures.single() as? JsonObject
            ?: return reject(RULE_SERIALIZATION, "The signature entry is not a JSON object")
        val protectedSegment =
            (signature["protected"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: return reject(RULE_SERIALIZATION, "The signature has no protected header")
        if ((signature["signature"] as? JsonPrimitive)?.isString != true) {
            return reject(RULE_SERIALIZATION, "The signature entry has no signature value")
        }
        val header =
            runCatching { Json.parseToJsonElement(protectedSegment.decodeFrom(Encoding.BASE64URL).decodeToString()) }.getOrNull() as? JsonObject
                ?: return reject(RULE_SERIALIZATION, "The protected header is not Base64URL-encoded JSON")
        val b64 = header["b64"] as? JsonPrimitive
        if (b64 == null || b64.isString || b64.booleanOrNull != false) {
            return reject(RULE_UNENCODED_PAYLOAD, "The seal must sign the payload unencoded: the protected header must carry b64 false")
        }
        val x5c = (header["x5c"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf { value -> value.isString }?.content }
        if (x5c.isNullOrEmpty()) {
            return reject(RULE_SERIALIZATION, "The protected header carries no x5c signing certificate chain")
        }
        return Ok(SealedEnvelope(payload = payload, x5c = x5c))
    }

    private fun instantAt(
        credential: JsonObject,
        vararg names: String,
    ): IdkResult<Instant?, IdkError> {
        val name = names.firstOrNull { credential[it] != null } ?: return Ok(null)
        val value = (credential[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: return reject(RULE_VALIDITY_MALFORMED, "The credential $name is not a date-time string")
        return parseInstant(value)?.let { Ok(it) }
            ?: reject(RULE_VALIDITY_MALFORMED, "The credential $name '$value' is not an ISO 8601 date-time")
    }

    private fun parseInstant(value: String): Instant? =
        runCatching { Instant.parse(value) }.getOrNull()
            ?: value.takeIf { DATE_ONLY.matches(it) }?.let { runCatching { Instant.parse("${it}T00:00:00Z") }.getOrNull() }

    private fun WalletCounterpartyTrustSummary.sealChainTrust(): SealChainTrust =
        when {
            status == WalletTrustStatus.TRUSTED -> SealChainTrust.TRUSTED
            status == WalletTrustStatus.BLOCKED || status == WalletTrustStatus.WARNING -> SealChainTrust.UNTRUSTED
            domainAdmission?.outcome == WalletTrustDomainAdmissionOutcome.NOT_ADMITTED -> SealChainTrust.UNTRUSTED
            else -> SealChainTrust.NOT_EVALUATED
        }

    private fun WalletCounterpartyTrustSummary.trustSourceName(): String? =
        if (status != WalletTrustStatus.TRUSTED) {
            null
        } else {
            domainAdmission?.admittingDomain ?: sources.firstOrNull()?.let { it.displayName ?: it.identifier }
        }

    private fun displayName(credential: JsonObject): String =
        languageString((credential["displayParameter"] as? JsonObject)?.get("title"))
            ?: languageString(credential["name"])
            ?: languageString(credential["title"])
            ?: DEFAULT_DISPLAY_NAME

    private fun issuerName(element: JsonElement?): String? =
        (element as? JsonObject)?.let { issuer -> languageString(issuer["legalName"]) ?: languageString(issuer["name"]) }

    /** A plain string, a language map such as `{"en": "..."}`, or a list of either; English is preferred. */
    private fun languageString(element: JsonElement?): String? =
        when (element) {
            is JsonPrimitive -> element.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }
            is JsonObject -> {
                val preferred = element["en"] ?: element["@value"] ?: element.values.firstOrNull()
                languageString(preferred)
            }
            is JsonArray -> element.firstNotNullOfOrNull { languageString(it) }
            else -> null
        }

    private fun identifier(element: JsonElement?): String? =
        when (element) {
            is JsonPrimitive -> element.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotBlank() }
            is JsonObject -> identifier(element["id"])
            else -> null
        }

    private fun subjectIds(element: JsonElement?): List<String> =
        when (element) {
            is JsonObject -> listOfNotNull(identifier(element["id"]))
            is JsonArray -> element.mapNotNull { (it as? JsonObject)?.let { subject -> identifier(subject["id"]) } }
            else -> emptyList()
        }

    private fun identifierRef(value: String): IdentifierRef =
        IdentifierRef(type = if (value.startsWith("did:")) IdentifierType.DID else IdentifierType(URI_IDENTIFIER_TYPE), value = value)

    private fun stringList(element: JsonElement?): List<String> =
        when (element) {
            is JsonArray -> element.mapNotNull { (it as? JsonPrimitive)?.takeIf { value -> value.isString }?.content }
            is JsonPrimitive -> listOfNotNull(element.takeIf { it.isString }?.content)
            else -> emptyList()
        }

    private fun sha256Hex(text: String): String =
        hash(text.encodeToByteArray(), DigestAlg.SHA256).joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }

    private fun <V> reject(
        rule: String,
        reason: String,
    ): IdkResult<V, IdkError> =
        Err(
            IdkError(
                code = REJECTION_CODE,
                message = IdkError.Message(i18nKey = REJECTION_I18N_KEY, defaultMessage = reason),
                category = ErrorCategory.VALIDATION,
                meta = mapOf(REJECTION_RULE_META to rule),
            ),
        )

    companion object {
        const val SEAL_LEVEL_BASELINE_B: String = "B-B"

        const val REJECTION_CODE: String = "SEALED_CREDENTIAL_REJECTED"
        const val REJECTION_I18N_KEY: String = "com.sphereon.wallet.file_import.rejected"

        /** [IdkError.meta] key holding the stable identifier of the rule a refused file broke. */
        const val REJECTION_RULE_META: String = "rule"

        const val RULE_SERIALIZATION: String = "jades.serialization"
        const val RULE_UNENCODED_PAYLOAD: String = "jades.unencoded_payload"
        const val RULE_SIGNATURE_INVALID: String = "jades.signature_invalid"
        const val RULE_SEAL_HEADER_INVALID: String = "jades.header_invalid"
        const val RULE_PAYLOAD_NOT_JSON: String = "credential.payload_not_json"
        const val RULE_EDC_TYPE_MISSING: String = "elm.type"
        const val RULE_ISSUER_MISSING: String = "credential.issuer_missing"
        const val RULE_VALIDITY_MALFORMED: String = "credential.validity_malformed"

        private const val DEFAULT_DISPLAY_NAME = "European Digital Credential"
        private const val URI_IDENTIFIER_TYPE = "uri"
        private val DATE_ONLY = Regex("""\d{4}-\d{2}-\d{2}""")
    }
}

/** The stable rule identifier of a refused sealed credential file, when [this] is such a refusal. */
val IdkError.sealedCredentialRejectionRule: String?
    get() = meta[JadesSealedCredentialImporter.REJECTION_RULE_META] as? String
