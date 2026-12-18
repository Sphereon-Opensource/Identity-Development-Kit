/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletAuthorizationDecisionProjection
import com.sphereon.wallet.interaction.WalletCounterpartyOrganisation
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletInteractionFlowKind
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletSecurityAssurance
import com.sphereon.wallet.interaction.WalletTrustChain
import com.sphereon.wallet.interaction.WalletTrustSource
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.serialization.Serializable

/**
 * What one interaction record is about. A record is written once, when the interaction or the
 * lifecycle event ends, and is never updated. Later facts are new records that refer back.
 */
@Serializable
enum class WalletInteractionRecordKind {
    /** A credential was received and stored. */
    RECEIVED,

    /** Credentials were presented to a relying party. */
    SHARED,

    /** The holder declined an offer or a request. */
    DECLINED,

    /** The interaction ended in an error. */
    FAILED,

    /** The wallet observed a status change of a held credential (revoked, suspended, valid again). */
    STATUS_CHANGED,

    /** A held credential reached the end of its validity period. */
    EXPIRED,

    /** The issuer delivered a new version of a held credential. */
    REFRESHED,

    /** The holder deleted a credential. */
    DELETED,

    /** Reserved: an attended (proximity) check such as ISO/IEC 18013-5 device engagement. */
    ATTENDED_CHECK,

    /** Reserved: the holder signed in to a relying party with the wallet. */
    SIGN_IN,

    /** Reserved: the holder approved a request that is not a credential presentation. */
    APPROVAL,

    /** Reserved: the holder signed a document. */
    DOCUMENT_SIGNING,
}

/** The result the wallet observed. It never states what the counterparty did afterwards unless the protocol reported it. */
@Serializable
enum class WalletRecordOutcome {
    /** Received credentials were stored in the wallet. */
    STORED,

    /** The presentation was delivered and the protocol reported acceptance or no error. */
    DELIVERED,

    DECLINED,
    CANCELLED,
    FAILED,
    REFUSED,
    UNCONFIRMED,
    REVOKED,
    SUSPENDED,

    /** A credential that was revoked or suspended became valid again. */
    REINSTATED,
    EXPIRED,

    /** The new version replaces the previous one. */
    REPLACED,
    REMOVED,

    /** Reserved kinds that complete successfully, such as a sign-in or an attended check. */
    COMPLETED,
}

/** How the interaction reached this wallet, as the wallet itself observed it. Never how a link reached the person. */
@Serializable
enum class WalletRecordEntryKind {
    QR_CODE,
    LINK,
    NFC,
    BLE,
    WIFI_AWARE,
    /** A platform credential API or an application handed the request to the wallet. */
    APPLICATION,
    /** The wallet detected the event itself, for example during a status check. */
    WALLET,
}

@Serializable
data class WalletRecordEntry(
    val kind: WalletRecordEntryKind,
    /** The URI scheme of a scanned or opened request, such as `openid4vp` or `https`. */
    val scheme: String? = null,
)

/** Who approved the interaction, when the wallet knows it. */
@Serializable
data class WalletRecordApprover(
    /** Stable principal reference of the approving person. */
    val principal: String,
    val displayName: String? = null,
    /** The party the approver acted for, when the approval was a representation. */
    val representedParty: String? = null,
    val assurance: WalletSecurityAssurance? = null,
    /** Reference of the authorization decision that admitted the action, when one was recorded. */
    val decisionId: String? = null,
) {
    init {
        require(principal.isNotBlank()) { "wallet_record_approver_principal_blank" }
    }
}

/** Counterparty as the wallet saw it at the time; [partyId] links to the contact. */
@Serializable
data class WalletRecordCounterparty(
    val role: WalletCounterpartyRole,
    /** The protocol identifier, such as a client id or a credential issuer URL. */
    val identifier: String,
    /** Stable party id of the contact, when the encounter was resolved. */
    val partyId: String? = null,
    val displayName: String? = null,
    val displayNameSource: WalletAttributeSourceKind? = null,
    val logoUri: String? = null,
) {
    init {
        require(identifier.isNotBlank()) { "wallet_record_counterparty_identifier_blank" }
        require(partyId == null || partyId.isNotBlank()) { "wallet_record_counterparty_party_id_blank" }
    }
}

/** The request purpose the relying party gave, in its own words. */
@Serializable
data class WalletRecordPurpose(
    val text: String,
    val lang: String? = null,
    /** Registered intended use, when the purpose came from a registration. */
    val intendedUseIdentifier: String? = null,
    val source: WalletAttributeSourceKind = WalletAttributeSourceKind.SELF_ASSERTED,
) {
    init {
        require(text.isNotBlank()) { "wallet_record_purpose_blank" }
    }
}

/** The trust evaluation that ran for this interaction. */
@Serializable
data class WalletRecordTrustPath(
    val status: WalletTrustStatus,
    val chain: WalletTrustChain? = null,
    val sources: List<WalletTrustSource> = emptyList(),
    /** The trust domain that admitted the counterparty, when one did. */
    val admittingDomain: String? = null,
    val organisation: WalletCounterpartyOrganisation? = null,
)

/** Where the logo on a card face came from, highest precedence first. */
@Serializable
enum class WalletCardLogoSource {
    /** The credential configuration display in the issuer metadata. */
    CREDENTIAL_CONFIGURATION,

    /** The issuer display in the issuer metadata. */
    ISSUER,
}

/** Card face and branding at the time of the record. */
@Serializable
data class WalletRecordCardFace(
    val name: String,
    val description: String? = null,
    val issuerName: String? = null,
    val logoUri: String? = null,
    val logoAltText: String? = null,
    val logoSource: WalletCardLogoSource? = null,
    val backgroundColor: String? = null,
    val backgroundImageUri: String? = null,
    val textColor: String? = null,
    val locale: String? = null,
) {
    init {
        require(name.isNotBlank()) { "wallet_record_card_face_name_blank" }
    }
}

/** One claim that moved in the interaction. Its value is in [WalletRecordClaims.sealedValues]. */
@Serializable
data class WalletRecordClaim(
    /** Claim path segments as strings; array indexes are written as decimal strings and wildcards as `*`. */
    val path: List<String>,
    val label: String? = null,
    /** The issuer's name for the claim per language tag, as declared when the record was written. */
    val labels: Map<String, String> = emptyMap(),
) {
    init {
        require(path.isNotEmpty()) { "wallet_record_claim_path_empty" }
    }
}

/** How the claim values of a record are kept. */
@Serializable
enum class WalletRecordValueCapture {
    /** The values are encrypted with the wallet's content protection and stored in [WalletRecordClaims.sealedValues]. */
    SEALED,

    /** The wallet could not read the values when the record was written; only the claim names are kept. */
    NOT_CAPTURED,
}

/**
 * The received or disclosed claims of one credential. Values are encrypted all together, so a
 * reader shows or hides every value at once.
 */
@Serializable
data class WalletRecordClaims(
    val claims: List<WalletRecordClaim> = emptyList(),
    val capture: WalletRecordValueCapture = WalletRecordValueCapture.NOT_CAPTURED,
    /** Base64url of the protected JSON object that maps each claim path (joined with `/`) to its value. */
    val sealedValues: String? = null,
) {
    init {
        require((capture == WalletRecordValueCapture.SEALED) == (sealedValues != null)) { "wallet_record_claims_capture_mismatch" }
    }
}

/** One issued copy of a credential version, as the record knew it. */
@Serializable
data class WalletRecordCredentialInstance(
    val instanceId: String,
    val issuedAtEpochSeconds: Long? = null,
    val validFromEpochSeconds: Long? = null,
    val validUntilEpochSeconds: Long? = null,
) {
    init {
        require(instanceId.isNotBlank()) { "wallet_record_instance_id_blank" }
    }
}

/** A credential involved in the record, with its snapshot at that time. */
@Serializable
data class WalletRecordCredential(
    val credentialRecordId: String,
    /** The instances the record is about: the new ones on receive and refresh, the presented ones on share. */
    val instances: List<WalletRecordCredentialInstance> = emptyList(),
    val face: WalletRecordCardFace? = null,
    val format: String? = null,
    /** SD-JWT VC types, mdoc doctypes or W3C types. */
    val credentialTypes: List<String> = emptyList(),
    val credentialConfigurationId: String? = null,
    val claims: WalletRecordClaims = WalletRecordClaims(),
    /**
     * Hex SHA-256 over the issuer, the credential configuration and the subject binding. Every
     * version an issuer delivers of the same card to the same holder carries the same value, also
     * when the wallet stored the new version under a new credential record. Absent when the wallet
     * did not know all three.
     */
    val lineage: String? = null,
) {
    init {
        require(credentialRecordId.isNotBlank()) { "wallet_record_credential_id_blank" }
    }
}

@Serializable
enum class WalletCredentialStatusValue {
    VALID,
    REVOKED,
    SUSPENDED,
    UNKNOWN,
}

/** A status transition the wallet observed during a status check. */
@Serializable
data class WalletRecordStatusChange(
    val from: WalletCredentialStatusValue,
    val to: WalletCredentialStatusValue,
    /** The status list or status reference that reported the change. */
    val statusReference: String? = null,
    val statusIndex: Long? = null,
    /** When the wallet saw the new status; the record does not claim when the issuer changed it. */
    val observedAtEpochSeconds: Long,
) {
    init {
        require(from != to) { "wallet_record_status_change_unchanged" }
    }
}

/** Protocol facts, shown collapsed under technical details. */
@Serializable
data class WalletRecordTechnicalDetails(
    val protocol: WalletProtocol? = null,
    val flowKind: WalletInteractionFlowKind? = null,
    /** The interaction session that produced the record. */
    val sessionId: String? = null,
    /** The relying party client id with its prefix, for presentations. */
    val clientId: String? = null,
    val clientIdScheme: String? = null,
    /** Identifiers of the queried credentials (DCQL credential query ids). */
    val queryIds: List<String> = emptyList(),
    val requestUri: String? = null,
    val responseUri: String? = null,
    val credentialIssuer: String? = null,
    val credentialConfigurationIds: List<String> = emptyList(),
    /** Error code of a failed interaction. */
    val errorCode: String? = null,
)

/** Links from the record to the rest of the wallet. */
@Serializable
data class WalletRecordReferences(
    val partyId: String? = null,
    /** Earlier records this record follows on, such as the receive record of a presented instance. */
    val previousRecordIds: List<String> = emptyList(),
)

/** The sealed content of one interaction record. */
@Serializable
data class WalletInteractionRecord(
    val recordId: String,
    val walletUnitId: String,
    val kind: WalletInteractionRecordKind,
    val occurredAtEpochSeconds: Long,
    val outcome: WalletRecordOutcome,
    val counterparty: WalletRecordCounterparty? = null,
    val credentials: List<WalletRecordCredential> = emptyList(),
    val purpose: WalletRecordPurpose? = null,
    val trust: WalletRecordTrustPath? = null,
    val entry: WalletRecordEntry? = null,
    val approver: WalletRecordApprover? = null,
    val statusChange: WalletRecordStatusChange? = null,
    /** The recipient-safe authorization decision that admitted the interaction, when one was recorded. */
    val decision: WalletAuthorizationDecisionProjection? = null,
    val technical: WalletRecordTechnicalDetails = WalletRecordTechnicalDetails(),
    val references: WalletRecordReferences = WalletRecordReferences(),
) {
    companion object {
        const val NOT_SENT = "oid4vp.delivery.v1.not_sent"
        const val REFUSED = "oid4vp.delivery.v1.refused"
        const val UNCONFIRMED = "oid4vp.delivery.v1.unconfirmed"
    }

    val provenNotSent: Boolean
        get() = kind == WalletInteractionRecordKind.FAILED && outcome == WalletRecordOutcome.FAILED && technical.errorCode == NOT_SENT

    val deliveryOutcome: WalletRecordOutcome
        get() {
            if (kind != WalletInteractionRecordKind.FAILED || outcome != WalletRecordOutcome.FAILED) return outcome
            return when (technical.errorCode) {
                REFUSED -> WalletRecordOutcome.REFUSED
                UNCONFIRMED -> WalletRecordOutcome.UNCONFIRMED
                else -> outcome
            }
        }

    init {
        require(recordId.isNotBlank()) { "wallet_record_id_blank" }
        require(walletUnitId.isNotBlank()) { "wallet_record_wallet_unit_blank" }
        require(occurredAtEpochSeconds >= 0) { "wallet_record_time_invalid" }
        require(counterparty?.partyId == null || references.partyId == null || references.partyId == counterparty.partyId) {
            "wallet_record_party_reference_mismatch"
        }
        if (kind == WalletInteractionRecordKind.STATUS_CHANGED) {
            require(statusChange != null) { "wallet_record_status_change_missing" }
        }
        require(credentials.distinctBy { it.credentialRecordId }.size == credentials.size) { "wallet_record_credentials_duplicate" }
    }

    val partyId: String? get() = references.partyId ?: counterparty?.partyId
}

/** The integrity seal of a record in its wallet unit's chain. */
@Serializable
data class WalletRecordSeal(
    /** Position in the wallet unit's chain, starting at 1. */
    val sequence: Long,
    /** Hex SHA-256 of the previous record, or the genesis value for the first record. */
    val previousHash: String,
    /** Hex SHA-256 over sequence, previous hash and the canonical record content. */
    val recordHash: String,
    val sealedAtEpochSeconds: Long,
) {
    init {
        require(sequence >= 1) { "wallet_record_seal_sequence_invalid" }
        require(previousHash.isNotBlank() && recordHash.isNotBlank()) { "wallet_record_seal_hash_blank" }
    }
}

@Serializable
data class WalletSealedInteractionRecord(
    val record: WalletInteractionRecord,
    val seal: WalletRecordSeal,
)
