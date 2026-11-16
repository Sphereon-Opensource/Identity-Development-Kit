/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import kotlinx.serialization.Serializable

/** Where a block of contact information came from. */
@Serializable
enum class WalletPartySourceKind(
    /** Vouched-for sources are signed or attested by someone other than the party itself. */
    val vouched: Boolean,
    /** Lower wins when two sources give a value for the same field. */
    val precedence: Int,
) {
    /** OpenID Federation entity metadata (`federation_entity`), vouched for by the superior statement. */
    FEDERATION_ENTITY_METADATA(vouched = true, precedence = 10),

    /** OpenID4VCI issuer metadata published in the federation as a signed `openid_credential_issuer` statement. */
    FEDERATION_CREDENTIAL_ISSUER_METADATA(vouched = true, precedence = 20),

    /** Organisation details vouched for by another trust framework the wallet evaluated, such as a trusted list or a trust domain. */
    TRUST_FRAMEWORK(vouched = true, precedence = 30),

    /**
     * Subject fields of the counterparty's X.509 certificate. Only used when the wallet's trust
     * evaluation recognised this very certificate at interaction time, through a trusted list
     * (LoTL/LoTE) or another trust domain of the wallet.
     */
    X509_CERTIFICATE(vouched = true, precedence = 40),

    /**
     * Subject fields of a certificate the wallet's trust evaluation did not recognise, such as a
     * self-signed one or one outside every trusted list. The party could have written these fields
     * itself, so they rank as self-declared.
     */
    X509_CERTIFICATE_UNVERIFIED(vouched = false, precedence = 105),

    /** Client metadata in the relying party's own request. */
    CLIENT_METADATA(vouched = false, precedence = 100),

    /** Credential issuer metadata fetched from the issuer itself. */
    CREDENTIAL_ISSUER_METADATA(vouched = false, precedence = 110),
}

/** True for the kinds that carry a certificate chain. */
val WalletPartySourceKind.certificate: Boolean
    get() = this == WalletPartySourceKind.X509_CERTIFICATE || this == WalletPartySourceKind.X509_CERTIFICATE_UNVERIFIED

/** The contact fields a source can supply. */
@Serializable
enum class WalletPartyField {
    DISPLAY_NAME,
    ORGANIZATION_NAME,
    LEGAL_NAME,
    DESCRIPTION,
    WEBSITE,
    PRIVACY_POLICY,
    TERMS_OF_SERVICE,
    INFORMATION,
    CONTACT,
    LOGO,
    COUNTRY,
    LOCALITY,
    STATE_OR_PROVINCE,
    TRUST_MARK,
    DOMAIN_NAME,
    COMMON_NAME,
    CERTIFICATE_ISSUER,
    VALID_FROM,
    VALID_UNTIL,
}

/** One value as the source gave it, with the protocol's own parameter name. */
@Serializable
data class WalletPartySourceValue(
    val field: WalletPartyField,
    /** The protocol parameter, such as `organization_name`, `client_name` or `subject O`. */
    val parameter: String,
    val value: String,
    val locale: String? = null,
) {
    init {
        require(parameter.isNotBlank()) { "wallet_party_source_parameter_blank" }
        require(value.isNotBlank()) { "wallet_party_source_value_blank" }
    }
}

/** One block of contact information, all from the same source, with when the wallet read it. */
@Serializable
data class WalletPartySource(
    val kind: WalletPartySourceKind,
    /** The attribution in the interaction vocabulary. */
    val attribution: WalletAttributeSourceKind,
    /** Name of who vouches for the source, absent for self-declared sources. */
    val vouchedBy: String? = null,
    val vouchedByIdentifier: String? = null,
    /** The identifier the source describes, such as an entity id, a client id or a certificate thumbprint. */
    val subjectIdentifier: String,
    val readAtEpochSeconds: Long,
    val values: List<WalletPartySourceValue> = emptyList(),
    /** Base64 DER certificates, leaf first, for the certificate source kinds. */
    val certificateChain: List<String> = emptyList(),
) {
    init {
        require(subjectIdentifier.isNotBlank()) { "wallet_party_source_subject_blank" }
        if (kind.vouched) require(!vouchedBy.isNullOrBlank()) { "wallet_party_source_vouched_by_missing" }
        require(certificateChain.isEmpty() || kind.certificate) { "wallet_party_source_chain_not_certificate" }
    }

    /** Sources replace an earlier read of the same kind about the same subject. */
    val sourceKey: String get() = "${kind.name}|$subjectIdentifier"
}

/** Identifier types, as the party store names them. */
object WalletPartyIdentifierTypes {
    const val FEDERATION_ENTITY: String = "oidc_federation_entity"
    const val VERIFIER: String = "verifier"
    const val CREDENTIAL_ISSUER: String = "oid4vci_issuer"
    const val X509: String = "x509"
    const val DID: String = "did"
    const val URL: String = "url"
}

@Serializable
data class WalletPartyIdentifierRecord(
    val type: String,
    val value: String,
    val role: WalletCounterpartyRole? = null,
    val primary: Boolean = false,
    val firstSeenAtEpochSeconds: Long,
    val lastSeenAtEpochSeconds: Long,
) {
    init {
        require(type.isNotBlank() && value.isNotBlank()) { "wallet_party_identifier_blank" }
        require(lastSeenAtEpochSeconds >= firstSeenAtEpochSeconds) { "wallet_party_identifier_seen_order_invalid" }
    }
}

/** Everything the wallet read about one contact, per source. */
@Serializable
data class WalletPartySourceRecord(
    val walletUnitId: String,
    val partyId: String,
    val roles: Set<WalletCounterpartyRole> = emptySet(),
    val identifiers: List<WalletPartyIdentifierRecord> = emptyList(),
    val sources: List<WalletPartySource> = emptyList(),
    val firstSeenAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
) {
    init {
        require(walletUnitId.isNotBlank() && partyId.isNotBlank()) { "wallet_party_source_record_key_blank" }
        require(sources.distinctBy { it.sourceKey }.size == sources.size) { "wallet_party_source_duplicate" }
    }
}

/** What one encounter contributed to a contact. */
@Serializable
data class WalletPartyObservation(
    val walletUnitId: String,
    val partyId: String,
    val role: WalletCounterpartyRole,
    val identifiers: List<WalletPartyIdentifierObservation>,
    val sources: List<WalletPartySource>,
    val observedAtEpochSeconds: Long,
)

@Serializable
data class WalletPartyIdentifierObservation(
    val type: String,
    val value: String,
    val primary: Boolean = false,
)

/** Current contact information per party. Each source replaces its earlier read; identifiers accumulate. */
interface WalletPartySourceStore {
    suspend fun record(observation: WalletPartyObservation): IdkResult<WalletPartySourceRecord, IdkError>

    suspend fun get(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<WalletPartySourceRecord?, IdkError>

    suspend fun list(walletUnitId: String): IdkResult<List<WalletPartySourceRecord>, IdkError>
}

/** A value that may be disputed by another source. */
@Serializable
data class WalletSourcedAlternative(
    val value: String,
    val source: WalletPartySourceKind,
    val parameter: String,
)

/**
 * The value shown for a field: from the highest vouched-for source, else from a self-declared one.
 * [alternatives] lists the other values sources gave; the view marks the value as differing when
 * it is not empty.
 */
@Serializable
data class WalletSourcedValue(
    val value: String,
    val source: WalletPartySourceKind,
    val parameter: String,
    val vouched: Boolean,
    val alternatives: List<WalletSourcedAlternative> = emptyList(),
) {
    val differs: Boolean get() = alternatives.isNotEmpty()
}

/** The logo shown for a contact and the candidates that lost. A null [uri] means the view draws an initial badge. */
@Serializable
data class WalletPartyLogo(
    val uri: String? = null,
    val source: WalletPartySourceKind? = null,
    val vouched: Boolean = false,
    val candidates: List<WalletSourcedAlternative> = emptyList(),
)

/** A contact as the views show it, resolved from its sources with vouched-for values first. */
@Serializable
data class WalletPartyContactProfile(
    val walletUnitId: String,
    val partyId: String,
    val displayName: WalletSourcedValue? = null,
    val legalName: WalletSourcedValue? = null,
    val website: WalletSourcedValue? = null,
    val privacyPolicy: WalletSourcedValue? = null,
    val termsOfService: WalletSourcedValue? = null,
    val information: WalletSourcedValue? = null,
    val contacts: List<WalletSourcedValue> = emptyList(),
    /** Every location a source gave, highest precedence first. */
    val locations: List<WalletSourcedValue> = emptyList(),
    val trustMarks: List<WalletSourcedValue> = emptyList(),
    val logo: WalletPartyLogo = WalletPartyLogo(),
    val roles: Set<WalletCounterpartyRole> = emptySet(),
    val identifiers: List<WalletPartyIdentifierRecord> = emptyList(),
    val sources: List<WalletPartySource> = emptyList(),
    val firstSeenAtEpochSeconds: Long,
    val updatedAtEpochSeconds: Long,
)
