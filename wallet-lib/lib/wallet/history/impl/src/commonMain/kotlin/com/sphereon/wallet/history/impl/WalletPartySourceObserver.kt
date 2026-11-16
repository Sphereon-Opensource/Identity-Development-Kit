/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.encodeToHex
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.crypto.core.x509.certificateFromDer
import com.sphereon.wallet.history.WalletPartyField
import com.sphereon.wallet.history.WalletPartyIdentifierObservation
import com.sphereon.wallet.history.certificate
import com.sphereon.wallet.history.WalletPartyIdentifierTypes
import com.sphereon.wallet.history.WalletPartyObservation
import com.sphereon.wallet.history.WalletPartySource
import com.sphereon.wallet.history.WalletPartySourceKind
import com.sphereon.wallet.history.WalletPartySourceValue
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletAttributedString
import com.sphereon.wallet.interaction.WalletCounterpartyClientAuthentication
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletInteractionState
import com.sphereon.wallet.interaction.WalletTrustChainHopPosition
import com.sphereon.wallet.interaction.WalletTrustChainLinks
import com.sphereon.wallet.interaction.WalletTrustSourceType
import com.sphereon.wallet.interaction.WalletTrustStatus

/**
 * Turns what the interaction already evaluated (trust result, protocol metadata, the authenticated
 * client certificate) into per-source contact information. Nothing is fetched here; every value
 * is something the wallet read during the interaction.
 */
class WalletPartySourceObserver {
    fun observe(
        state: WalletInteractionState,
        observedAtEpochSeconds: Long,
    ): WalletPartyObservation? {
        val counterparty = state.counterparty ?: state.credentialOffer?.issuer ?: return null
        val partyId = counterparty.partyId ?: state.counterpartyEncounter?.counterparty?.partyId ?: return null
        val sources = mutableListOf<WalletPartySource>()
        federationSource(state, counterparty, observedAtEpochSeconds)?.let(sources::add)
        trustFrameworkSource(state, counterparty, observedAtEpochSeconds)?.let(sources::add)
        certificateSource(state, observedAtEpochSeconds)?.let(sources::add)
        selfDeclaredSource(counterparty, observedAtEpochSeconds)?.let(sources::add)
        return WalletPartyObservation(
            walletUnitId = state.walletUnitId,
            partyId = partyId,
            role = counterparty.role,
            identifiers = identifiers(state, counterparty, sources),
            sources = sources.distinctBy { it.sourceKey },
            observedAtEpochSeconds = observedAtEpochSeconds,
        )
    }

    private fun federationSource(
        state: WalletInteractionState,
        counterparty: WalletCounterpartySummary,
        at: Long,
    ): WalletPartySource? {
        val trust = state.trust ?: return null
        // Federation metadata is only vouched for when the trust evaluation resolved the chain to a configured anchor.
        if (trust.status != WalletTrustStatus.TRUSTED) return null
        if (trust.sources.none { it.type == WalletTrustSourceType.OPENID_FEDERATION }) return null
        val chain = trust.trustChain?.takeIf { it.links == WalletTrustChainLinks.VERIFIED } ?: return null
        val organisation = trust.organisation
        val leaf = chain.hops.firstOrNull { it.position == WalletTrustChainHopPosition.LEAF }
        val superior = chain.hops.firstOrNull { it.position != WalletTrustChainHopPosition.LEAF }
        val vouchedBy = organisation?.attestedBy ?: leaf?.assertedBy ?: superior?.displayName ?: superior?.identifier ?: return null
        val values =
            buildList {
                organisation?.name?.let { add(WalletPartySourceValue(WalletPartyField.ORGANIZATION_NAME, "organization_name", it)) }
                organisation?.legalName?.let { add(WalletPartySourceValue(WalletPartyField.LEGAL_NAME, "organization_name", it)) }
                organisation?.website?.let { add(WalletPartySourceValue(WalletPartyField.WEBSITE, "organization_uri", it)) }
                organisation?.privacyPolicy?.let { add(WalletPartySourceValue(WalletPartyField.PRIVACY_POLICY, "policy_uri", it)) }
                organisation?.contactPage?.let { add(WalletPartySourceValue(WalletPartyField.INFORMATION, "information_uri", it)) }
                organisation?.contacts?.forEach { add(WalletPartySourceValue(WalletPartyField.CONTACT, "contacts", it)) }
                organisation?.logoUri?.let { add(WalletPartySourceValue(WalletPartyField.LOGO, "logo_uri", it)) }
                chain.trustMarks.forEach { add(WalletPartySourceValue(WalletPartyField.TRUST_MARK, "trust_marks", it)) }
            }.distinct()
        if (values.isEmpty()) return null
        return WalletPartySource(
            kind = WalletPartySourceKind.FEDERATION_ENTITY_METADATA,
            attribution = WalletAttributeSourceKind.SUPERIOR_ATTESTED,
            vouchedBy = vouchedBy,
            vouchedByIdentifier = superior?.identifier,
            subjectIdentifier = leaf?.identifier ?: counterparty.identifier,
            readAtEpochSeconds = at,
            values = values,
        )
    }

    /** Organisation facts vouched for by a trust framework other than a federation, such as a trusted list. */
    private fun trustFrameworkSource(
        state: WalletInteractionState,
        counterparty: WalletCounterpartySummary,
        at: Long,
    ): WalletPartySource? {
        // Only a trust evaluation that recognised the counterparty vouches for anything.
        val trust = state.trust?.takeIf { it.status == WalletTrustStatus.TRUSTED } ?: return null
        val detail = counterparty.detail
        val attested =
            listOfNotNull(
                detail?.legalName?.let { it to (WalletPartyField.LEGAL_NAME to "legal_name") },
                detail?.websiteUri?.let { it to (WalletPartyField.WEBSITE to "website") },
                detail?.privacyPolicyUri?.let { it to (WalletPartyField.PRIVACY_POLICY to "policy_uri") },
                detail?.contactEmail?.let { it to (WalletPartyField.CONTACT to "contact_email") },
                detail?.contactPhone?.let { it to (WalletPartyField.CONTACT to "contact_phone") },
                detail?.jurisdiction?.let { it to (WalletPartyField.COUNTRY to "jurisdiction") },
            ).filter { (value, _) -> value.vouched() && value.source.kind != WalletAttributeSourceKind.ACCESS_CERTIFICATE }
        val organisation = trust.organisation?.takeIf { trust.sources.none { it.type == WalletTrustSourceType.OPENID_FEDERATION } }
        if (attested.isEmpty() && organisation == null) return null
        val vouchedBy = attested.firstNotNullOfOrNull { it.first.source.authority } ?: organisation?.attestedBy ?: return null
        val values =
            buildList {
                attested.forEach { (value, field) -> add(WalletPartySourceValue(field.first, field.second, value.value)) }
                organisation?.name?.let { add(WalletPartySourceValue(WalletPartyField.ORGANIZATION_NAME, "name", it)) }
                organisation?.legalName?.let { add(WalletPartySourceValue(WalletPartyField.LEGAL_NAME, "legal_name", it)) }
                organisation?.website?.let { add(WalletPartySourceValue(WalletPartyField.WEBSITE, "website", it)) }
                organisation?.privacyPolicy?.let { add(WalletPartySourceValue(WalletPartyField.PRIVACY_POLICY, "privacy_policy", it)) }
                organisation?.contacts?.forEach { add(WalletPartySourceValue(WalletPartyField.CONTACT, "contacts", it)) }
                organisation?.logoUri?.let { add(WalletPartySourceValue(WalletPartyField.LOGO, "logo_uri", it)) }
            }.distinct()
        if (values.isEmpty()) return null
        return WalletPartySource(
            kind = WalletPartySourceKind.TRUST_FRAMEWORK,
            attribution = attested.firstOrNull()?.first?.source?.kind ?: WalletAttributeSourceKind.SUPERIOR_ATTESTED,
            vouchedBy = vouchedBy,
            vouchedByIdentifier = attested.firstNotNullOfOrNull { it.first.source.authorityIdentifier },
            subjectIdentifier = counterparty.identifier,
            readAtEpochSeconds = at,
            values = values,
        )
    }

    private fun certificateSource(
        state: WalletInteractionState,
        at: Long,
    ): WalletPartySource? {
        val trust = state.trust
        val authentication = trust?.clientAuthentication
        val chain = authentication?.certificateChain.orEmpty()
        val leaf = chain.firstOrNull() ?: return null
        val certificate = runCatching { certificateFromDer(leaf.decodeFromBase64()) }.getOrNull() ?: return null
        val subject = parseDistinguishedName(certificate.subjectDN)
        val issuer = parseDistinguishedName(certificate.issuerDN)
        val values =
            buildList {
                subject["O"]?.let { add(WalletPartySourceValue(WalletPartyField.ORGANIZATION_NAME, "subject O", it)) }
                subject["C"]?.let { add(WalletPartySourceValue(WalletPartyField.COUNTRY, "subject C", it)) }
                subject["L"]?.let { add(WalletPartySourceValue(WalletPartyField.LOCALITY, "subject L", it)) }
                subject["ST"]?.let { add(WalletPartySourceValue(WalletPartyField.STATE_OR_PROVINCE, "subject ST", it)) }
                subject["CN"]?.let { add(WalletPartySourceValue(WalletPartyField.COMMON_NAME, "subject CN", it)) }
                certificate.subjectAlternativeNames?.dnsNames?.forEach {
                    add(WalletPartySourceValue(WalletPartyField.DOMAIN_NAME, "subjectAltName dNSName", it))
                }
                (issuer["CN"] ?: issuer["O"])?.let { add(WalletPartySourceValue(WalletPartyField.CERTIFICATE_ISSUER, "issuer", it)) }
                add(WalletPartySourceValue(WalletPartyField.VALID_FROM, "notBefore", certificate.notBefore.toString()))
                add(WalletPartySourceValue(WalletPartyField.VALID_UNTIL, "notAfter", certificate.notAfter.toString()))
            }
        // The subject fields count as vouched for only when the wallet's trust evaluation recognised this
        // very certificate (an X.509 client identifier) through its trust domains, such as a trusted list.
        // A self-signed certificate, or one outside every trusted list, says no more than the party's own
        // metadata.
        // Who vouches is the trusted list, federation or trust domain that admitted the party, never a
        // name read from the counterparty's own certificate.
        val admittedBy = trust?.takeIf { it.status == WalletTrustStatus.TRUSTED && authentication?.scheme in X509_CLIENT_ID_SCHEMES }?.admittedBy()
        if (admittedBy == null) {
            return WalletPartySource(
                kind = WalletPartySourceKind.X509_CERTIFICATE_UNVERIFIED,
                attribution = WalletAttributeSourceKind.SELF_ASSERTED,
                subjectIdentifier = certificateThumbprint(leaf),
                readAtEpochSeconds = at,
                values = values,
                certificateChain = chain,
            )
        }
        return WalletPartySource(
            kind = WalletPartySourceKind.X509_CERTIFICATE,
            attribution = WalletAttributeSourceKind.ACCESS_CERTIFICATE,
            vouchedBy = admittedBy.first,
            vouchedByIdentifier = admittedBy.second,
            subjectIdentifier = certificateThumbprint(leaf),
            readAtEpochSeconds = at,
            values = values,
            certificateChain = chain,
        )
    }

    private fun selfDeclaredSource(
        counterparty: WalletCounterpartySummary,
        at: Long,
    ): WalletPartySource? {
        val verifier = counterparty.role == WalletCounterpartyRole.VERIFIER
        val kind = if (verifier) WalletPartySourceKind.CLIENT_METADATA else WalletPartySourceKind.CREDENTIAL_ISSUER_METADATA
        val detail = counterparty.detail
        val selfAsserted = counterparty.displayNameSource?.kind == WalletAttributeSourceKind.SELF_ASSERTED
        val values =
            buildList {
                if (selfAsserted) {
                    counterparty.displayName?.let { add(WalletPartySourceValue(WalletPartyField.DISPLAY_NAME, if (verifier) "client_name" else "display[].name", it)) }
                }
                if (counterparty.displayNameSource == null || selfAsserted) {
                    counterparty.logoUri?.let { add(WalletPartySourceValue(WalletPartyField.LOGO, if (verifier) "logo_uri" else "display[].logo.uri", it)) }
                }
                counterparty.localizedBranding.forEach { branding ->
                    branding.description?.let { add(WalletPartySourceValue(WalletPartyField.DESCRIPTION, "display[].description", it, branding.locale)) }
                }
                detail?.websiteUri?.selfAsserted()?.let { add(WalletPartySourceValue(WalletPartyField.WEBSITE, "client_uri", it)) }
                detail?.privacyPolicyUri?.selfAsserted()?.let { add(WalletPartySourceValue(WalletPartyField.PRIVACY_POLICY, "policy_uri", it)) }
                detail?.contactEmail?.selfAsserted()?.let { add(WalletPartySourceValue(WalletPartyField.CONTACT, "contacts", it)) }
                detail?.contactPhone?.selfAsserted()?.let { add(WalletPartySourceValue(WalletPartyField.CONTACT, "contacts", it)) }
                detail?.legalName?.selfAsserted()?.let { add(WalletPartySourceValue(WalletPartyField.LEGAL_NAME, "legal_name", it)) }
                counterparty.metadata["tos_uri"]?.let { add(WalletPartySourceValue(WalletPartyField.TERMS_OF_SERVICE, "tos_uri", it)) }
            }.distinct()
        if (values.isEmpty()) return null
        return WalletPartySource(
            kind = kind,
            attribution = WalletAttributeSourceKind.SELF_ASSERTED,
            subjectIdentifier = counterparty.identifier,
            readAtEpochSeconds = at,
            values = values,
        )
    }

    private fun identifiers(
        state: WalletInteractionState,
        counterparty: WalletCounterpartySummary,
        sources: List<WalletPartySource>,
    ): List<WalletPartyIdentifierObservation> =
        buildList {
            val primaryType =
                when {
                    counterparty.identifier.startsWith("did:") -> WalletPartyIdentifierTypes.DID
                    counterparty.role == WalletCounterpartyRole.VERIFIER -> WalletPartyIdentifierTypes.VERIFIER
                    else -> WalletPartyIdentifierTypes.CREDENTIAL_ISSUER
                }
            add(WalletPartyIdentifierObservation(primaryType, counterparty.identifier, primary = true))
            state.trust?.trustChain?.hops?.firstOrNull { it.position == WalletTrustChainHopPosition.LEAF }?.let { leaf ->
                add(WalletPartyIdentifierObservation(WalletPartyIdentifierTypes.FEDERATION_ENTITY, leaf.identifier))
            }
            state.trust?.clientAuthentication?.takeIf { it.scheme == "decentralized_identifier" }?.let {
                add(WalletPartyIdentifierObservation(WalletPartyIdentifierTypes.DID, it.identifier))
            }
            sources.firstOrNull { it.kind.certificate }?.let {
                add(WalletPartyIdentifierObservation(WalletPartyIdentifierTypes.X509, it.subjectIdentifier))
            }
            counterparty.metadata["response_uri"]?.let { add(WalletPartyIdentifierObservation(WalletPartyIdentifierTypes.URL, it)) }
        }.distinctBy { it.type to it.value }
}

/**
 * The name and identifier of what admitted the party in this evaluation: the first trust source
 * other than a remembered user decision, otherwise the admitting trust domain.
 */
private fun WalletCounterpartyTrustSummary.admittedBy(): Pair<String, String>? {
    sources
        .firstOrNull { it.type != WalletTrustSourceType.REMEMBERED_USER_DECISION }
        ?.let { return (it.displayName?.takeIf(String::isNotBlank) ?: it.identifier) to it.identifier }
    return domainAdmission?.admittingDomain?.let { it to it }
}

private val X509_CLIENT_ID_SCHEMES: Set<String?> =
    setOf(
        WalletCounterpartyClientAuthentication.SCHEME_X509_SAN_DNS,
        WalletCounterpartyClientAuthentication.SCHEME_X509_SAN_URI,
        WalletCounterpartyClientAuthentication.SCHEME_X509_HASH,
    )

private fun WalletAttributedString.vouched(): Boolean = source.kind != WalletAttributeSourceKind.SELF_ASSERTED

private fun WalletAttributedString.selfAsserted(): String? = value.takeIf { source.kind == WalletAttributeSourceKind.SELF_ASSERTED }

/** `sha256:` and the hex SHA-256 of the DER certificate. */
fun certificateThumbprint(base64Der: String): String = "sha256:" + hash(base64Der.decodeFromBase64(), DigestAlg.SHA256).encodeToHex()

/** Parses an RFC 4514 style distinguished name into attribute values; the first value of each attribute wins. */
fun parseDistinguishedName(dn: String): Map<String, String> {
    val result = linkedMapOf<String, String>()
    val current = StringBuilder()
    val parts = mutableListOf<String>()
    var escaped = false
    var quoted = false
    for (char in dn) {
        when {
            escaped -> {
                current.append(char)
                escaped = false
            }
            char == '\\' -> escaped = true
            char == '"' -> quoted = !quoted
            (char == ',' || char == '+') && !quoted -> {
                parts += current.toString()
                current.clear()
            }
            else -> current.append(char)
        }
    }
    parts += current.toString()
    for (part in parts) {
        val separator = part.indexOf('=')
        if (separator <= 0) continue
        val key = part.substring(0, separator).trim().uppercase()
        val value = part.substring(separator + 1).trim()
        if (value.isNotEmpty()) result.getOrPut(normalizedAttribute(key)) { value }
    }
    return result
}

private fun normalizedAttribute(key: String): String =
    when (key) {
        "2.5.4.3", "COMMONNAME" -> "CN"
        "2.5.4.10", "ORGANIZATIONNAME" -> "O"
        "2.5.4.6", "COUNTRYNAME" -> "C"
        "2.5.4.7", "LOCALITYNAME" -> "L"
        "2.5.4.8", "STATEORPROVINCENAME", "S" -> "ST"
        else -> key
    }
