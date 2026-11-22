/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.wallet.interaction

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlin.time.Instant

/**
 * The relying-party certificates a counterparty presented, as received: the access certificate chain (ETSI TS 119
 * 411-8) and the registration certificates (ETSI TS 119 475) of OpenID4VP `verifier_info`, OpenID4VCI `issuer_info`
 * or the mdoc `requestInfo.euWrprc`. Nothing in here is verified; a [WalletCounterpartyTrustResolver] evaluates it.
 */
@Serializable
data class WalletRelyingPartyCertificates(
    /** The access certificate and its path, base64 DER, access certificate first. */
    val accessCertificateChain: List<String> = emptyList(),
    /**
     * Registration certificates in the form of a `verifier_info` / `issuer_info` `data` member: base64url of the
     * serialization, or a compact JWT. An mdoc `euWrprc` byte string is passed as its base64url.
     */
    val registrationCertificates: List<String> = emptyList(),
    /** Other `verifier_info` elements by format, such as the business wallet elements, as received. */
    val otherVerifierInfo: List<WalletVerifierInfoElement> = emptyList(),
    /** The request `nonce` and `client_id` that holder-binding proofs in [otherVerifierInfo] must be bound to. */
    val requestNonce: String? = null,
    val requestClientId: String? = null,
) {
    val isEmpty: Boolean get() = accessCertificateChain.isEmpty() && registrationCertificates.isEmpty() && otherVerifierInfo.isEmpty()
}

/** One `verifier_info` element other than `registration_cert`; [data] is the element's `data` member. */
@Serializable
data class WalletVerifierInfoElement(
    val format: String,
    val data: JsonElement,
)

/** Outcome of one relying-party check. [NOT_EVALUATED] never counts as passed. */
@Serializable
enum class WalletRelyingPartyCheckStatus {
    PASSED,
    FAILED,
    NOT_EVALUATED,
}

/**
 * The access certificate as the wallet evaluated it: its identity (ETSI TS 119 411-8 subject and SAN) and whether its
 * chain anchors in the access CAs the wallet's trust domains admit.
 */
@Serializable
data class WalletAccessCertificateEvidence(
    val chainTrust: WalletRelyingPartyCheckStatus,
    /** Trade or service name shown to the holder (`CN`, else `O`). */
    val name: String? = null,
    /** Legal name (`O`). */
    val organizationName: String? = null,
    /** `organizationIdentifier` (or `serialNumber` for a natural person), with its type prefix. */
    val organizationIdentifier: String? = null,
    val country: String? = null,
    /** Service identifier (`OU`), pending an ETSI field for it. */
    val serviceIdentifier: String? = null,
    /** Contact URIs, email addresses and phone numbers from the subject alternative name. */
    val contacts: List<String> = emptyList(),
    val qualified: Boolean = false,
    /** Requirement identifiers of the profile findings, empty when the certificate meets the profile. */
    val profileIssues: List<String> = emptyList(),
    /** The trust domain that admitted the chain. */
    val admittingDomain: String? = null,
    val diagnostics: List<String> = emptyList(),
)

/** A credential and its claims a relying party registered (`credentials[]` / `provides_attestations[]`). */
@Serializable
data class WalletRegisteredCredential(
    val format: String,
    val vctValues: List<String> = emptyList(),
    val doctype: String? = null,
    /** Claim path pointers; empty registers the credential without specific attributes. */
    val claimPaths: List<List<JsonElement>> = emptyList(),
)

/** A supervisory authority as named in a registration certificate. */
@Serializable
data class WalletSupervisoryAuthority(
    val email: String? = null,
    val phone: String? = null,
    val uri: String? = null,
)

/**
 * One registration certificate as the wallet evaluated it. [accepted] is true only when the signature, the content
 * rules (`typ`, `policy_id`, validity, `sub` binding), the signer chain (under the registration-certificate provider
 * trust) and the status all passed.
 */
@Serializable
data class WalletRegistrationCertificateEvidence(
    val accepted: Boolean,
    val signatureValid: Boolean = false,
    val signerTrust: WalletRelyingPartyCheckStatus = WalletRelyingPartyCheckStatus.NOT_EVALUATED,
    val status: WalletRelyingPartyCheckStatus = WalletRelyingPartyCheckStatus.NOT_EVALUATED,
    /** Stable verification issue codes; empty when nothing was found. */
    val issues: List<String> = emptyList(),
    val name: String? = null,
    val subject: String? = null,
    val intendedUseIdentifier: String? = null,
    val purpose: List<WalletMultiLangString> = emptyList(),
    val entitlements: List<String> = emptyList(),
    val registryUri: String? = null,
    val privacyPolicy: String? = null,
    val supervisoryAuthority: WalletSupervisoryAuthority? = null,
    val registeredCredentials: List<WalletRegisteredCredential> = emptyList(),
    val providesAttestations: List<WalletRegisteredCredential> = emptyList(),
    /** Name of the provider that signed it (the signer certificate subject). */
    val signerName: String? = null,
)

/**
 * ADR 24 business-wallet element of `verifier_info` (`ebwoid` or `ebw_wallet_unit`) as the wallet read it.
 * [binding] reports whether the key-binding proof is signed with the attested key and names this request's `nonce`
 * and `client_id`; [issuerTrust] whether the attestation itself anchors in a list the wallet trusts; [signature],
 * [content], [validity] and [status] the issuer signature, the format rules, the validity period and the revocation
 * status. The element counts as passed only when every check is PASSED.
 */
@Serializable
data class WalletBusinessWalletElementEvidence(
    val format: String,
    val binding: WalletRelyingPartyCheckStatus,
    val issuerTrust: WalletRelyingPartyCheckStatus = WalletRelyingPartyCheckStatus.NOT_EVALUATED,
    /** Organisation identifier and name: EBWOID `id` / `name`, or the owner a wallet unit attestation names. */
    val organizationIdentifier: String? = null,
    val organizationName: String? = null,
    val diagnostics: List<String> = emptyList(),
    val signature: WalletRelyingPartyCheckStatus = WalletRelyingPartyCheckStatus.NOT_EVALUATED,
    val content: WalletRelyingPartyCheckStatus = WalletRelyingPartyCheckStatus.NOT_EVALUATED,
    val validity: WalletRelyingPartyCheckStatus = WalletRelyingPartyCheckStatus.NOT_EVALUATED,
    val status: WalletRelyingPartyCheckStatus = WalletRelyingPartyCheckStatus.NOT_EVALUATED,
    /** Wallet unit identifier of an `ebw_wallet_unit` element (the BWIA `sub`). */
    val walletUnitIdentifier: String? = null,
)

/** Everything the wallet established from a counterparty's relying-party certificates. */
@Serializable
data class WalletRelyingPartyEvidence(
    val accessCertificate: WalletAccessCertificateEvidence? = null,
    val registrationCertificates: List<WalletRegistrationCertificateEvidence> = emptyList(),
    val businessWalletElements: List<WalletBusinessWalletElementEvidence> = emptyList(),
)

// Derived views of the evidence. Extensions, not members, so the wire contract stays the serialized properties only.

val WalletRelyingPartyEvidence.acceptedRegistrations: List<WalletRegistrationCertificateEvidence>
    get() = registrationCertificates.filter { it.accepted }

/** A registration certificate was presented but none was accepted. */
val WalletRelyingPartyEvidence.registrationInvalid: Boolean
    get() = registrationCertificates.isNotEmpty() && acceptedRegistrations.isEmpty()

/**
 * Whether the counterparty acts in the EUDI Wallet ecosystem: it presented a registration certificate, or an access
 * certificate whose chain anchors in the access CAs the wallet's trust domains admit. Registration rules apply only
 * then. Other ecosystems, such as DIIP with OpenID Federation or a plain X.509 client identifier, never need access or
 * registration certificates.
 */
val WalletRelyingPartyEvidence.eudiContext: Boolean
    get() = registrationCertificates.isNotEmpty() || accessCertificate?.chainTrust == WalletRelyingPartyCheckStatus.PASSED

/** Whether a requirement stays within what the relying party registered (ARF RPRC_21). */
@Serializable
enum class WalletRegistrationOutcome {
    WITHIN_REGISTRATION,
    OUTSIDE_REGISTRATION,
    NO_REGISTRATION,
}

/** The over-asking result of one requirement. */
@Serializable
data class WalletRequirementRegistration(
    val outcome: WalletRegistrationOutcome,
    /** Requested claim paths no accepted registration covers. */
    val excessClaimPaths: List<List<JsonElement>> = emptyList(),
    /** No accepted registration registers this credential type at all. */
    val unmatchedCredential: Boolean = false,
    /** The intended use the requirement was compared with. */
    val intendedUseIdentifier: String? = null,
)

/**
 * Wallet provider policy for a request that asks for more than the relying party registered.
 * [WARN_AND_APPROVE] shows the excess and requires the holder's explicit approval; [REJECT] refuses the request and
 * also refuses one without an accepted registration certificate (WE BUILD CS-002); [DISCLOSE_REGISTERED_SUBSET]
 * discloses only what is registered.
 */
@Serializable
enum class WalletOverAskingPolicy {
    WARN_AND_APPROVE,
    REJECT,
    DISCLOSE_REGISTERED_SUBSET,
}

/**
 * When a missing or invalid registration certificate stops an EUDI Wallet interaction. [LEGAL_DEFAULT] warns until the
 * registration certificate becomes mandatory (11 August 2028) and refuses from then on; [REQUIRED] always refuses.
 * Neither applies outside the EUDI Wallet ecosystem (see [WalletRelyingPartyEvidence.eudiContext]).
 */
@Serializable
enum class WalletRegistrationCertificateRequirement {
    LEGAL_DEFAULT,
    REQUIRED,
}

/** The wallet provider's relying-party registration policy. */
@Serializable
data class WalletRelyingPartyPolicy(
    val overAsking: WalletOverAskingPolicy = WalletOverAskingPolicy.WARN_AND_APPROVE,
    val registrationRequirement: WalletRegistrationCertificateRequirement = WalletRegistrationCertificateRequirement.LEGAL_DEFAULT,
) {
    /** Whether a missing or invalid registration certificate is a hard stop at [now]. */
    fun registrationMandatory(now: Instant): Boolean =
        overAsking == WalletOverAskingPolicy.REJECT ||
            registrationRequirement == WalletRegistrationCertificateRequirement.REQUIRED ||
            now >= REGISTRATION_CERTIFICATE_MANDATORY_FROM

    companion object {
        /** CIR (EU) 2025/848 as amended: registration certificates are mandatory from this date. */
        val REGISTRATION_CERTIFICATE_MANDATORY_FROM: Instant = Instant.parse("2028-08-11T00:00:00Z")

        val default: WalletRelyingPartyPolicy = WalletRelyingPartyPolicy()

        /** WE BUILD profile: reject over-asking and requests without an accepted registration certificate. */
        val weBuild: WalletRelyingPartyPolicy =
            WalletRelyingPartyPolicy(WalletOverAskingPolicy.REJECT, WalletRegistrationCertificateRequirement.REQUIRED)
    }
}
