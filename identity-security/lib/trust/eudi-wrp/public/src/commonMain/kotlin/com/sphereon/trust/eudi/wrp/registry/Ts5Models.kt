/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.registry

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

/*
 * Data model of the EC technical specification TS5 1.6.1 (relying party registrar API, `ts5-openapi31-registrar-api.yml`)
 * with the TS2 superclasses LegalEntity and Provider flattened into WalletRelyingParty, as the API schema does.
 * Member names follow the API exactly. Every member is optional on input; unknown members are ignored.
 */

/** TS5 `MultiLangString`. Note the member is `content`, where the registration certificate uses `value`. */
@Serializable
data class MultiLangString(
    val lang: String? = null,
    val content: String? = null,
)

/** TS5 `Policy`. */
@Serializable
data class Policy(
    val policyURI: String? = null,
    val type: String? = null,
)

/** TS5 `Identifier`. */
@Serializable
data class Identifier(
    val identifier: String? = null,
    val type: String? = null,
)

/** TS5 `Law`. */
@Serializable
data class Law(
    val legislativeIdentifier: String? = null,
    val legalBasis: List<String>? = null,
)

/** TS5 `LegalPerson`. */
@Serializable
data class LegalPerson(
    val establishedByLaw: List<Law>? = null,
    val legalName: List<String>? = null,
)

/** TS5 `NaturalPerson`. */
@Serializable
data class NaturalPerson(
    val dateOfBirth: String? = null,
    val familyName: String? = null,
    val givenName: String? = null,
    val placeOfBirth: String? = null,
)

/** TS5 `MetaType`: exactly one of `vct_values` or `doctype_value`. */
@Serializable
data class MetaType(
    @SerialName("vct_values")
    val vctValues: List<String>? = null,
    @SerialName("doctype_value")
    val doctypeValue: String? = null,
)

/** TS5 `Claim`: OpenID4VP claims path pointer of strings, non-negative integers and null. */
@Serializable
data class Claim(
    val path: List<JsonElement> = emptyList(),
)

/** TS5 `Credential`. */
@Serializable
data class Credential(
    val format: String? = null,
    val meta: MetaType? = null,
    val claims: List<Claim>? = null,
)

/** TS5 `IntendedUse`. */
@Serializable
data class IntendedUse(
    val purpose: List<MultiLangString>? = null,
    val privacyPolicy: List<Policy>? = null,
    val intendedUseIdentifier: String? = null,
    val createdAt: String? = null,
    val revokedAt: String? = null,
    val credentials: List<Credential>? = null,
)

/** TS11 `TrustAuthority` as referenced by TS5 `ProvidedAttestation`. */
@Serializable
data class TrustAuthority(
    val frameworkType: String,
    val value: String,
    val isLOTE: Boolean? = null,
)

/** TS5 `ProvidedAttestation`. */
@Serializable
data class ProvidedAttestation(
    val format: String? = null,
    val type: String? = null,
    val trustedAuthorities: List<TrustAuthority>? = null,
)

/** TS5 `ServiceReference`. */
@Serializable
data class ServiceReference(
    val identifier: String,
    val serviceIdentifier: String,
    val registryURI: String,
)

/** TS5 `SupervisoryAuthority`. */
@Serializable
data class SupervisoryAuthority(
    val country: String? = null,
    val email: List<String>? = null,
    val formURI: List<String>? = null,
    val name: String? = null,
    val phone: List<String>? = null,
)

/** TS5 `WalletRelyingPartyService`. */
@Serializable
data class WalletRelyingPartyService(
    val serviceTradeName: String? = null,
    val serviceIdentifier: String? = null,
    val supportURI: String? = null,
    val email: String? = null,
    val phone: String? = null,
    val srvDescription: List<MultiLangString>? = null,
    val intendedUses: List<IntendedUse>? = null,
    val entitlements: List<String>? = null,
    val subEntitlements: List<String>? = null,
    val providesAttestations: List<ProvidedAttestation>? = null,
    val issuerPolicies: List<Policy>? = null,
    val usesIntermediaries: List<ServiceReference>? = null,
    val isIntermediary: Boolean? = null,
    val servedWRPServices: List<ServiceReference>? = null,
    val status: String? = null,
    val createdAt: String? = null,
    val suspendedAt: String? = null,
    val revokedAt: String? = null,
)

/**
 * TS2 `LegalEntity`, the superclass of WalletRelyingParty. Exposed separately so callers can build it, while
 * [WalletRelyingParty] carries the same members flattened as the API does.
 */
@Serializable
data class LegalEntity(
    val country: String? = null,
    val email: List<String>? = null,
    val identifier: List<Identifier>? = null,
    val infoURI: List<String>? = null,
    val legalPerson: LegalPerson? = null,
    val naturalPerson: NaturalPerson? = null,
    val phone: List<String>? = null,
    val postalAddress: List<String>? = null,
)

/** TS5 `WalletRelyingParty` (LegalEntity + Provider + WalletRelyingParty members). */
@Serializable
data class WalletRelyingParty(
    // LegalEntity
    val country: String? = null,
    val email: List<String>? = null,
    val identifier: List<Identifier>? = null,
    val infoURI: List<String>? = null,
    val legalPerson: LegalPerson? = null,
    val naturalPerson: NaturalPerson? = null,
    val phone: List<String>? = null,
    val postalAddress: List<String>? = null,
    // Provider
    val policy: List<Policy>? = null,
    val providerType: String? = null,
    val x5c: List<String>? = null,
    // WalletRelyingParty
    val isPSB: Boolean? = null,
    val supervisoryAuthority: SupervisoryAuthority? = null,
    val tradeName: String? = null,
    val registryURI: String? = null,
    val createdAt: String? = null,
    val revokedAt: String? = null,
    val services: List<WalletRelyingPartyService>? = null,
) {
    /** The LegalEntity members as a separate value. */
    val legalEntity: LegalEntity
        get() = LegalEntity(country, email, identifier, infoURI, legalPerson, naturalPerson, phone, postalAddress)
}

/** TS5 `SignedWRP` payload. */
@Serializable
data class SignedWrp(
    val iss: String? = null,
    val iat: Long? = null,
    val data: WalletRelyingParty? = null,
)

/** TS5 `SignedWRPArray` pagination. */
@Serializable
data class Pagination(
    @SerialName("next_cursor")
    val nextCursor: String? = null,
    @SerialName("has_next_page")
    val hasNextPage: Boolean? = null,
)

/** TS5 `SignedWRPArray` payload. */
@Serializable
data class SignedWrpArray(
    val iss: String? = null,
    val iat: Long? = null,
    val data: List<WalletRelyingParty> = emptyList(),
    val pagination: Pagination? = null,
)

/** TS5 `SignedIntendedUseCheckResult.data`. */
@Serializable
data class IntendedUseCheck(
    val isRegistered: Boolean = false,
    val details: String? = null,
)

/** TS5 `SignedIntendedUseCheckResult` payload. */
@Serializable
data class SignedIntendedUseCheckResult(
    val iss: String? = null,
    val iat: Long? = null,
    val data: IntendedUseCheck? = null,
)
