/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.openid.oid4vp.verifier

import com.sphereon.core.api.IdkResult
import com.sphereon.catalog.model.AttestationTypeKey
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Multibinds
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CredentialTrustValidationMode", exact = true)
enum class CredentialTrustValidationMode {
    DEFAULT_ENFORCE,
    AUDIT,
    DISABLED,
}

@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CredentialIssuerRef", exact = true)
data class CredentialIssuerRef(
    val issuer: String? = null,
    val method: String? = null,
    val did: String? = null,
    val oidfedEntityId: String? = null,
    val kid: String? = null,
    val x5c: List<String> = emptyList(),
    /** The authenticated ISO 18013 document type when [method] is `x509` for `mso_mdoc`. */
    val docType: String? = null,
)

@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CredentialTrustValidation", exact = true)
data class CredentialTrustValidation(
    val enabled: Boolean,
    val trusted: Boolean? = null,
    val mode: CredentialTrustValidationMode = CredentialTrustValidationMode.DEFAULT_ENFORCE,
    val method: String? = null,
    val trustDomainIds: List<String> = emptyList(),
    val matchedTrustDomainId: String? = null,
    val matchedAnchorId: String? = null,
    val status: String? = null,
    val details: String? = null,
    val diagnostics: List<String> = emptyList(),
    val policyDigest: String? = null,
    val decisionDigest: String? = null,
    val scopedTrustMark: ScopedTrustMarkValidation? = null,
    /**
     * The ETSI TS 119 602 list role the issuer was qualified against in the matched trust domain, for example
     * [CredentialIssuerListProfile.PID_PROVIDER] when the issuer is on a PID Provider list. Null when the issuer was
     * admitted without a list qualification, or when the qualification was a custom scheme.
     */
    val issuerListProfile: CredentialIssuerListProfile? = null,
    /** The trusted-list service type identifiers (URIs) of the list entries that qualified the issuer, sorted. */
    val issuerServiceTypes: List<String> = emptyList(),
    /**
     * What the matched trust domain states about the holder keys of the credentials it admits and the user
     * authentication that guards them. Null when the decision is not a trusted credential-issuer decision.
     */
    val holderAuthentication: CredentialHolderAuthentication? = null,
)

/** The ETSI TS 119 602 list roles that admit credential issuers. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CredentialIssuerListProfile", exact = true)
enum class CredentialIssuerListProfile {
    /** A PID Provider list: the issuer issues person identification data. */
    PID_PROVIDER,

    /** A public-sector EAA provider list. */
    PUB_EAA_PROVIDER,
}

/**
 * Where the holder key of an admitted credential is kept, as the trust domain states it. The terms follow the
 * OpenID4VCI key attestation `key_storage` and the EUDI ARF requirements on attestation binding.
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CredentialHolderKeyStorage", exact = true)
enum class CredentialHolderKeyStorage {
    /** A WSCA/WSCD key at level of security high (`iso_18045_high`; ARF WIAM_14b). */
    WSCD_HIGH,

    /** A hardware-backed keystore of a certified EUDI Wallet (ARF WIAM_14c). */
    CERTIFIED_WALLET_KEYSTORE,

    /** The trust domain states nothing about key storage. */
    UNSPECIFIED,
}

/**
 * How the wallet authenticates the user before the holder key is used, as the trust domain states it. The terms
 * follow the OpenID4VCI key attestation `user_authentication` and the EUDI ARF.
 */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CredentialHolderUserAuthentication", exact = true)
enum class CredentialHolderUserAuthentication {
    /** The WSCA/WSCD authenticates the user at level of assurance high before each use of the key (ARF WIAM_14). */
    WSCD_HIGH,

    /** The wallet authenticates the user with multi-factor authentication before use (ARF WIAM_15, WIAM_15a). */
    WALLET_MULTI_FACTOR,

    /** The trust domain states nothing about user authentication beyond what the key storage implies. */
    UNSPECIFIED,
}

/** The trust domain's statement on holder key storage and user authentication for the credentials it admits. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CredentialHolderAuthentication", exact = true)
data class CredentialHolderAuthentication(
    val keyStorage: CredentialHolderKeyStorage = CredentialHolderKeyStorage.UNSPECIFIED,
    val userAuthentication: CredentialHolderUserAuthentication = CredentialHolderUserAuthentication.UNSPECIFIED,
)

/** Facts retained from a trust decision for one credential candidate. */
@JsExportCompat
@Serializable
data class CredentialTrustDecision(
    val credentialQueryId: String,
    val presentationSha256: String,
    val issuer: CredentialIssuerRef? = null,
    val trust: CredentialTrustValidation,
)

/** Outcome of the scoped mark check. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("ScopedTrustMarkOutcome", exact = true)
enum class ScopedTrustMarkOutcome {
    VERIFIED,
    REJECTED,
    UNAVAILABLE;

    companion object {
        fun fromValue(value: String): ScopedTrustMarkOutcome = entries.find { it.name.equals(value, ignoreCase = true) }
            ?: throw IllegalArgumentException("Unknown ScopedTrustMarkOutcome: $value")
    }
}

/** Scoped mark facts supplied by the trust authority, without the raw mark or credential. */
@JsExportCompat
@Serializable
data class ScopedTrustMarkValidation(
    val outcome: ScopedTrustMarkOutcome,
    val policyDigest: String,
    val issuer: String,
    val trustMarkType: String,
    val scopePolicyId: String,
    val scopePolicyDigest: String,
    val authorityDomainId: String,
    val authorityAnchorId: String,
    val checkedAtEpochMillis: Long,
    val reasonCode: String? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val credentialType: AttestationTypeKey? = null,
    val markIssuer: String? = null,
    val authorityEntityId: String? = null,
    val authorityAnchorVersion: Long? = null,
    val markDigest: String? = null,
    val criteriaReference: String? = null,
    val delegationIssuer: String? = null,
    val delegationDigest: String? = null,
    val markExpiresAtEpochMillis: Long? = null,
    val statusIssuedAtEpochMillis: Long? = null,
    val statusValidUntilEpochMillis: Long? = null,
    val issuerDecisionDigest: String? = null,
)

@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("Oid4vpCredentialTrustValidationArgs", exact = true)
data class Oid4vpCredentialTrustValidationArgs(
    val verifierId: String? = null,
    val dcqlQueryId: String? = null,
    /**
     * Optional identifier of the verification template the authorization request was created
     * from. Threaded through so trust-domain resolution can apply TEMPLATE-scoped defaults.
     */
    val templateId: String? = null,
    val credentialQueryId: String,
    val format: String,
    val presentation: String,
    val issuer: CredentialIssuerRef? = null,
)

interface Oid4vpCredentialTrustValidator {
    suspend fun supports(args: Oid4vpCredentialTrustValidationArgs): Boolean = true

    suspend fun validate(args: Oid4vpCredentialTrustValidationArgs): IdkResult<CredentialTrustValidation, IdkError>
}

/**
 * Declares the `Set<Oid4vpCredentialTrustValidator>` multibinding as allow-empty so any SessionScope
 * graph resolves it even when no trust validator is on the classpath. Lives in this public/SPI module
 * so every consumer can inject the set without re-declaring it - mirrors
 * `CredentialStatusVerifierMultibinds` in lib-statuslist-public. A deployment that wants OID4VP
 * credential-trust enforcement contributes an `Oid4vpCredentialTrustValidator` (e.g. the EDK's
 * `Oid4vpTrustDomainCredentialTrustValidator`); otherwise the set stays empty and
 * `ValidateAuthorizationResponseCommandImpl` disables trust checking (fail-open by design only for
 * deployments that deliberately ship with none).
 */
@ContributesTo(SessionScope::class)
interface Oid4vpCredentialTrustValidatorMultibinds {
    @Multibinds(allowEmpty = true)
    fun oid4vpCredentialTrustValidators(): Set<Oid4vpCredentialTrustValidator>
}
