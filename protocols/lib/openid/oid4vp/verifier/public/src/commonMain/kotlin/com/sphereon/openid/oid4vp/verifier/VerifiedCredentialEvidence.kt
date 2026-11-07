package com.sphereon.openid.oid4vp.verifier

import kotlinx.serialization.Serializable
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.statuslist.CredentialStatusReference

/** Server-produced verification facts. Absence on historical sessions is not successful verification. */
@Serializable
@JsExportCompat
data class VerifiedCredentialEvidence(
    /** SHA-256 of the exact presentation bytes, encoded as unpadded base64url. */
    val presentationSha256: String,
    val verifiedAtEpochMillis: Long,
    val issuer: CredentialIssuerRef? = null,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val trust: CredentialTrustValidation? = null,
    val status: VerifiedCredentialStatus,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val temporalFacts: VerifiedCredentialTemporalFacts? = null,
)

/**
 * Omits technical diagnostics. [references] keep the status-list addresses so a later check can re-resolve the
 * credential's status. Kept fields: mechanism, uri, index, purpose, identifier, statusSize and `certificate`. The
 * `certificate` is the issuer-signed MSO pin for the revocation CWT chain, not a trust root, and a re-check needs it.
 * Cleared field: `trustedCertificates`, the verifier's policy-resolved trust roots, because a later check resolves
 * trust again from the trust domains and the stored evidence must not pin them. Empty when the credential carried
 * no status reference.
 */
@Serializable
@JsExportCompat
data class VerifiedCredentialStatus(
    val evaluation: VerifiedCredentialStatusOutcome,
    val resolvedValues: List<Int> = emptyList(),
    val required: Boolean,
    val rejectOnUnresolvable: Boolean,
    @kotlinx.serialization.EncodeDefault(kotlinx.serialization.EncodeDefault.Mode.NEVER)
    val references: List<CredentialStatusReference> = emptyList(),
)

@Serializable
@JsExportCompat
enum class VerifiedCredentialStatusOutcome { ACCEPT, REJECT, SKIPPED }

/** Extracted only from authenticated credential envelopes after successful verification.
 * Null on the parent means unsupported or uninterpretable temporal facts; null fields here mean absent claims. */
@Serializable
@JsExportCompat
data class VerifiedCredentialTemporalFacts(
    val issuedAtEpochMillis: Long? = null,
    val notBeforeEpochMillis: Long? = null,
    val expiresAtEpochMillis: Long? = null,
)
