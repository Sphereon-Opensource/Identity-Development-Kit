/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.identity.idv.model

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.data.store.party.model.PartyType
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@JsExportCompat
@Serializable
data class IdvMethodType(
    val value: String,
) {
    companion object {
        val OIDC = IdvMethodType("oidc")
        val OTP = IdvMethodType("otp")
        val BIOMETRIC = IdvMethodType("biometric")
        val DOCUMENT = IdvMethodType("document")
        val WALLET = IdvMethodType("wallet")
        val REST_API = IdvMethodType("rest_api")

        /** Looks an attribute value up in an auxiliary record or a trusted register (supplementary evidence). */
        val RECORD_MATCH = IdvMethodType("record_match")
        val EMAIL = IdvMethodType("email")

        /**
         * One-time link the user clicks to authenticate without a password. Click
         * resolution materialises an authenticated session at AAL1 with `amr=mlk`.
         * Distinct from [EMAIL] (which only verifies an email address) and from
         * [PASSWORD_RESET] (which gates a credential mutation).
         */
        val MAGIC_LINK = IdvMethodType("magic_link")

        /**
         * One-time link the user clicks to begin a password-reset flow. After link
         * resolution the driver yields a [com.sphereon.identity.idv.model.UserInputAction]
         * collecting the new password; the submit handler validates against policy
         * and writes via the credential store.
         */
        val PASSWORD_RESET = IdvMethodType("password_reset")

        /**
         * RFC 6238 Time-based One-Time Password — `amr=otp` second-factor authenticator.
         * Two distinct method definition shapes share this type: one for enrollment
         * (the user scans a QR + types the first code; secret is persisted) and one for
         * verification (existing secret, user types a code). Both are handled by the
         * same EDK `TotpIdvMethodDriver` which branches on the definition's mode field.
         */
        val TOTP = IdvMethodType("totp")

        /**
         * Terms-of-service / privacy-policy acceptance. The driver displays the ToS
         * body (carried in the definition or fetched per `required_version`) and
         * collects an explicit accept; on submit the acceptance is persisted via the
         * `TermsAcceptanceStore` so the corresponding required-action evaluator stops
         * firing on subsequent logins until the version rolls forward.
         */
        val ACCEPT_TERMS = IdvMethodType("accept_terms")

        /**
         * Forced password rotation for an already-authenticated user. Distinct from
         * [PASSWORD_RESET]: that flow starts from "user knows email", emails a
         * one-time link, then collects the new password; this one starts from
         * "user is mid-session", skips the link issuance, and goes straight to
         * collecting + persisting the new password. Wired by the `must-change-password`
         * required-action evaluator.
         */
        val FORCE_PASSWORD_ROTATION = IdvMethodType("force_password_rotation")
    }
}

@JsExportCompat
@Serializable
data class IdvMethodId(
    val value: String,
)

@JsExportCompat
@Serializable
data class IdvUseCaseId(
    val value: String,
)

@JsExportCompat
@Serializable
data class IdvExecutionId(
    val value: String,
)

@JsExportCompat
@Serializable
data class IdvNodeId(
    val value: String,
)

@JsExportCompat
@Serializable
data class IdvGroupId(
    val value: String,
)

@JsExportCompat
@Serializable
data class OtpChannel(
    val value: String,
) {
    companion object {
        val EMAIL = OtpChannel("email")
        val SMS = OtpChannel("sms")
        val AUTHENTICATOR_APP = OtpChannel("authenticator_app")
    }
}

@JsExportCompat
@Serializable
data class DocumentType(
    val value: String,
) {
    companion object {
        val PASSPORT = DocumentType("passport")
        val ID_CARD = DocumentType("id_card")
        val DRIVING_LICENSE = DocumentType("driving_license")
        val RESIDENCE_PERMIT = DocumentType("residence_permit")
    }
}

/**
 * Canonical definition in core/api/public. This typealias preserves existing import paths.
 */
typealias EidasAssuranceLevel = com.sphereon.core.api.service.EidasAssuranceLevel

/**
 * Canonical definition in core/api/public. This typealias preserves existing import paths.
 */
typealias AuthAssuranceLevel = com.sphereon.core.api.service.AuthAssuranceLevel

/**
 * Kind of authentication factor a completed verification step proves. Two different kinds proven in
 * one run raise the sign-in strength to at least AAL2.
 */
@JsExportCompat
@Serializable
enum class IdvFactorKind {
    @SerialName("knowledge")
    KNOWLEDGE,

    @SerialName("possession")
    POSSESSION,

    @SerialName("inherence")
    INHERENCE,
}

/**
 * Authenticator type of NIST SP 800-63B-4 section 2. The single-factor physical types
 * ([LOOK_UP_SECRET], [OUT_OF_BAND], [OTP], [CRYPTOGRAPHIC_SOFTWARE], [CRYPTOGRAPHIC_HARDWARE]) reach
 * AAL2 together with a password or biometric comparison in the same event.
 */
@JsExportCompat
@Serializable
enum class IdvAuthenticatorType {
    @SerialName("password")
    PASSWORD,

    @SerialName("look_up_secret")
    LOOK_UP_SECRET,

    @SerialName("out_of_band")
    OUT_OF_BAND,

    @SerialName("otp")
    OTP,

    @SerialName("cryptographic_software")
    CRYPTOGRAPHIC_SOFTWARE,

    @SerialName("cryptographic_hardware")
    CRYPTOGRAPHIC_HARDWARE,

    @SerialName("multi_factor_otp")
    MULTI_FACTOR_OTP,

    @SerialName("multi_factor_cryptographic")
    MULTI_FACTOR_CRYPTOGRAPHIC,
    ;

    /** True for the single-factor "something you have" types that pair with a password or biometric for AAL2. */
    val physical: Boolean
        get() = this == LOOK_UP_SECRET || this == OUT_OF_BAND || this == OTP || this == CRYPTOGRAPHIC_SOFTWARE || this == CRYPTOGRAPHIC_HARDWARE
}

@JsExportCompat
@Serializable
data class AuthMethodReference(
    val value: String,
) {
    companion object {
        val MFA = AuthMethodReference("mfa")
        val OTP = AuthMethodReference("otp")
        val SMS = AuthMethodReference("sms")
        val FACE = AuthMethodReference("face")
        val FPT = AuthMethodReference("fpt")
        val HWK = AuthMethodReference("hwk")
        val SWK = AuthMethodReference("swk")
        val SC = AuthMethodReference("sc")
        val PIN = AuthMethodReference("pin")
        val PWD = AuthMethodReference("pwd")

        /**
         * Magic-link sign-in. Not registered in IANA's RFC 8176 AMR registry; the
         * value is widely used by IdPs that ship magic-link auth and signals
         * "single-factor link click via verified inbox" so step-up policies can
         * treat it distinctly from [OTP] or [PWD].
         */
        val MLK = AuthMethodReference("mlk")
    }
}

@JsExportCompat
@Serializable
data class EvidenceStrength(
    val value: String,
) {
    companion object {
        val FAIR = EvidenceStrength("fair")
        val STRONG = EvidenceStrength("strong")
        val SUPERIOR = EvidenceStrength("superior")
    }
}

/**
 * Canonical definition in core/api/public. This typealias preserves existing import paths.
 */
typealias TrustFrameworkType = com.sphereon.core.api.compliance.TrustFrameworkType

@JsExportCompat
@Serializable
data class RestApiAuthType(
    val value: String,
) {
    companion object {
        val API_KEY = RestApiAuthType("api_key")
        val OAUTH2_CLIENT_CREDENTIALS = RestApiAuthType("oauth2_client_credentials")
        val MTLS = RestApiAuthType("mtls")
        val BASIC = RestApiAuthType("basic")
        val NONE = RestApiAuthType("none")
    }
}

@JsExportCompat
@Serializable
data class IdvEntryPointType(
    val value: String,
) {
    companion object {
        val WALLET_OID4VP = IdvEntryPointType("wallet_oid4vp")
        val FEDERATED_OIDC = IdvEntryPointType("federated_oidc")
        val MANUAL_FORM = IdvEntryPointType("manual_form")
        val API_CALL = IdvEntryPointType("api_call")
    }
}

@JsExportCompat
@Serializable
data class IdvTriggerType(
    val value: String,
) {
    companion object {
        val ONBOARDING = IdvTriggerType("onboarding")
        val STEP_UP = IdvTriggerType("step_up")
        val REVALIDATION = IdvTriggerType("revalidation")
        val REGISTRATION = IdvTriggerType("registration")
    }
}

/** Kind of an identity verification provider, as a provider instance names it. Carries no built-in values. */
@JsExportCompat
@Serializable
data class IdvProviderType(
    val value: String,
)

@JsExportCompat
@Serializable
enum class IdvExecutionStatus {
    CREATED,
    RUNNING,
    AWAITING_ACTION,
    COMPLETED,
    FAILED,
    EXPIRED,
    CANCELLED,
}

@JsExportCompat
@Serializable
enum class IdvNodeStatus {
    PENDING,
    READY,
    DISPATCHED,
    AWAITING_INPUT,
    AWAITING_CALLBACK,
    AWAITING_POLL,
    COMPLETED,
    FAILED,
    SKIPPED,
    CANCELLED,
}

@JsExportCompat
@Serializable
enum class IdvMethodScope {
    APP,
    TENANT,
}

@JsExportCompat
@Serializable
enum class IdentityAssociationType {
    NATURAL_PERSON,
    ORGANIZATION,
    CONTACT_ONLY,
    NONE,
    ;

    fun toPartyType(): PartyType? =
        when (this) {
            NATURAL_PERSON -> PartyType.NATURAL_PERSON
            ORGANIZATION -> PartyType.ORGANIZATION
            CONTACT_ONLY, NONE -> null
        }
}

@JsExportCompat
@Serializable
enum class ConsentType {
    BIOMETRIC_PROCESSING,
    DATA_SHARING,
    CROSS_BORDER_TRANSFER,
}

@JsExportCompat
@Serializable
enum class MatchOperator {
    EQUALS,
    CONTAINS,
    EXISTS,
    NOT_EMPTY,
    REGEX,
}
