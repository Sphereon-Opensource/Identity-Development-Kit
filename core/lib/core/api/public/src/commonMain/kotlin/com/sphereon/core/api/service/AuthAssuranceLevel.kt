package com.sphereon.core.api.service

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Authentication assurance levels per NIST SP 800-63B.
 *
 * An AAL says how strongly a login was authenticated. It is not an eIDAS level of assurance, which also covers
 * identity proofing; see [EidasAssuranceLevel] and [AcrTable] for the acr values of each.
 */
@JsExportCompat
@Serializable
enum class AuthAssuranceLevel(
    val acr: String,
) {
    /** Single-factor authentication. */
    @SerialName("aal1")
    AAL1("urn:nist:sp:800-63:aal1"),

    /** Multi-factor authentication. */
    @SerialName("aal2")
    AAL2("urn:nist:sp:800-63:aal2"),

    /** Hardware-bound, phishing-resistant multi-factor authentication. */
    @SerialName("aal3")
    AAL3("urn:nist:sp:800-63:aal3"),
    ;

    /** Short serialized form (aal1, aal2, aal3) — used by IDV models */
    val serializedValue: String get() = name.lowercase()
}

/**
 * Authentication Method Reference (`amr`) values registered in the IANA "Authentication Method Reference Values"
 * registry (RFC 8176 §2, plus `pop` from OpenID Connect EAP ACR Values 1.0). Only these are emitted. Phishing
 * resistance is an `acr` (`phr`, `phrh`), never an amr value.
 */
object Amr {
    const val FACE = "face"
    const val FPT = "fpt"
    const val GEO = "geo"
    const val HWK = "hwk"
    const val IRIS = "iris"
    const val KBA = "kba"
    const val MCA = "mca"
    const val MFA = "mfa"
    const val OTP = "otp"
    const val PIN = "pin"
    const val POP = "pop"
    const val PWD = "pwd"
    const val RBA = "rba"
    const val RETINA = "retina"
    const val SC = "sc"
    const val SMS = "sms"
    const val SWK = "swk"
    const val TEL = "tel"
    const val USER = "user"
    const val VBM = "vbm"
    const val WIA = "wia"

    /** Every registered value. */
    val REGISTERED: Set<String> = setOf(
        FACE, FPT, GEO, HWK, IRIS, KBA, MCA, MFA, OTP, PIN, POP, PWD, RBA, RETINA, SC, SMS, SWK, TEL, USER, VBM, WIA,
    )

    /** True when [value] is a registered amr value. */
    fun isRegistered(value: String): Boolean = value in REGISTERED

    /**
     * The amr of a passkey sign-in: `hwk` only when the key is proven hardware-bound and not synced (verified
     * attestation and backup flags), `swk` otherwise; `user` and `mfa` only with verified user verification.
     */
    fun passkey(hardwareBound: Boolean, userVerified: Boolean): List<String> =
        buildList {
            add(if (hardwareBound) HWK else SWK)
            if (userVerified) {
                add(USER)
                add(MFA)
            }
        }
}
