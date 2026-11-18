/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import com.sphereon.trust.eudi.wrp.registry.IntendedUse
import com.sphereon.trust.eudi.wrp.registry.WalletRelyingPartyService

/**
 * Maps between the registration certificate (TS 119 475) and the TS5 registrar model. The two differ in spelling:
 * `{lang,value}` versus `{lang,content}`, `claim` versus `claims`, `privacy_policy` (one URI) versus
 * `privacyPolicy[{policyURI,type}]`.
 */
interface WrpMappers {
    /** WRPRC `credentials`, `purpose`, `intended_use_id` and `privacy_policy` as a TS5 `IntendedUse`. */
    fun toIntendedUse(certificate: WrpRegistrationCertificate): IntendedUse

    /**
     * Copies a TS5 `IntendedUse` into the intended-use claims of [base]: `credentials`, `purpose`,
     * `intended_use_id` and, when present, the first privacy policy URI.
     */
    fun applyIntendedUse(
        base: WrpRegistrationCertificate,
        intendedUse: IntendedUse,
    ): WrpRegistrationCertificate

    /** A TS5 service view of a WRPRC: name, service id, description, entitlements, intended use, provided attestations. */
    fun toService(certificate: WrpRegistrationCertificate): WalletRelyingPartyService

    /** TS5 `IntendedUse.credentials` as over-asking registrations. */
    fun registeredCredentials(intendedUse: IntendedUse): List<WrpRegisteredCredential>
}
