/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.x509.Certificate

/** A KMS key reference used to sign registration certificates. */
data class WrpSigningKeyReference(
    val alias: String,
    val providerId: String? = null,
    val kid: String? = null,
)

/**
 * Signs registration certificates with a KMS key (TS 119 475 GEN-5.2.1-03..05). The leaf of [chain] must certify the
 * signing key; the whole chain goes into `x5c` (JWT) or `x5chain` (CWT).
 */
interface WrpRegistrationCertificateSigner {
    suspend fun sign(
        payload: WrpRegistrationCertificate,
        keyRef: WrpSigningKeyReference,
        chain: List<Certificate>,
        format: WrpRegistrationCertificateFormat = WrpRegistrationCertificateFormat.JWT,
    ): IdkResult<WrpSerializedRegistrationCertificate, IdkError>
}
