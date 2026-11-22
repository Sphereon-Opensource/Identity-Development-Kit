/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletElementVerifier
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateProfile
import com.sphereon.trust.eudi.wrp.WrpMappers
import com.sphereon.trust.eudi.wrp.WrpOverAskingEvaluator
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateSigner
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateVerifier
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryClient
import dev.zacsweers.metro.ContributesTo

/** Session graph accessors for the wallet-relying party certificate services contributed by this module. */
@ContributesTo(SessionScope::class)
interface WrpCertificateGraph {
    val wrpAccessCertificateParser: WrpAccessCertificateParser
    val wrpAccessCertificateProfile: WrpAccessCertificateProfile
    val wrpRegistrationCertificateCodec: WrpRegistrationCertificateCodec
    val wrpRegistrationCertificateVerifier: WrpRegistrationCertificateVerifier
    val wrpRegistrationCertificateSigner: WrpRegistrationCertificateSigner
    val wrpOverAskingEvaluator: WrpOverAskingEvaluator
    val wrpMappers: WrpMappers
    val wrpRegistryClient: WrpRegistryClient
    val wrpBusinessWalletElementVerifier: WrpBusinessWalletElementVerifier
}
