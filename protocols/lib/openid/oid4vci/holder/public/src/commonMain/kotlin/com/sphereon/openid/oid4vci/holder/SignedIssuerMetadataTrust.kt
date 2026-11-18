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

package com.sphereon.openid.oid4vci.holder

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.Oid4vciIssuerRegistrationCheck
import com.sphereon.openid.oid4vci.common.checkIssuerRegistrationCertificate
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.trust.eudi.wrp.WrpAccessCertificate
import com.sphereon.trust.eudi.wrp.WrpProfileIssue
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat

/**
 * A registration certificate received in `issuer_info` (ETSI TS 119 472-3 clause 4.2.3), decoded but neither
 * signature- nor trust-verified.
 *
 * @property data the `data` member as received (a compact JWT, or base64url).
 * @property signerChain the `x5c` / `x5chain` certificates (base64 DER, leaf first) for trust evaluation.
 */
data class Oid4vciRegistrationCertificate(
    val data: String,
    val format: WrpRegistrationCertificateFormat? = null,
    val payload: WrpRegistrationCertificate? = null,
    val signerChain: List<String> = emptyList(),
    val decodeError: String? = null,
)

/**
 * What a holder learned from signed issuer metadata, for trust evaluation and the wallet's issuance checks.
 *
 * @property signedMetadata the compact JWS as received.
 * @property metadata the metadata from the verified JWS payload.
 * @property signerChain the JWS `x5c` (base64 DER, signing certificate first); empty when the JWS has none.
 * @property accessCertificate the access certificate view (ETSI TS 119 411-8) of the signing certificate, when it
 *   could be read as one. Not trust-evaluated.
 * @property registrationCertificates the `registration_cert` elements of `issuer_info`.
 */
data class SignedIssuerMetadataEvidence(
    val issuerUrl: String,
    val signedMetadata: String,
    val metadata: CredentialIssuerMetadata,
    val signerChain: List<String>,
    val accessCertificate: WrpAccessCertificate? = null,
    val accessCertificateProfileIssues: List<WrpProfileIssue> = emptyList(),
    val registrationCertificates: List<Oid4vciRegistrationCertificate> = emptyList(),
) {
    /**
     * Checks each decoded registration certificate against the access certificate and the credential configurations
     * the wallet is offered: the `sub` names the access certificate subject and every offered configuration is within
     * `provides_attestations`. Keyed by the certificate's `data`.
     */
    fun checkRegistration(offered: Map<String, CredentialConfigurationSupported>): Map<String, Oid4vciIssuerRegistrationCheck> =
        registrationCertificates
            .filter { it.payload != null }
            .associate { it.data to checkIssuerRegistrationCertificate(it.payload!!, accessCertificate, offered) }
}

/** Outcome of [SignedIssuerMetadataTrustEvaluator.evaluate]. */
enum class SignedIssuerMetadataTrustStatus {
    /** The signer chain anchors in the trust the wallet accepts for issuer access certificates. */
    TRUSTED,

    /** The signer chain was evaluated and is not trusted: the metadata is refused. */
    UNTRUSTED,

    /** No evaluation took place; the holder falls back to its configured X.509 trust anchors. */
    NOT_EVALUATED,
}

data class SignedIssuerMetadataTrustResult(
    val status: SignedIssuerMetadataTrustStatus,
    val detail: String? = null,
)

/**
 * Evaluates the signer of signed issuer metadata. Wallets bind a trust-domain backed implementation that anchors the
 * access certificate chain ([SignedIssuerMetadataEvidence.signerChain]) and checks the registration certificates.
 *
 * Called after the JWS signature verified against the key of the first `x5c` certificate. The default reports
 * [SignedIssuerMetadataTrustStatus.NOT_EVALUATED], which keeps the configured X.509 trust anchor validation.
 */
interface SignedIssuerMetadataTrustEvaluator {
    suspend fun evaluate(evidence: SignedIssuerMetadataEvidence): SignedIssuerMetadataTrustResult
}

/** Verifies signed issuer metadata (OID4VCI 1.0 §12.2.3) and returns its evidence. */
interface SignedIssuerMetadataVerifier {
    suspend fun verify(
        signedMetadata: String,
        expectedIssuer: String,
    ): IdkResult<SignedIssuerMetadataEvidence, IdkError>
}
