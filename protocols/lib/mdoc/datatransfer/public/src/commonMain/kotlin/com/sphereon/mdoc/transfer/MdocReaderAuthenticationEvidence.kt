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

package com.sphereon.mdoc.transfer

import com.sphereon.cbor.encodeToBase64Array
import com.sphereon.crypto.core.cose.CoseKeyType
import com.sphereon.crypto.core.generic.VerifySignatureResultType
import com.sphereon.mdoc.data.device.DocRequest
import com.sphereon.trust.eudi.wrp.WrpAccessCertificate
import com.sphereon.trust.eudi.wrp.WrpDecodedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpProfileIssue
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential

/**
 * What a holder learned from one `docRequest` for the EUDI relying-party checks (ETSI TS 119 472-2 clause 5.3.2 as
 * amended by CIR (EU) 2026/1731), next to the `readerAuth` signature result.
 *
 * Nothing here is trust-evaluated: the wallet anchors [readerCertificateChain] (the access certificate first) and
 * verifies the registration certificate itself.
 *
 * @property signature the `readerAuth` COSE signature and session binding result.
 * @property readerCertificateChain the `readerAuth` `x5chain` (base64 DER, access certificate first, ISO/IEC 18013-REQ-03).
 * @property euWrprc the `requestInfo.euWrprc` bytes as received.
 * @property requestedCredential the requested docType and `[namespace, element]` paths for an over-asking check.
 * @property accessCertificate the access certificate view of the first [readerCertificateChain] certificate.
 * @property registrationCertificate [euWrprc] decoded, not verified.
 * @property registrationCertificateError why [euWrprc] could not be decoded.
 */
class MdocReaderAuthenticationEvidence(
    val signature: VerifySignatureResultType<CoseKeyType>,
    val readerCertificateChain: List<String>,
    val euWrprc: ByteArray?,
    val requestedCredential: WrpRequestedCredential,
    val accessCertificate: WrpAccessCertificate? = null,
    val accessCertificateProfileIssues: List<WrpProfileIssue> = emptyList(),
    val registrationCertificate: WrpDecodedRegistrationCertificate? = null,
    val registrationCertificateError: String? = null,
)

/**
 * The `x5chain` of this request's `readerAuth` (unprotected header, else protected header), base64 DER with the access
 * certificate first. Empty without `readerAuth` or `x5chain`.
 */
fun DocRequest.readerCertificateChain(): List<String> {
    val readerAuth = readerAuth ?: return emptyList()
    val chain = readerAuth.unprotectedHeader?.x5chain ?: readerAuth.protectedHeader.x5chain ?: return emptyList()
    return chain.encodeToBase64Array().toList()
}
