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

package com.sphereon.mdoc.data.device

import com.sphereon.trust.eudi.wrp.WrpCredentialFormats
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential
import com.sphereon.trust.eudi.wrp.WrpUris
import kotlinx.serialization.json.JsonPrimitive

/**
 * `ItemsRequest.requestInfo` members of the EUDI mdoc profile (ETSI TS 119 472-2 ISO/IEC 18013-5-REQ-04..07 as
 * amended by CIR (EU) 2026/1731): `euWrprc` carries the relying party's registration certificate as a byte string.
 */
object EuWrpRequestInfo {
    /** The label emitted (TS 119 472-2 REQ-06/07 and CIR (EU) 2026/1731). */
    const val EU_WRPRC: String = WrpUris.MDOC_REQUEST_INFO_EU_WRPRC

    /** The spelling of the TS 119 472-2 V1.2.1 CDDL (`eUWrprc`), accepted on input only. */
    const val EU_WRPRC_CDDL_SPELLING: String = "eUWrprc"
}

/** The `euWrprc` byte string of this request (the CDDL spelling `eUWrprc` is accepted too), or null. */
val DeviceItemsRequest.euWrprc: ByteArray?
    get() {
        val info = requestInfo ?: return null
        return (info[EuWrpRequestInfo.EU_WRPRC] ?: info[EuWrpRequestInfo.EU_WRPRC_CDDL_SPELLING]) as? ByteArray
    }

/**
 * This request with `requestInfo.euWrprc` set to [registrationCertificate] (the serialized registration certificate,
 * a CWT per CIR (EU) 2026/1731). Other `requestInfo` members are kept; the cached encoding is dropped so the request is
 * encoded again.
 */
fun DeviceItemsRequest.withEuWrprc(registrationCertificate: ByteArray): DeviceItemsRequest =
    copy(
        requestInfo =
            requestInfo.orEmpty().filterKeys { it != EuWrpRequestInfo.EU_WRPRC_CDDL_SPELLING } +
                (EuWrpRequestInfo.EU_WRPRC to registrationCertificate),
        original = null,
    )

/**
 * What this request asks for, for an over-asking comparison with a registration certificate: format `mso_mdoc`, the
 * `docType` and one `[namespace, element]` claim path per requested data element.
 */
fun DeviceItemsRequest.toWrpRequestedCredential(): WrpRequestedCredential =
    WrpRequestedCredential(
        format = WrpCredentialFormats.MSO_MDOC,
        doctype = docType.toString(),
        claimPaths =
            nameSpaces.flatMap { (nameSpace, elements) ->
                elements.keys.map { element -> listOf(JsonPrimitive(nameSpace.toString()), JsonPrimitive(element.toString())) }
            },
        id = docType.toString(),
    )

/** [toWrpRequestedCredential] for every document request. */
fun DeviceRequest.toWrpRequestedCredentials(): List<WrpRequestedCredential> = docRequests.orEmpty().map { it.itemsRequest.toWrpRequestedCredential() }
