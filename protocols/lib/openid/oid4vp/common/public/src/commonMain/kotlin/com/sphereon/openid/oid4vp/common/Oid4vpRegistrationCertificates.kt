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

package com.sphereon.openid.oid4vp.common

import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential
import com.sphereon.trust.eudi.wrp.WrpUris
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Maps a DCQL query to the credentials a relying party asks for, for an over-asking comparison against the
 * `credentials` of a registration certificate (ETSI TS 119 475 Table 9, ARF RPRC_21).
 *
 * The mapping is conservative: it describes everything the query may make the wallet disclose.
 *
 * - Every Credential Query yields one entry, whether `credential_sets` makes it required, optional or one of several
 *   alternatives: any option may be the one presented.
 * - A Credential Query with `claims` requests the union of all its claim paths, whichever `claim_sets` option the
 *   wallet picks.
 * - A Credential Query without `claims` requests the whole credential (an empty path list).
 * - `vct_values` (SD-JWT VC) and `doctype_value` (mdoc) come from `meta`. Other formats keep their format only.
 *
 * Verifiers use it to refuse a request their registration does not cover; wallets use it to evaluate one.
 */
fun DcqlQuery.toWrpRequestedCredentials(): List<WrpRequestedCredential> = credentials.map { it.toWrpRequestedCredential() }

/** Maps one DCQL Credential Query; see [toWrpRequestedCredentials]. */
fun DcqlCredentialQuery.toWrpRequestedCredential(): WrpRequestedCredential =
    WrpRequestedCredential(
        format = format,
        vctValues =
            (meta["vct_values"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                .orEmpty(),
        doctype = (meta["doctype_value"] as? JsonPrimitive)?.contentOrNull,
        claimPaths = claims.orEmpty().map { it.path.components }.distinctPaths(),
        id = id,
    )

private fun List<List<JsonElement>>.distinctPaths(): List<List<JsonElement>> = distinctBy { path -> path.joinToString("\u0000") { it.toString() } }

/**
 * A `verifier_info` element carrying a registration certificate (TS 119 472-2 OIDFVP-HAIP-COMMON-REQ-RO-13..16 as
 * amended by CIR (EU) 2026/1731): `format` is `registration_cert` and `data` is the base64url encoding of the serialized
 * registration certificate. The element carries no `credential_ids` (RO-14).
 */
fun registrationCertificateVerifierInfo(base64UrlData: String): VerifierAttestation =
    VerifierAttestation(
        format = WrpUris.INFO_FORMAT_REGISTRATION_CERT,
        data = VerifierAttestationData.StringData(base64UrlData),
    )

/** The `verifier_info` elements with format `registration_cert`; other formats are ignored. */
fun List<VerifierAttestation>.registrationCertificateEntries(): List<VerifierAttestation> = filter { it.format == WrpUris.INFO_FORMAT_REGISTRATION_CERT }
