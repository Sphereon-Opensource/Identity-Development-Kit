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

import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Oid4vpRegistrationCertificatesTest {
    private val query =
        Json.decodeFromString(
            DcqlQuery.serializer(),
            """
            {
              "credentials": [
                {
                  "id": "pid",
                  "format": "dc+sd-jwt",
                  "meta": {"vct_values": ["urn:eudi:pid:1"]},
                  "claims": [
                    {"id": "a", "path": ["given_name"]},
                    {"id": "b", "path": ["family_name"]},
                    {"id": "c", "path": ["address", "street_address"]},
                    {"id": "d", "path": ["nationalities", null]}
                  ],
                  "claim_sets": [["a", "b"], ["c"]]
                },
                {
                  "id": "mdl",
                  "format": "mso_mdoc",
                  "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
                  "claims": [{"path": ["org.iso.18013.5.1", "portrait"]}]
                },
                {
                  "id": "whole",
                  "format": "dc+sd-jwt",
                  "meta": {"vct_values": ["urn:example:membership", "urn:example:membership:2"]}
                }
              ],
              "credential_sets": [{"options": [["pid"], ["mdl"]]}, {"required": false, "options": [["whole"]]}]
            }
            """.trimIndent(),
        )

    @Test
    fun dcqlMapsEveryCredentialQueryWithTheUnionOfItsClaims() {
        val requested = query.toWrpRequestedCredentials()

        assertEquals(listOf("pid", "mdl", "whole"), requested.map { it.id })
        val pid = requested[0]
        assertEquals("dc+sd-jwt", pid.format)
        assertEquals(listOf("urn:eudi:pid:1"), pid.vctValues)
        assertNull(pid.doctype)
        // claim_sets choose between subsets; the mapping covers what any option can disclose.
        assertEquals(
            listOf(
                listOf(JsonPrimitive("given_name")),
                listOf(JsonPrimitive("family_name")),
                listOf(JsonPrimitive("address"), JsonPrimitive("street_address")),
                listOf(JsonPrimitive("nationalities"), JsonNull),
            ),
            pid.claimPaths,
        )
    }

    @Test
    fun mdocQueryKeepsDoctypeAndNamespaceElementPaths() {
        val mdl = query.toWrpRequestedCredentials()[1]
        assertEquals("mso_mdoc", mdl.format)
        assertEquals("org.iso.18013.5.1.mDL", mdl.doctype)
        assertEquals(listOf(listOf(JsonPrimitive("org.iso.18013.5.1"), JsonPrimitive("portrait"))), mdl.claimPaths)
    }

    @Test
    fun queryWithoutClaimsRequestsTheWholeCredential() {
        val whole = query.toWrpRequestedCredentials()[2]
        assertTrue(whole.claimPaths.isEmpty())
        assertEquals(listOf("urn:example:membership", "urn:example:membership:2"), whole.vctValues)
    }

    @Test
    fun registrationCertificateElementHasFormatAndDataOnly() {
        val element = registrationCertificateVerifierInfo("ZXlKaGJHY2lPaUpGVXpJMU5pSjk")
        val json = Json.encodeToJsonElement(ListSerializer(VerifierAttestation.serializer()), listOf(element)).jsonArray[0].jsonObject

        assertEquals(setOf("format", "data"), json.keys)
        assertEquals("registration_cert", (json["format"] as JsonPrimitive).content)
        assertEquals("ZXlKaGJHY2lPaUpGVXpJMU5pSjk", (json["data"] as JsonPrimitive).content)
    }

    @Test
    fun registrationCertificateEntriesIgnoreOtherFormats() {
        val entries =
            listOf(
                registrationCertificateVerifierInfo("cert-a"),
                VerifierAttestation(format = "registrar_dataset", data = VerifierAttestationData.ObjectData(JsonObject(emptyMap()))),
                VerifierAttestation(format = "ebwoid", data = VerifierAttestationData.StringData("token")),
            )
        val selected = entries.registrationCertificateEntries()
        assertEquals(1, selected.size)
        assertEquals("cert-a", selected.single().data.asStringOrNull())
        assertFalse(selected.any { it.format == "registrar_dataset" })
    }
}
