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

import com.sphereon.cbor.Cbor
import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.CborEncodedItem
import com.sphereon.cbor.CborItem
import com.sphereon.cbor.CborMap
import com.sphereon.cbor.CborString
import com.sphereon.cbor.StringLabel
import com.sphereon.cbor.toCborBool
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** `ItemsRequest.requestInfo.euWrprc` (ETSI TS 119 472-2 ISO/IEC 18013-5-REQ-04..07 as amended by CIR (EU) 2026/1731). */
class EuWrpRequestInfoTest {
    private val codec = DeviceRequestCborCodecImpl()
    private val registrationCertificate = byteArrayOf(0xD2.toByte(), 0x84.toByte(), 0x43, 0x01, 0x02, 0x03, 0x40)

    private val itemsRequest =
        DeviceItemsRequest(
            docType = DocType("org.iso.18013.5.1.mDL"),
            nameSpaces =
                mapOf(
                    NameSpace("org.iso.18013.5.1") to
                        mapOf(
                            DataElementIdentifier("family_name") to IntentToRetain(false),
                            DataElementIdentifier("portrait") to IntentToRetain(true),
                        ),
                ),
        )

    @Test
    fun euWrprcRoundTripsAsAByteString() {
        val request = DeviceRequest(docRequests = arrayOf(DocRequest(itemsRequest = itemsRequest.withEuWrprc(registrationCertificate))), original = null)

        val decoded = codec.decode(codec.encode(request).getOrThrow()).getOrThrow().value
        val decodedItems = decoded.docRequests!!.single().itemsRequest

        assertContentEquals(registrationCertificate, decodedItems.euWrprc)
        assertEquals(setOf(EuWrpRequestInfo.EU_WRPRC), decodedItems.requestInfo!!.keys)
        // The label is emitted as euWrprc; the CDDL spelling is not.
        val encodedText = decodedItems.original!!.decodeToString()
        assertTrue(encodedText.contains("euWrprc"))
        assertFalse(encodedText.contains("eUWrprc"))
    }

    @Test
    fun cddlSpellingIsAcceptedOnInput() {
        val encodedItems =
            Cbor.encode(
                CborMap(
                    mutableMapOf<StringLabel, CborItem<*>>(
                        DeviceItemsRequest.DOC_TYPE to CborString("org.iso.18013.5.1.mDL"),
                        DeviceItemsRequest.NAME_SPACES to
                            CborMap(mutableMapOf(StringLabel("org.iso.18013.5.1") to CborMap(mutableMapOf(StringLabel("family_name") to false.toCborBool())))),
                        DeviceItemsRequest.REQUEST_INFO to CborMap(mutableMapOf(StringLabel("eUWrprc") to CborByteString(registrationCertificate))),
                    ),
                ),
            )
        val deviceRequest =
            Cbor.encode(
                CborMap(
                    mutableMapOf<StringLabel, CborItem<*>>(
                        StringLabel("version") to CborString("1.0"),
                        StringLabel("docRequests") to
                            com.sphereon.cbor.CborArray(
                                mutableListOf<CborItem<*>>(
                                    CborMap(mutableMapOf<StringLabel, CborItem<*>>(DocRequest.ITEMS_REQUEST to CborEncodedItem<Any>(encodedItems))),
                                ),
                            ),
                    ),
                ),
            )

        val decodedItems = codec.decode(deviceRequest).getOrThrow().value.docRequests!!.single().itemsRequest
        assertContentEquals(registrationCertificate, decodedItems.euWrprc)

        // Setting it again emits only the euWrprc label.
        assertEquals(setOf(EuWrpRequestInfo.EU_WRPRC), decodedItems.withEuWrprc(registrationCertificate).requestInfo!!.keys)
    }

    @Test
    fun itemsRequestMapsToRequestedCredential() {
        val requested = itemsRequest.toWrpRequestedCredential()
        assertEquals("mso_mdoc", requested.format)
        assertEquals("org.iso.18013.5.1.mDL", requested.doctype)
        assertEquals(
            setOf(
                listOf(JsonPrimitive("org.iso.18013.5.1"), JsonPrimitive("family_name")),
                listOf(JsonPrimitive("org.iso.18013.5.1"), JsonPrimitive("portrait")),
            ),
            requested.claimPaths.toSet(),
        )
        assertNull(itemsRequest.euWrprc)
    }
}
