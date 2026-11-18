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

package com.sphereon.mdoc.reader

import com.sphereon.cbor.CborEncodedItem
import com.sphereon.cbor.encodeToCborByteArray
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.cose.CoseHeaderCbor
import com.sphereon.crypto.core.cose.CoseSign1Input
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.mdoc.ReaderAuthenticationCborCodec
import com.sphereon.mdoc.data.device.DeviceRequest
import com.sphereon.mdoc.data.device.DeviceRequestCborCodec
import com.sphereon.mdoc.data.device.DocRequest
import com.sphereon.mdoc.data.device.withEuWrprc
import com.sphereon.mdoc.transfer.reader.ReaderAuthentication
import com.sphereon.mdoc.transfer.reader.SessionTranscript

/**
 * Signs `readerAuth` for a document request (ISO/IEC 18013-5 9.1.4) with the reader's access certificate key, as the
 * EUDI mdoc profile requires (ETSI TS 119 472-2 ISO/IEC 18013-REQ-01..03):
 *
 * - the COSE_Sign1 covers `ReaderAuthenticationBytes` (session transcript plus the exact `ItemsRequestBytes`) as
 *   detached content;
 * - the unprotected `x5chain` holds the access certificate first and its path without the trust anchor.
 *
 * With a registration certificate the `ItemsRequest.requestInfo` gets `euWrprc` (REQ-04..07) before signing, so the
 * signature covers it.
 */
class ReaderAuthenticationSigner(
    private val coseCryptoService: CoseCryptoService,
    private val readerAuthenticationCborCodec: ReaderAuthenticationCborCodec,
    private val deviceRequestCborCodec: DeviceRequestCborCodec,
) {
    /**
     * @param x5chain the reader certificate chain, base64 DER, access certificate first, trust anchor excluded.
     * @param registrationCertificate the serialized registration certificate for `requestInfo.euWrprc`, if any.
     * @return the document request with fixed `ItemsRequest` bytes and a detached `readerAuth`.
     */
    suspend fun sign(
        docRequest: DocRequest,
        sessionTranscript: SessionTranscript,
        keyInfo: KeyInfoType<*>,
        x5chain: List<String>,
        registrationCertificate: ByteArray? = null,
        alg: SignatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
    ): IdkResult<DocRequest, IdkError> {
        if (x5chain.isEmpty()) return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "readerAuth requires the reader certificate chain (x5chain)"))
        val itemsRequest = registrationCertificate?.let { docRequest.itemsRequest.withEuWrprc(it) } ?: docRequest.itemsRequest

        // Pin the ItemsRequest encoding: the wallet compares readerAuth against the exact bytes it receives.
        val encodedRequest =
            deviceRequestCborCodec
                .encode(DeviceRequest(docRequests = arrayOf(DocRequest(itemsRequest = itemsRequest.copy(original = null))), original = null))
                .getOrElse { return Err(it) }
        val pinnedItemsRequest =
            deviceRequestCborCodec
                .decode(encodedRequest)
                .getOrElse { return Err(it) }
                .value
                .docRequests
                ?.firstOrNull()
                ?.itemsRequest
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Unable to encode the ItemsRequest"))
        val itemsRequestBytes =
            pinnedItemsRequest.original ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Unable to encode the ItemsRequest"))

        val readerAuthentication =
            readerAuthenticationCborCodec
                .encode(
                    ReaderAuthentication(
                        sessionTranscript = sessionTranscript,
                        itemsRequestBytes = CborEncodedItem(itemsRequestBytes, pinnedItemsRequest),
                    ),
                ).getOrElse { return Err(it) }

        val input =
            CoseSign1Input
                .Builder()
                .withPayload(readerAuthentication)
                .withEncodePayloadAsDataItem(true)
                .withProtectedHeader(CoseHeaderCbor(alg = alg.cose))
                .withUnprotectedHeader(CoseHeaderCbor(x5chain = x5chain.toTypedArray().encodeToCborByteArray(Encoding.BASE64)))
                .build()
        val signed =
            try {
                coseCryptoService.sign1<CborEncodedItem<ReaderAuthentication>>(input = input, keyInfo = keyInfo, requireX5Chain = false)
            } catch (expected: Exception) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "readerAuth signing failed: ${expected.message}"))
            }
        return Ok(DocRequest(itemsRequest = pinnedItemsRequest, readerAuth = signed.coseSign1.detachedPayloadCopy()))
    }
}
