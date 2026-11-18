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
 *
 */

package com.sphereon.mdoc.transfer

import com.sphereon.cbor.CborEncodedItem
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.cose.CoseKeyType
import com.sphereon.crypto.core.generic.VerifySignatureResult
import com.sphereon.crypto.core.generic.VerifySignatureResultType
import com.sphereon.mdoc.ReaderAuthenticationCborCodec
import com.sphereon.mdoc.SessionTranscriptCborCodec
import com.sphereon.mdoc.data.device.DeviceItemsRequest
import com.sphereon.mdoc.data.device.DocRequest
import com.sphereon.mdoc.data.device.euWrprc
import com.sphereon.mdoc.data.device.toWrpRequestedCredential
import com.sphereon.crypto.core.cose.CoseSign1
import com.sphereon.crypto.core.x509.certificateFromBase64Der
import com.sphereon.trust.eudi.wrp.WrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateCodec
import kotlin.time.Clock
import com.sphereon.mdoc.transfer.reader.ReaderAuthentication
import com.sphereon.mdoc.transfer.reader.SessionTranscript

internal class ReaderAuthenticationValidator(
    private val readerAuthenticationCborCodec: ReaderAuthenticationCborCodec,
    private val sessionTranscriptCborCodec: SessionTranscriptCborCodec,
    private val coseCryptoService: CoseCryptoService,
) {
    suspend fun validate(
        docRequest: DocRequest,
        expectedSessionTranscript: CborEncodedItem<SessionTranscript>?,
        requireReaderAuthentication: Boolean,
    ): VerifySignatureResultType<CoseKeyType> {
        if (expectedSessionTranscript == null) {
            return failure("Session transcript not initialized. Call receiveDeviceRequest() first.")
        }

        val readerAuth = docRequest.readerAuth
        if (readerAuth == null) {
            return VerifySignatureResult(
                error = requireReaderAuthentication,
                critical = requireReaderAuthentication,
                message = "No reader authentication found in request",
                name = READER_AUTHENTICATION_NAME,
            )
        }

        // ISO/IEC 18013-5 9.1.4: readerAuth carries ReaderAuthenticationBytes as detached content. Rebuild it from the
        // active session transcript and the received ItemsRequest bytes; that binds both by construction.
        val attachedPayload =
            readerAuth.payload?.value
                ?: return verifyDetached(docRequest, expectedSessionTranscript)

        val payload = attachedPayload

        val decodedReaderAuthentication =
            readerAuthenticationCborCodec
                .decode(payload)
                .getOrElse { error ->
                    return failure(
                        message = "Failed to decode reader authentication payload: ${error.message.defaultMessage}",
                        detailMessage = error.message.defaultMessage,
                    )
                }.value

        if (!matchesSessionTranscript(expectedSessionTranscript, decodedReaderAuthentication)) {
            return failure("Reader authentication session transcript does not match the active session")
        }

        if (!matchesItemsRequest(docRequest.itemsRequest, decodedReaderAuthentication)) {
            return failure("Reader authentication items request does not match the requested items")
        }

        return verifySignature(readerAuth)
    }

    private suspend fun verifyDetached(
        docRequest: DocRequest,
        expectedSessionTranscript: CborEncodedItem<SessionTranscript>,
    ): VerifySignatureResultType<CoseKeyType> {
        val readerAuth = docRequest.readerAuth ?: return failure("No reader authentication found in request")
        val itemsRequestBytes =
            docRequest.itemsRequest.original
                ?: return failure("Reader authentication payload is missing and the received ItemsRequest bytes are unknown")
        val reconstructed =
            readerAuthenticationCborCodec
                .encode(
                    ReaderAuthentication(
                        sessionTranscript = expectedSessionTranscript.data(),
                        itemsRequestBytes = CborEncodedItem(itemsRequestBytes, docRequest.itemsRequest),
                    ),
                ).getOrElse { error ->
                    return failure(
                        message = "Failed to rebuild the reader authentication payload: ${error.message.defaultMessage}",
                        detailMessage = error.message.defaultMessage,
                    )
                }
        // Same tag-24 wrapping the reader applied with withEncodePayloadAsDataItem(true) before signing.
        val reattached = readerAuth.copy(payload = CborEncodedItem(reconstructed, reconstructed).value.toBstr())
        return verifySignature(reattached)
    }

    private suspend fun verifySignature(readerAuth: CoseSign1<*>): VerifySignatureResultType<CoseKeyType> {
        val verifyResult =
            try {
                coseCryptoService.verify1(
                    input = readerAuth,
                    keyInfo = null,
                    requireX5Chain = true,
                )
            } catch (expected: Throwable) {
                return failure(
                    message = "Reader authentication signature verification failed: ${expected.message ?: expected::class.simpleName}",
                    detailMessage = expected.message,
                )
            }

        return VerifySignatureResult(
            error = verifyResult.error,
            critical = verifyResult.critical,
            message =
                verifyResult.message
                    ?: if (verifyResult.error) {
                        "Reader authentication signature verification failed"
                    } else {
                        "Reader authentication validated successfully"
                    },
            detailMessage = verifyResult.detailMessage,
            name = READER_AUTHENTICATION_NAME,
            keyInfo = verifyResult.keyInfo,
        )
    }

    /**
     * [validate] plus the EUDI relying-party evidence of [docRequest]: reader certificate chain, access certificate
     * view, `requestInfo.euWrprc` registration certificate and the requested items. Nothing is trust-evaluated.
     */
    suspend fun evaluate(
        docRequest: DocRequest,
        expectedSessionTranscript: CborEncodedItem<SessionTranscript>?,
        requireReaderAuthentication: Boolean,
        registrationCertificateCodec: WrpRegistrationCertificateCodec,
        accessCertificateParser: WrpAccessCertificateParser,
    ): MdocReaderAuthenticationEvidence {
        val signature = validate(docRequest, expectedSessionTranscript, requireReaderAuthentication)
        val chain = docRequest.readerCertificateChain()
        val leaf = chain.firstOrNull()?.let { runCatching { certificateFromBase64Der(it) }.getOrNull() }
        val accessCertificate = leaf?.let { accessCertificateParser.parse(it) }?.takeIf { it.isOk }?.value
        val profileIssues = if (leaf != null && accessCertificate != null) accessCertificateParser.validateProfile(leaf, Clock.System.now()) else emptyList()
        val euWrprc = docRequest.itemsRequest.euWrprc
        val decoded = euWrprc?.let { bytes -> registrationCertificateCodec.fromMdocRequestInfo(bytes).flatMap { registrationCertificateCodec.decode(it) } }
        return MdocReaderAuthenticationEvidence(
            signature = signature,
            readerCertificateChain = chain,
            euWrprc = euWrprc,
            requestedCredential = docRequest.itemsRequest.toWrpRequestedCredential(),
            accessCertificate = accessCertificate,
            accessCertificateProfileIssues = profileIssues,
            registrationCertificate = decoded?.takeIf { it.isOk }?.value,
            registrationCertificateError = decoded?.takeIf { it.isErr }?.error?.message?.defaultMessage,
        )
    }

    private fun matchesSessionTranscript(
        expected: CborEncodedItem<SessionTranscript>,
        actual: ReaderAuthentication,
    ): Boolean {
        val expectedBytes = expected.value.taggedItem.value
        val actualBytes =
            actual.sessionTranscript.original
                ?: sessionTranscriptCborCodec.encode(actual.sessionTranscript).getOrElse { return false }
        return expectedBytes.contentEquals(actualBytes)
    }

    private fun matchesItemsRequest(
        expected: DeviceItemsRequest,
        actual: ReaderAuthentication,
    ): Boolean {
        val expectedOriginal = expected.original
        val actualEncoded = actual.itemsRequestBytes.value.taggedItem.value
        return if (expectedOriginal != null) {
            expectedOriginal.contentEquals(actualEncoded)
        } else {
            expected == actual.itemsRequestBytes.data()
        }
    }

    private fun failure(
        message: String,
        detailMessage: String? = null,
        error: Boolean = true,
        critical: Boolean = true,
    ): VerifySignatureResult<CoseKeyType> =
        VerifySignatureResult(
            error = error,
            critical = critical,
            message = message,
            detailMessage = detailMessage,
            name = READER_AUTHENTICATION_NAME,
        )

    private companion object {
        const val READER_AUTHENTICATION_NAME = "ReaderAuthentication"
    }
}
