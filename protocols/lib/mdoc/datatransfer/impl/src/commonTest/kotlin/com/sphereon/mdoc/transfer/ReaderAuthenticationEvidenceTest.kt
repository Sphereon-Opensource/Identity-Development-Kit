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

import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.CborEncodedItem
import com.sphereon.cbor.CborItem
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.CoseMac0Result
import com.sphereon.crypto.core.CoseSign1Result
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.cose.CoseKeyType
import com.sphereon.crypto.core.cose.CoseMac0InputCbor
import com.sphereon.crypto.core.cose.CoseSign1
import com.sphereon.crypto.core.cose.CoseSign1Input
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.generic.VerifySignatureResult
import com.sphereon.crypto.core.generic.VerifySignatureResultType
import com.sphereon.mdoc.ReaderAuthenticationCborCodecImpl
import com.sphereon.mdoc.SessionTranscriptCborCodecImpl
import com.sphereon.mdoc.data.device.DataElementIdentifier
import com.sphereon.mdoc.data.device.DeviceItemsRequest
import com.sphereon.mdoc.data.device.DeviceRequestCborCodecImpl
import com.sphereon.mdoc.data.device.DocRequest
import com.sphereon.mdoc.data.device.DocType
import com.sphereon.mdoc.data.device.IntentToRetain
import com.sphereon.mdoc.data.device.NameSpace
import com.sphereon.mdoc.data.device.euWrprc
import com.sphereon.mdoc.reader.ReaderAuthenticationSigner
import com.sphereon.mdoc.transfer.reader.Handover
import com.sphereon.mdoc.transfer.reader.QrHandover
import com.sphereon.mdoc.transfer.reader.SessionTranscript
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpAccessCertificateParser
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpOverAskingEvaluator
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpRegistrationCertificateCodec
import com.sphereon.trust.eudi.wrp.WrpRegisteredCredential
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Reader side `readerAuth` with the access certificate and `requestInfo.euWrprc`, holder side evidence
 * (ETSI TS 119 472-2 ISO/IEC 18013-REQ-01..07 as amended by CIR (EU) 2026/1731).
 */
class ReaderAuthenticationEvidenceTest {
    private val readerAuthenticationCodec = ReaderAuthenticationCborCodecImpl()
    private val sessionTranscriptCodec = SessionTranscriptCborCodecImpl()
    private val deviceRequestCodec = DeviceRequestCborCodecImpl()

    @Suppress("UNCHECKED_CAST")
    private val sessionTranscript: SessionTranscript =
        SessionTranscript(deviceEngagement = null, eReaderKey = null, handover = QrHandover() as Handover<*, CborItem<*>>, original = null).let {
            it.copy(original = sessionTranscriptCodec.encode(it).getOrThrow())
        }

    private val registrationCertificate =
        WrpTestFixtures.registrationCertificate(
            WrpTestFixtures.payload("age-check", listOf(WrpTestFixtures.mdocCredential(MDL, NS, "age_over_18"))),
            WrpRegistrationCertificateFormat.CWT,
        )

    @Test
    fun signedReaderAuthCarriesTheAccessCertificateAndVerifiesDetached() =
        runTest {
            val cose = RecordingCoseCryptoService()
            val signer = ReaderAuthenticationSigner(cose, readerAuthenticationCodec, deviceRequestCodec)

            val signed =
                signer
                    .sign(
                        docRequest = DocRequest(itemsRequest = itemsRequest("age_over_18", "portrait")),
                        sessionTranscript = sessionTranscript,
                        keyInfo = KeyInfo<CoseKeyType>(alias = "reader-access-certificate"),
                        x5chain = listOf(WrpTestFixtures.WRPAC),
                        registrationCertificate = registrationCertificate.value,
                        alg = SignatureAlgorithm.ECDSA_SHA256,
                    ).getOrThrow()

            // Detached content, x5chain in the unprotected header (ISO/IEC 18013-REQ-03), euWrprc signed along.
            val readerAuth = assertNotNull(signed.readerAuth)
            assertNull(readerAuth.payload)
            assertEquals(listOf(WrpTestFixtures.WRPAC), signed.readerCertificateChain())
            assertContentEquals(registrationCertificate.value, signed.itemsRequest.euWrprc)
            assertNotNull(signed.itemsRequest.original)

            val validator = ReaderAuthenticationValidator(readerAuthenticationCodec, sessionTranscriptCodec, cose)
            val evidence =
                validator.evaluate(
                    docRequest = signed,
                    expectedSessionTranscript = CborEncodedItem(sessionTranscript.original!!, sessionTranscript),
                    requireReaderAuthentication = true,
                    registrationCertificateCodec = DefaultWrpRegistrationCertificateCodec(),
                    accessCertificateParser = DefaultWrpAccessCertificateParser(),
                )

            assertFalse(evidence.signature.error, evidence.signature.message)
            // The holder rebuilt exactly the ReaderAuthenticationBytes the reader signed.
            assertEquals(cose.signedPayload, cose.verifiedPayload)
            assertEquals(listOf(WrpTestFixtures.WRPAC), evidence.readerCertificateChain)
            assertEquals(WrpTestFixtures.ACCESS_CERTIFICATE_IDENTIFIER, evidence.accessCertificate?.identifier?.raw)
            val decoded = assertNotNull(evidence.registrationCertificate)
            assertEquals(WrpRegistrationCertificateFormat.CWT, decoded.format)
            assertEquals("age-check", decoded.payload.intendedUseId)
            assertNull(evidence.registrationCertificateError)

            // The requested items feed the over-asking check: portrait is not registered.
            val evaluation = DefaultWrpOverAskingEvaluator().evaluate(listOf(evidence.requestedCredential), WrpRegisteredCredential.fromAll(decoded.payload.credentials))
            assertFalse(evaluation.withinRegistration)
            assertEquals(1, evaluation.results.single().excessClaimPaths.size)
        }

    @Test
    fun detachedReaderAuthFromAnotherSessionDoesNotVerify() =
        runTest {
            val cose = RecordingCoseCryptoService()
            val signed =
                ReaderAuthenticationSigner(cose, readerAuthenticationCodec, deviceRequestCodec)
                    .sign(DocRequest(itemsRequest = itemsRequest("age_over_18")), sessionTranscript, KeyInfo<CoseKeyType>(alias = "reader"), listOf(WrpTestFixtures.WRPAC))
                    .getOrThrow()

            @Suppress("UNCHECKED_CAST")
            val otherSession =
                SessionTranscript(null, null, QrHandover() as Handover<*, CborItem<*>>, original = byteArrayOf(0x01, 0x02)).let { CborEncodedItem(it.original!!, it) }
            ReaderAuthenticationValidator(readerAuthenticationCodec, sessionTranscriptCodec, cose)
                .validate(signed, otherSession, requireReaderAuthentication = true)
            assertTrue(cose.verifiedPayload != cose.signedPayload)
        }

    @Test
    fun evidenceReportsAnUndecodableRegistrationCertificate() =
        runTest {
            val cose = RecordingCoseCryptoService()
            val signed =
                ReaderAuthenticationSigner(cose, readerAuthenticationCodec, deviceRequestCodec)
                    .sign(
                        DocRequest(itemsRequest = itemsRequest("age_over_18")),
                        sessionTranscript,
                        KeyInfo<CoseKeyType>(alias = "reader"),
                        listOf(WrpTestFixtures.WRPAC),
                        registrationCertificate = byteArrayOf(0x01, 0x02, 0x03),
                    ).getOrThrow()
            val evidence =
                ReaderAuthenticationValidator(readerAuthenticationCodec, sessionTranscriptCodec, cose).evaluate(
                    signed,
                    CborEncodedItem(sessionTranscript.original!!, sessionTranscript),
                    true,
                    DefaultWrpRegistrationCertificateCodec(),
                    DefaultWrpAccessCertificateParser(),
                )
            assertNull(evidence.registrationCertificate)
            assertNotNull(evidence.registrationCertificateError)
            assertContentEquals(byteArrayOf(0x01, 0x02, 0x03), evidence.euWrprc)
        }

    private fun itemsRequest(vararg elements: String): DeviceItemsRequest =
        DeviceItemsRequest(
            docType = DocType(MDL),
            nameSpaces = mapOf(NameSpace(NS) to elements.associate { DataElementIdentifier(it) to IntentToRetain(false) }),
        )

    /**
     * Stands in for the COSE signature primitive and records the payload it signs and verifies; the payload binding of
     * the detached `readerAuth` is what is tested here.
     */
    private class RecordingCoseCryptoService : CoseCryptoService {
        var signedPayload: List<Byte>? = null
        var verifiedPayload: List<Byte>? = null

        @Suppress("UNCHECKED_CAST")
        override suspend fun <CborType : Any> sign1(
            input: CoseSign1Input,
            keyInfo: KeyInfoType<*>?,
            requireX5Chain: Boolean?,
        ): CoseSign1Result<CborType> {
            signedPayload = input.payload.value.toList()
            return CoseSign1Result(
                coseSign1 = CoseSign1(protectedHeader = input.protectedHeader!!, unprotectedHeader = input.unprotectedHeader, payload = input.payload, signature = CborByteString(ByteArray(64) { 9 })),
                keyInfo = KeyInfo<CoseKeyType>(alias = "reader"),
                input = input,
            )
        }

        override suspend fun verify1(
            input: CoseSign1<*>,
            keyInfo: KeyInfoType<*>?,
            requireX5Chain: Boolean?,
        ): VerifySignatureResultType<CoseKeyType> {
            verifiedPayload = input.payload?.value?.toList()
            val matches = verifiedPayload == signedPayload
            return VerifySignatureResult(error = !matches, critical = !matches, message = if (matches) "signature ok" else "payload differs", name = "COSE")
        }

        override suspend fun mac0(
            input: CoseMac0InputCbor,
            sharedSecret: ByteArray,
            alg: SignatureAlgorithm,
        ): CoseMac0Result = throw NotImplementedError()

        override suspend fun <KeyType : com.sphereon.crypto.core.KeyType> resolvePublicKey(keyInfo: KeyInfoType<KeyType>): ResolvedKeyInfoType<KeyType> = throw NotImplementedError()
    }

    private companion object {
        const val MDL = "org.iso.18013.5.1.mDL"
        const val NS = "org.iso.18013.5.1"
    }
}
