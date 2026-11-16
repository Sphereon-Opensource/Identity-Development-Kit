/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.interop.convertDerECKeyBytesToJwk
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.ParsedTransactionDataEntry
import com.sphereon.openid.oid4vp.common.TransactionDataEntry
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.SelectedCredential
import com.sphereon.openid.oid4vp.holder.VerifierInfo
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.wallet.wsca.Wsca
import com.sphereon.wallet.wsca.WscaPreparedSigning
import com.sphereon.wallet.wsca.WscaPreparedSigningFactory
import com.sphereon.wallet.wsca.WscaSigningRequest
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock

/** Native holder provider with a cryptographic WSCA test boundary; no canned proof signatures. */
class TransactionDataSignedHolderBindingTest {
    @Test
    fun transactionDataIsInsideTheApprovedAndActuallySignedKeyBindingJwt() = runTest {
        val holderKey = keyPair()
        val issuerKey = keyPair()
        val holderJwk = convertDerECKeyBytesToJwk(holderKey.public.encoded, null).toJsonObject()
        val alias = "holder-credential-key"
        val preparedInputs = mutableListOf<String>()
        val signedInputs = mutableListOf<String>()
        val factory = WscaPreparedSigningFactory.create()
        val delegate = RecordingWsca(publicKeyJwks = mapOf(alias to holderJwk.toString()))
        val wsca = object : Wsca by delegate {
            override suspend fun prepareSign(request: WscaSigningRequest): IdkResult<WscaPreparedSigning, IdkError> {
                preparedInputs += request.signingInput.decodeToString()
                return Ok(factory.mint(
                    walletUnitId = request.walletUnitId, keyRef = request.keyRef,
                    walletAccountId = request.walletAccountId, operationBinding = request.operationBinding,
                    operationType = "test.transaction-authorization", digestBinding = digest("SHA-256", request.signingInput),
                    nonce = request.nonce!!, audience = request.audience!!, signingInput = request.signingInput,
                ))
            }
            override suspend fun sign(prepared: WscaPreparedSigning, request: WscaSigningRequest): IdkResult<ByteArray, IdkError> {
                assertEquals(alias, request.keyRef.keyRef)
                assertEquals("approved-wallet-operation", request.operationBinding)
                assertEquals(prepared.digestBinding, digest("SHA-256", request.signingInput))
                signedInputs += request.signingInput.decodeToString()
                return Ok(sign(holderKey, request.signingInput))
            }
        }
        val provider = SecureComponentOid4vpSdJwtHolderBindingProvider(wsca)
        val issuerPayload = buildJsonObject {
            put("iss", "https://issuer.example")
            put("vct", "urn:test:pid")
            put("cnf", buildJsonObject { put("jwk", holderJwk) })
        }
        val issuerInput = "${encode("""{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteArray())}.${encode(issuerPayload.toString().encodeToByteArray())}"
        val credential = "$issuerInput.${encode(sign(issuerKey, issuerInput.encodeToByteArray()))}~"
        val originalJson = """ { "type": "payment", "credential_ids": ["pid"], "transaction_data_hashes_alg": ["sha-384"], "amount": "100.00" } """
        val encoded = encode(originalJson.encodeToByteArray())
        val pinnedIssuedAt = Clock.System.now().epochSeconds
        val resolved = ResolvedOid4vpRequest(
            request = AuthorizationRequest(clientId = "https://verifier.example", nonce = "nonce-value"),
            dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "pid", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:pid")))),
            verifierInfo = VerifierInfo(clientId = "https://verifier.example", clientIdScheme = ClientIdScheme.REDIRECT_URI),
            transactionData = listOf(ParsedTransactionDataEntry(TransactionDataEntry("payment", listOf("pid"), listOf("sha-384")), 0, encoded)),
        )
        val request = Oid4vpSdJwtHolderBindingRequest(
            "wallet-1", "approved-wallet-operation", resolved,
            listOf(SelectedCredential("pid", "stored-pid", JsonPrimitive(credential), CredentialFormat.SD_JWT_VC, holderKeyRef = alias)),
            issuedAtEpochSeconds = pinnedIssuedAt,
        )
        val approved = provider.prepareHolderBinding(request).getOrThrow()
        assertEquals(1, approved.size)
        assertEquals(digest("SHA-256", preparedInputs.single().encodeToByteArray()), approved.single().operationHash)
        // The native executor persists this iat before approval and restores it on submission.
        // Advance the real clock to prove that replaying that pin, rather than wall time, wins.
        Thread.sleep(1100)
        assertTrue(Clock.System.now().epochSeconds > pinnedIssuedAt)
        val presented = provider.applyHolderBinding(request).getOrThrow().single().presentation.jsonPrimitive.content
        assertEquals(2, preparedInputs.size)
        assertEquals(preparedInputs[0], preparedInputs[1])
        assertEquals(listOf(preparedInputs[0]), signedInputs)
        val kbJwt = presented.substringAfterLast('~')
        val parts = kbJwt.split('.')
        val payload = Json.parseToJsonElement(Base64.getUrlDecoder().decode(parts[1]).decodeToString()).jsonObject
        assertEquals(pinnedIssuedAt, payload.getValue("iat").jsonPrimitive.long)
        assertEquals("sha-384", payload.getValue("transaction_data_hashes_alg").jsonPrimitive.content)
        assertEquals(listOf(digest("SHA-384", encoded.encodeToByteArray())), payload.getValue("transaction_data_hashes").jsonArray.map { it.jsonPrimitive.content })
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(holderKey.public)
        verifier.update("${parts[0]}.${parts[1]}".encodeToByteArray())
        assertTrue(verifier.verify(Base64.getUrlDecoder().decode(parts[2])))
        verifier.initVerify(holderKey.public)
        verifier.update("${parts[0]}.${parts[1]}tampered".encodeToByteArray())
        assertFalse(verifier.verify(Base64.getUrlDecoder().decode(parts[2])))
    }

    private fun keyPair() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private fun sign(key: KeyPair, input: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(key.private); update(input); sign()
    }
    private fun digest(algorithm: String, input: ByteArray) = encode(MessageDigest.getInstance(algorithm).digest(input))
    private fun encode(input: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(input)
}
