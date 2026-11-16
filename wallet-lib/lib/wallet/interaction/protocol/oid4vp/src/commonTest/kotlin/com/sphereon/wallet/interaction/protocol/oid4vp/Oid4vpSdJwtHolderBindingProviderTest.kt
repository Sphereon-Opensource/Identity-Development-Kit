/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.openid.oid4vp.common.ParsedTransactionDataEntry
import com.sphereon.openid.oid4vp.common.TransactionDataEntry
import com.sphereon.wallet.wsca.Wsca
import com.sphereon.wallet.wsca.WscaSigningRequest
import com.sphereon.wallet.wsca.WscaPreparedSigning
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.openid.oid4vp.holder.SelectedCredential
import com.sphereon.openid.oid4vp.holder.VerifierInfo
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Oid4vpSdJwtHolderBindingProviderTest {
    @Test
    fun transactionDataExplicitEmptyArrayFailsBeforeWsca() = runTest {
        val fixture = transactionFixture(emptyList())
        val result = fixture.provider.applyHolderBinding(fixture.request)
        assertTrue(result.isErr)
        assertEquals("oid4vp.transaction_data_binding_failed", result.error.code)
        assertTrue(result.error.message.defaultMessage.contains("non-empty array"))
        assertTrue(fixture.wsca.ensureAliases.isEmpty())
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataHashesOriginalEncodedStringWithDefaultSha256() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first"))))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        val payload = signedPayload(fixture.wsca.signCalls.single().signingInput)
        val expected = hash(fixture.request.request.transactionData!!.single().encoded.encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url()
        assertEquals(listOf(expected), payload.getValue("transaction_data_hashes").jsonArray.map { it.jsonPrimitive.content })
        assertEquals("sha-256", payload["transaction_data_hashes_alg"]?.jsonPrimitive?.content ?: "sha-256")
    }

    @Test
    fun transactionDataExplicitSha384UsesNegotiatedAlgorithmAndIncludesMetadata() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first"), listOf("sha-384"))))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        val payload = signedPayload(fixture.wsca.signCalls.single().signingInput)
        assertEquals("sha-384", payload.getValue("transaction_data_hashes_alg").jsonPrimitive.content)
        val expected = hash(fixture.request.request.transactionData!!.single().encoded.encodeToByteArray(), DigestAlg.SHA384).encodeToBase64Url()
        assertEquals(listOf(expected), payload.getValue("transaction_data_hashes").jsonArray.map { it.jsonPrimitive.content })
    }

    @Test
    fun transactionDataBindsOnlyTheSelectedCredentialQuery() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("second"))), selectedIds = listOf("first", "second"))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        val payloads = fixture.wsca.signCalls.associate { it.keyRef.keyRef to signedPayload(it.signingInput) }
        assertFalse(payloads.getValue("holder-first").containsKey("transaction_data_hashes"))
        assertTrue(payloads.getValue("holder-second").containsKey("transaction_data_hashes"))
    }

    @Test
    fun transactionDataOnlyOneSelectedAlternativeAuthorizes() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first", "second"))), selectedIds = listOf("second", "first"))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        assertEquals(1, fixture.wsca.signCalls.count { signedPayload(it.signingInput).containsKey("transaction_data_hashes") })
    }

    @Test
    fun transactionDataCanUseTheLaterSelectedAlternative() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first", "second"))), selectedIds = listOf("second"))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        assertTrue(signedPayload(fixture.wsca.signCalls.single().signingInput).containsKey("transaction_data_hashes"))
    }

    @Test
    fun transactionDataWithoutSelectedAuthorizerFailsBeforeSigning() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("second"))), selectedIds = listOf("first"))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isErr)
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataUnsupportedAlgorithmFailsBeforeSigning() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first"), listOf("md5"))))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isErr)
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataIncompatibleAlgorithmsForOneCredentialFailBeforeSigning() = runTest {
        val fixture = transactionFixture(listOf(
            transactionEntry(listOf("first"), listOf("sha-256")),
            transactionEntry(listOf("first"), listOf("sha-384")),
        ))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isErr)
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataExplicitEmptyAlgorithmListFailsBeforeWsca() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first"), emptyList())))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isErr)
        assertTrue(fixture.wsca.ensureAliases.isEmpty())
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataHolderBindingDisabledFailsBeforeWsca() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first"))), requireHolderBinding = false)
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isErr)
        assertTrue(fixture.wsca.ensureAliases.isEmpty())
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataAssignmentFindsFeasibleAlternativesWithCompatiblePerCredentialAlgorithms() = runTest {
        val fixture = transactionFixture(listOf(
            transactionEntry(listOf("first", "second"), listOf("sha-256")),
            transactionEntry(listOf("first"), listOf("sha-384")),
        ), selectedIds = listOf("first", "second"))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        val payloads = fixture.wsca.signCalls.associate { it.keyRef.keyRef to signedPayload(it.signingInput) }
        assertEquals("sha-384", payloads.getValue("holder-first").getValue("transaction_data_hashes_alg").jsonPrimitive.content)
        assertEquals("sha-256", payloads.getValue("holder-second").getValue("transaction_data_hashes_alg").jsonPrimitive.content)
    }

    @Test
    fun transactionDataOversizedNegotiationFailsBeforeWsca() = runTest {
        val fixture = transactionFixture(List(257) { transactionEntry(listOf("first")) })
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isErr)
        assertTrue(fixture.wsca.ensureAliases.isEmpty())
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataAssignmentSearchBudgetFailsBeforeWsca() = runTest {
        val entries = List(20) { transactionEntry(listOf("first", "second"), listOf("sha-256")) } + listOf(
            transactionEntry(listOf("first", "second"), listOf("sha-384")),
            transactionEntry(listOf("first", "second"), listOf("sha-512")),
        )
        val fixture = transactionFixture(entries, selectedIds = listOf("first", "second"))
        val result = fixture.provider.applyHolderBinding(fixture.request)
        assertTrue(result.isErr)
        assertEquals("oid4vp.transaction_data_limit_exceeded", result.error.code)
        assertTrue(fixture.wsca.ensureAliases.isEmpty())
        assertTrue(fixture.wsca.signCalls.isEmpty())
    }

    @Test
    fun transactionDataAssignmentIsIndependentOfSelectedCredentialOrder() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first", "second"))), selectedIds = listOf("second", "first"))
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        val firstInputs = fixture.wsca.signCalls.associate { it.keyRef.keyRef to it.signingInput.decodeToString() }
        fixture.wsca.signCalls.clear()
        assertTrue(fixture.provider.applyHolderBinding(fixture.request.copy(selectedCredentials = fixture.request.selectedCredentials.reversed())).isOk)
        assertEquals(firstInputs, fixture.wsca.signCalls.associate { it.keyRef.keyRef to it.signingInput.decodeToString() })
    }

    @Test
    fun transactionDataHashesRetainOriginalRequestEntryOrder() = runTest {
        val entries = listOf(transactionEntry(listOf("first", "second")), transactionEntry(listOf("first")))
        val fixture = transactionFixture(entries)
        assertTrue(fixture.provider.applyHolderBinding(fixture.request).isOk)
        val payload = signedPayload(fixture.wsca.signCalls.single().signingInput)
        val expected = entries.map { hash(it.encoded.encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url() }
        assertEquals(expected, payload.getValue("transaction_data_hashes").jsonArray.map { it.jsonPrimitive.content })
    }

    @Test
    fun transactionDataPreparedAndAppliedSigningInputsAreIdentical() = runTest {
        val fixture = transactionFixture(listOf(transactionEntry(listOf("first"), listOf("sha-512"))))
        val preparedInputs = mutableListOf<String>()
        val wsca = object : Wsca by fixture.wsca {
            override suspend fun prepareSign(request: WscaSigningRequest): IdkResult<WscaPreparedSigning, IdkError> {
                preparedInputs += request.signingInput.decodeToString()
                return fixture.wsca.prepareSign(request)
            }
        }
        val provider = SecureComponentOid4vpSdJwtHolderBindingProvider(wsca)
        assertTrue(provider.prepareHolderBinding(fixture.request).isOk)
        assertTrue(provider.applyHolderBinding(fixture.request).isOk)
        assertEquals(2, preparedInputs.size)
        assertEquals(preparedInputs[0], preparedInputs[1])
        assertEquals(preparedInputs[0], fixture.wsca.signCalls.single().signingInput.decodeToString())
        assertTrue(signedPayload(fixture.wsca.signCalls.single().signingInput).containsKey("transaction_data_hashes"))
    }

    private data class TransactionFixture(val provider: SecureComponentOid4vpSdJwtHolderBindingProvider, val wsca: RecordingWsca, val request: Oid4vpSdJwtHolderBindingRequest)

    private fun transactionFixture(entries: List<ParsedTransactionDataEntry>, selectedIds: List<String> = listOf("first"), requireHolderBinding: Boolean = true): TransactionFixture {
        val key = """{"kty":"EC","crv":"P-256","x":"holder-x","y":"holder-y"}"""
        val wsca = RecordingWsca(publicKeyJwks = selectedIds.associate { "holder-$it" to key })
        val selected = selectedIds.map { id -> SelectedCredential(
            credentialQueryId = id, credentialId = "credential-$id", presentation = JsonPrimitive(sdJwtCredential("subject-$id", key)),
            credentialFormat = CredentialFormat.SD_JWT_VC, holderKeyRef = "holder-$id",
        ) }
        return TransactionFixture(
            SecureComponentOid4vpSdJwtHolderBindingProvider(wsca), wsca,
            Oid4vpSdJwtHolderBindingRequest("wallet-1", "approved-operation", sdJwtResolvedRequest().copy(
                transactionData = entries.mapIndexed { index, entry -> entry.copy(transactionDataIndex = index) },
                dcqlQuery = sdJwtResolvedRequest().dcqlQuery!!.let { query -> query.copy(credentials = query.credentials.map { it.copy(require_cryptographic_holder_binding = requireHolderBinding) }) },
            ), selected, issuedAtEpochSeconds = 1234L),
        )
    }

    private fun transactionEntry(ids: List<String>, algorithms: List<String>? = null): ParsedTransactionDataEntry {
        val json = buildJsonObject {
            put("type", "payment")
            put("credential_ids", JsonArray(ids.map(::JsonPrimitive)))
            algorithms?.let { put("transaction_data_hashes_alg", JsonArray(it.map(::JsonPrimitive))) }
            put("amount", "100.00")
        }
        // Whitespace is intentional: hash the encoded string, never reconstructed JSON.
        val encoded = (" " + json.toString() + " ").encodeToByteArray().encodeToBase64Url()
        return ParsedTransactionDataEntry(TransactionDataEntry("payment", ids, algorithms), 0, encoded)
    }

    private fun signedPayload(input: ByteArray): JsonObject =
        Json.parseToJsonElement(input.decodeToString().split('.')[1].decodeFromBase64Url().decodeToString()).jsonObject

    @Test
    fun sdJwtCredentialsWithDistinctSubjectsAndBindingKeysProduceIndependentKeyBindings() = runTest {
        val firstKey = """{"kty":"EC","crv":"P-256","x":"first-x","y":"first-y"}"""
        val secondKey = """{"kty":"EC","crv":"P-256","x":"second-x","y":"second-y"}"""
        val wsca = RecordingWsca(publicKeyJwks = mapOf("holder-alias-first" to firstKey, "holder-alias-second" to secondKey))
        val provider = SecureComponentOid4vpSdJwtHolderBindingProvider(wsca)
        val first = SelectedCredential(
            credentialQueryId = "first",
            credentialId = "sdjwt-first",
            presentation = JsonPrimitive(sdJwtCredential("subject-first", firstKey)),
            credentialFormat = CredentialFormat.SD_JWT_VC,
            holderKeyRef = "holder-alias-first",
        )
        val second = first.copy(
            credentialQueryId = "second",
            credentialId = "sdjwt-second",
            presentation = JsonPrimitive(sdJwtCredential("subject-second", secondKey)),
            holderKeyRef = "holder-alias-second",
        )

        val result = provider.applyHolderBinding(
            Oid4vpSdJwtHolderBindingRequest(
                walletUnitId = "wallet-1",
                operationBinding = "attended-operation-1",
                request = sdJwtResolvedRequest(),
                selectedCredentials = listOf(first, second),
            ),
        )

        assertTrue(result.isOk, result.errorOrNull()?.message?.defaultMessage)
        assertEquals(2, wsca.signCalls.size, "each resolved holder binding key requires an independent KB-JWT")
        assertEquals(listOf("holder-alias-first", "holder-alias-second"), wsca.ensureAliases)
        assertEquals(2, result.value.size)
        assertTrue(result.value.all { it.sdJwtKeyBindingApplied })
        assertTrue(result.value[0].presentation != result.value[1].presentation)
    }

    @Test
    fun publicKeyComparisonIgnoresMetadataButRequiresIdenticalEcKeyMaterial() {
        val credentialKey = jwk("""{"kty":"EC","crv":"P-256","x":"x-one","y":"y-one","kid":"issued"}""")
        val sameKey = jwk("""{"kty":"EC","crv":"P-256","x":"x-one","y":"y-one","kid":"runtime","alg":"ES256"}""")
        val differentKey = jwk("""{"kty":"EC","crv":"P-256","x":"x-two","y":"y-two","kid":"issued"}""")

        assertTrue(samePublicKey(credentialKey, sameKey))
        assertFalse(samePublicKey(credentialKey, differentKey))
    }

    @Test
    fun publicKeyComparisonRejectsMissingOrUnsupportedKeyMaterial() {
        assertFalse(samePublicKey(jwk("""{"kty":"EC","crv":"P-256","x":"x"}"""), jwk("""{"kty":"EC","crv":"P-256","x":"x","y":"y"}""")))
        assertFalse(samePublicKey(jwk("""{"kty":"oct","k":"secret"}"""), jwk("""{"kty":"oct","k":"secret"}""")))
    }

    @Test
    fun didJwkCredentialUsesItsEmbeddedPublicKeyForHolderBinding() = runTest {
        val holderKey = """{"kty":"EC","crv":"P-256","x":"holder-x","y":"holder-y"}"""
        val didMethod = "did:jwk:${holderKey.encodeToByteArray().encodeToBase64Url()}#0"
        val wsca = RecordingWsca(publicKeyJwks = mapOf("holder-alias-first" to holderKey))
        val provider = SecureComponentOid4vpSdJwtHolderBindingProvider(wsca)
        val credential = SelectedCredential(
            credentialQueryId = "first",
            credentialId = "sdjwt-did-bound",
            presentation = JsonPrimitive(sdJwtCredentialWithKid(didMethod)),
            credentialFormat = CredentialFormat.SD_JWT_VC,
            holderKeyRef = "holder-alias-first",
        )

        val result = provider.applyHolderBinding(
            Oid4vpSdJwtHolderBindingRequest("wallet-1", "attended-operation-1", sdJwtResolvedRequest(), listOf(credential)),
        )

        assertTrue(result.isOk, result.errorOrNull()?.message?.defaultMessage)
        assertEquals(1, wsca.signCalls.size)
        assertTrue(result.value.single().sdJwtKeyBindingApplied)
    }

    @Test
    fun didJwkHolderBindingRejectsWrongOrMalformedVerificationMethod() = runTest {
        val issuedKey = """{"kty":"EC","crv":"P-256","x":"issued-x","y":"issued-y"}"""
        val runtimeKey = """{"kty":"EC","crv":"P-256","x":"runtime-x","y":"runtime-y"}"""
        val didMethod = "did:jwk:${issuedKey.encodeToByteArray().encodeToBase64Url()}#0"
        val wsca = RecordingWsca(publicKeyJwks = mapOf("holder-alias-first" to runtimeKey))
        val provider = SecureComponentOid4vpSdJwtHolderBindingProvider(wsca)
        suspend fun present(kid: String) = provider.applyHolderBinding(
            Oid4vpSdJwtHolderBindingRequest(
                "wallet-1", "attended-operation-1", sdJwtResolvedRequest(),
                listOf(SelectedCredential("first", "sdjwt-did-bound", JsonPrimitive(sdJwtCredentialWithKid(kid)),
                    credentialFormat = CredentialFormat.SD_JWT_VC, holderKeyRef = "holder-alias-first")),
            ),
        )

        assertEquals("oid4vp.key_binding_key_mismatch", present(didMethod).errorOrNull()?.code)
        assertEquals("oid4vp.key_binding_cnf_jwk_missing", present("did:jwk:invalid#1").errorOrNull()?.code)
        assertTrue(wsca.signCalls.isEmpty())
    }

    private fun jwk(value: String): JsonObject = Json.parseToJsonElement(value) as JsonObject

    private fun sdJwtResolvedRequest() = ResolvedOid4vpRequest(
        request = AuthorizationRequest(clientId = "https://verifier.example/client", nonce = "request-nonce"),
        dcqlQuery = DcqlQuery(
            credentials = listOf(
                DcqlCredentialQuery(id = "first", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:sdjwt")),
                DcqlCredentialQuery(id = "second", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:sdjwt")),
            ),
        ),
        verifierInfo = VerifierInfo(clientId = "https://verifier.example/client", clientIdScheme = ClientIdScheme.REDIRECT_URI),
    )

    private fun sdJwtCredential(subject: String, holderJwk: String): String {
        val header = """{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteArray().encodeToBase64Url()
        val payload = buildJsonObject {
            put("iss", "https://issuer.example")
            put("sub", subject)
            put("cnf", Json.parseToJsonElement("{\"jwk\":$holderJwk}"))
        }.toString().encodeToByteArray().encodeToBase64Url()
        return "$header.$payload.issuer-signature~"
    }

    private fun sdJwtCredentialWithKid(kid: String): String {
        val header = """{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteArray().encodeToBase64Url()
        val payload = buildJsonObject {
            put("iss", "https://issuer.example")
            put("cnf", buildJsonObject { put("kid", kid) })
        }.toString().encodeToByteArray().encodeToBase64Url()
        return "$header.$payload.issuer-signature~"
    }
}
