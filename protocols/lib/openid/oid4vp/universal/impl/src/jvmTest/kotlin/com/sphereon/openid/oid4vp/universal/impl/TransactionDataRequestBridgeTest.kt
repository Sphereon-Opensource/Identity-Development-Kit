/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.openid.oid4vp.universal.impl

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.jose.jws.JwsCompact
import com.sphereon.crypto.jose.jws.JwtServiceImpl
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.crypto.resolution.managed.ManagedOptsAlias
import com.sphereon.oauth2.client.command.CreateSignedJarArgs
import com.sphereon.oauth2.client.command.CreateSignedJarCommand
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.universal.CreateAuthRequestServiceCommand
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestInput
import com.sphereon.openid.oid4vp.verifier.impl.Oid4VpVerifierServiceImpl
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Runs the native Universal command, native persisted verifier request and production JAR signer. */
class TransactionDataRequestBridgeTest {
    @Test
    fun transactionDataSurvivesNativeCreationPersistenceAndSignedJar() = runTest {
        // Deliberate whitespace and explicit algorithm ordering prove no decode/re-encode occurs.
        val encoded = """ { "type": "payment", "credential_ids": ["pid"], "transaction_data_hashes_alg": ["sha-384", "sha-256"], "amount": "100.00" } """
            .encodeToByteArray().encodeToBase64Url()
        assertPersistedAndSignedTransactionData(listOf(encoded))
    }

    @Test
    fun noTransactionDataStaysAbsentFromPersistedRequestAndSignedJar() = runTest {
        assertPersistedAndSignedTransactionData(null)
    }

    @Test
    fun malformedOrUnboundTransactionDataIsRejectedBeforeSessionCreation() = runTest {
        for (data in listOf(
            emptyList(),
            listOf("not-json"),
            listOf("""{"type":"payment","credential_ids":["unknown"]}""".encodeToByteArray().encodeToBase64Url()),
        )) {
            val app = createJvmUniversalOid4vpTestAppGraph(this)
            val session = app.userContextManager.getAnonymous().sessionContextManager.createOrGetFromId("bad-tx", principalType = com.sphereon.di.context.PrincipalType.USER)
            val registry = (session.graph as SessionScopedCommandRegistry.Graph).sessionScopedCommandRegistry
            val command = registry.get(CreateAuthRequestServiceCommand.COMMAND_ID) as CreateAuthRequestServiceCommand
            val result = command.execute(input(data))
            assertTrue(result.isErr, "Malformed transaction data must fail native creation")
            val store = (session.graph as Oid4VpVerifierServiceImpl.Graph).oid4vpVerifierService.authorizationSessionStore
            assertNull(store.getByCorrelationId("tx-bridge").getOrThrow())
        }
    }

    @Test
    fun transactionDataRequiresHolderBindingBeforeNativeSessionCreation() = runTest {
        val encoded = """{"type":"payment","credential_ids":["pid"]}""".encodeToByteArray().encodeToBase64Url()
        val app = createJvmUniversalOid4vpTestAppGraph(this)
        val session = app.userContextManager.getAnonymous().sessionContextManager.createOrGetFromId("unbound-tx", principalType = com.sphereon.di.context.PrincipalType.USER)
        val registry = (session.graph as SessionScopedCommandRegistry.Graph).sessionScopedCommandRegistry
        val command = registry.get(CreateAuthRequestServiceCommand.COMMAND_ID) as CreateAuthRequestServiceCommand
        val requested = input(listOf(encoded)).copy(
            dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(
                id = "pid", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:pid"),
                require_cryptographic_holder_binding = false,
            ))),
        )
        val result = command.execute(requested)
        assertTrue(result.isErr)
        assertTrue(result.error.message.defaultMessage.contains("requires cryptographic holder binding"))
        val store = (session.graph as Oid4VpVerifierServiceImpl.Graph).oid4vpVerifierService.authorizationSessionStore
        assertNull(store.getByCorrelationId("tx-bridge").getOrThrow())
    }

    private suspend fun assertPersistedAndSignedTransactionData(data: List<String>?) {
        val app = createJvmUniversalOid4vpTestAppGraph(this)
        val session = app.userContextManager.getAnonymous().sessionContextManager.createOrGetFromId("tx-bridge", principalType = com.sphereon.di.context.PrincipalType.USER)
        val registry = (session.graph as SessionScopedCommandRegistry.Graph).sessionScopedCommandRegistry
        val command = registry.get(CreateAuthRequestServiceCommand.COMMAND_ID) as CreateAuthRequestServiceCommand
        val output = command.execute(input(data)).getOrThrow()
        val verifier = (session.graph as Oid4VpVerifierServiceImpl.Graph).oid4vpVerifierService
        val persisted = assertNotNull(verifier.authorizationSessionStore.getByCorrelationId(output.correlationId).getOrThrow())
        val expected = data?.let { JsonArray(it.map(::JsonPrimitive)) }
        assertEquals(expected, persisted.authorizationRequest.additionalParameters["transaction_data"])

        val kms = session.graph.asKeyManagerServiceGraph().keyManagerService
        val provider = (app as SoftwareKmsProviderFactoryImpl.Graph).softwareKmsProvider.create(
            SoftwareKmsProviderConfig(id = "tx-bridge-signing"), session.sessionExecution,
        )
        kms.registerProvider(provider, makeDefaultKms = true)
        val alias = "tx-bridge-signing-key"
        kms.generateKeyAsync(providerId = null, alias = alias, alg = SignatureAlgorithm.ECDSA_SHA256, keyVisibility = KeyVisibility.PRIVATE)
        val signer = registry.get(CreateSignedJarCommand.COMMAND_ID) as CreateSignedJarCommand
        val jar = signer.execute(CreateSignedJarArgs(persisted.authorizationRequest, KeyInfo<Nothing>(alias = alias), persisted.authorizationRequest.clientId, "https://wallet.example")).getOrThrow().value
        val jwtService = (session.graph as JwtServiceImpl.Graph).jwtService
        val verification = jwtService.verifyJws(VerifyJwsArgs(jws = JwsCompact(jar), identifier = ManagedOptsAlias(identifier = alias))).getOrThrow()
        assertTrue(verification.isValid, "Native JAR signature must verify")
        assertEquals(expected, verification.parsedPayload["transaction_data"])
        val signedPayload = Json.parseToJsonElement(jar.split('.')[1].decodeFromBase64Url().decodeToString()).jsonObject
        assertEquals(expected, signedPayload["transaction_data"])
        assertEquals(persisted.authorizationRequest, verifier.authorizationSessionStore.getByCorrelationId(output.correlationId).getOrThrow()?.authorizationRequest)
    }

    private fun input(data: List<String>?) = CreateAuthorizationRequestInput(
        dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "pid", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:pid")))),
        clientId = "https://verifier.example",
        responseUri = "https://verifier.example/response",
        requestUriBase = "https://verifier.example",
        correlationId = "tx-bridge",
        transactionData = data,
    )
}
