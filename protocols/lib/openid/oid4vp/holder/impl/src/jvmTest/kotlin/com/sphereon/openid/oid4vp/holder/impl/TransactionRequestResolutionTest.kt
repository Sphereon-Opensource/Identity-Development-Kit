/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vp.holder.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.core.defaults.app.staticMinimalTestAppGraph
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.oauth2.client.JarService
import com.sphereon.crypto.jose.jws.JwtService
import com.sphereon.crypto.resolution.IdentifierService
import com.sphereon.crypto.resolution.extern.MultiExternalIdentifierService
import com.sphereon.ktor.http.client.ParseUriQueryCommandImpl
import com.sphereon.ktor.http.client.FetchRequestUriCommandImpl
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.openid.oid4vp.common.impl.UnavailableOid4vpRequestTrustMaterialProvider
import com.sphereon.openid.oid4vp.common.impl.ParseClientIdCommandImpl
import com.sphereon.openid.oid4vp.common.impl.ValidateClientIdCommandImpl
import com.sphereon.openid.oid4vp.holder.impl.command.ResolveClientMetadataCommandImpl
import java.net.URLEncoder
import com.sphereon.openid.oid4vp.holder.ParseAuthorizationRequestCommandService
import com.sphereon.openid.oid4vp.common.ParseClientIdCommand
import com.sphereon.openid.oid4vp.common.ParseTransactionDataArgs
import com.sphereon.openid.oid4vp.common.ParseTransactionDataCommand
import com.sphereon.openid.oid4vp.common.ValidateClientIdCommand
import com.sphereon.openid.oid4vp.common.impl.ParseTransactionDataCommandImpl
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.holder.command.ResolveClientMetadataCommand
import java.lang.reflect.Proxy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class TransactionRequestResolutionTest {
    private val execution = staticMinimalTestAppGraph(this, "transaction-request-test", "test", "1.0.0")
        .userContextManager.getAnonymous().sessionContextManager.getAnonymous().asCoreApiServiceGraph().serviceExecution
    private val vector = """{"type":"payment","credential_ids":["pid"],"transaction_data_hashes_alg":["sha-256"],"amount":"1.00"}"""
        .encodeToByteArray().encodeToBase64Url()
    private val dcql = Json.parseToJsonElement("""{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["https://credentials.example/pid"]},"claims":[{"path":["given_name"]}]}]}""")
    private val request = AuthorizationRequest(clientId = "did:web:verifier.example", responseType = "vp_token",
        additionalParameters = mapOf("dcql_query" to dcql, "transaction_data" to JsonArray(listOf(JsonPrimitive(vector)))))

    @Test
    fun publicUriParseAndResolvePreserveExactTransactionArrayAndEncodedEntries() = runTest {
        val second = """{"type":"payment","credential_ids":["pid"],"transaction_data_hashes_alg":["sha-256"],"amount":"2.00"}"""
            .encodeToByteArray().encodeToBase64Url()
        val entries = JsonArray(listOf(JsonPrimitive(vector), JsonPrimitive(second)))
        val parser = uriParser()
        val parsed = parser.parseAuthorizationRequest(transactionUri(entries.toString()), null)
        assertTrue(parsed.isOk, "Public authorization request parse must succeed")
        val actual = assertIs<JsonArray>(parsed.value.additionalParameters["transaction_data"])
        assertEquals(entries, actual)
        assertIs<JsonPrimitive>(parsed.value.additionalParameters["vendor_extension"])
        val resolved = fullResolver().execute(parsed.value)
        assertTrue(resolved.isOk, "Public authorization request resolve must accept the fixture vector")
        assertEquals(listOf(vector, second), resolved.value.transactionData!!.map { it.encoded })
    }

    @Test
    fun publicUriParseRejectsNonArrayAndNonStringTransactionValues() = runTest {
        for (raw in listOf("null", "{}", "broken-json", "[null]", "[123]", "[true]", "[{}]", "[[]]")) {
            val result = uriParser().parseAuthorizationRequest(transactionUri(raw), null)
            assertTrue(result.isErr, "Invalid transaction array shape must fail parsing")
        }
    }

    private fun transactionUri(raw: String): String {
        fun encode(value: String) = URLEncoder.encode(value, Charsets.UTF_8)
        return "openid4vp://?client_id=" + encode("redirect_uri:https://verifier.example/cb") +
            "&response_type=vp_token&response_mode=direct_post&response_uri=" + encode("https://verifier.example/cb") +
            "&nonce=nonce-12345678&dcql_query=" + encode(dcql.toString()) + "&transaction_data=" + encode(raw) +
            "&vendor_extension=" + encode("{opaque extension string}")
    }

    private fun uriParser(): ParseAuthorizationRequestCommandService {
        val factory = command(HttpClientFactory::class.java)
        return ParseAuthorizationRequestCommandImpl(execution, ParseUriQueryCommandImpl(execution),
            FetchRequestUriCommandImpl(execution, factory), command(JarService::class.java), factory,
            command(MultiExternalIdentifierService::class.java), command(JwtService::class.java),
            UnavailableOid4vpRequestTrustMaterialProvider())
    }

    private fun fullResolver(): ResolveAuthorizationRequestCommandImpl {
        val factory = command(HttpClientFactory::class.java)
        return ResolveAuthorizationRequestCommandImpl(ParseClientIdCommandImpl(execution),
            ValidateClientIdCommandImpl(execution, command(IdentifierService::class.java), UnavailableOid4vpRequestTrustMaterialProvider()),
            ResolveClientMetadataCommandImpl(factory, execution), ParseTransactionDataCommandImpl(execution), execution = execution)
    }

    @Test
    fun exactPaymentVectorParsesAndBindsToOmittedNativeHolderBindingDefault() = runTest {
        val parsed = ParseTransactionDataCommandImpl(execution).execute(ParseTransactionDataArgs(listOf(vector)))
        assertTrue(parsed.isOk)
        val query = Json.decodeFromJsonElement(DcqlQuery.serializer(), dcql)
        assertTrue(query.credentials.single().require_cryptographic_holder_binding)
        assertTrue(validateTransactionDataHolderBinding(query, parsed.value.entries).isOk)
        val disabled = query.copy(credentials = query.credentials.map { it.copy(require_cryptographic_holder_binding = false) })
        assertTrue(validateTransactionDataHolderBinding(disabled, parsed.value.entries).isErr)
        val unknown = query.copy(credentials = query.credentials.map { it.copy(id = "other") })
        assertTrue(validateTransactionDataHolderBinding(unknown, parsed.value.entries).isErr)
        assertFalse(parsed.value.entries.isEmpty())
    }

    @Test
    fun transactionParserStillRefusesMalformedInput() = runTest {
        val parsed = ParseTransactionDataCommandImpl(execution).execute(ParseTransactionDataArgs(listOf("!")))
        assertTrue(parsed.isErr)
    }

    @Test
    fun nativeResolverPreservesNestedRefusalAndCancellation() = runTest {
        val nativeError = IdkError.ILLEGAL_ARGUMENT_ERROR(message = "private-request-detail")
        val refused = resolver(command(ParseTransactionDataCommand::class.java, Err(nativeError)))
            .execute(request)
        assertTrue(refused.isErr)
        assertSame(nativeError, refused.error)
        val cancellation = CancellationException("cancel native transaction parse")
        val cancelled = resolver(command(ParseTransactionDataCommand::class.java, thrown = cancellation))
        try {
            cancelled.execute(request)
            error("Cancellation must propagate")
        } catch (actual: CancellationException) {
            // Coroutine stack recovery may copy cancellation while retaining its cause.
            assertEquals(cancellation.message, actual.message)
            assertTrue(generateSequence<Throwable>(actual) { it.cause }.any { it === cancellation },
                "Cancellation must retain the original exception in its cause chain")
        }
    }

    private fun resolver(parse: ParseTransactionDataCommand) = ResolveAuthorizationRequestCommandImpl(
        parseClientIdCommand = command(ParseClientIdCommand::class.java),
        validateClientIdCommand = command(ValidateClientIdCommand::class.java),
        resolveClientMetadataCommand = command(ResolveClientMetadataCommand::class.java),
        parseTransactionDataCommand = parse, execution = execution)

    private fun <T> command(type: Class<T>, response: Any? = null, thrown: Throwable? = null): T = type.cast(
        Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, _ ->
            if (method.name == "execute") {
                thrown?.let { throw it }
                response ?: error("Unused native command reached")
            } else error("Unexpected native command call")
        })
}
