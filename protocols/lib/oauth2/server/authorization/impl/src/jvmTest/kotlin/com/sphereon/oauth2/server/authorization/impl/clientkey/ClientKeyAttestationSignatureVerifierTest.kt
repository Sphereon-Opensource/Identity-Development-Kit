/* © 2026 Sphereon International B.V. - Apache-2.0 */
package com.sphereon.oauth2.server.authorization.impl.clientkey

import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.impl.testutil.OAuth2ServerTestContext
import dev.zacsweers.metro.ContributesTo
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

@ContributesTo(SessionScope::class)
interface ClientKeyAttestationTestGraph {
    val clientKeyAttestationSignatureVerifier: ClientKeyAttestationSignatureVerifier
}

class ClientKeyAttestationSignatureVerifierTest {
    @Test
    fun verifiesRealLeafSignatureAgainstConfiguredRoot() = runTest {
        val ctx = OAuth2ServerTestContext("client-key-attestation-x5c", this)
        val verifier = (ctx.session.graph as ClientKeyAttestationTestGraph).clientKeyAttestationSignatureVerifier
        // Public vectors from the crypto-core explicit-certificate-pin regression tests.
        val root = fixture("root.pem")
        val jwt = fixture("signed.jwt")
        val parts = jwt.split('.').toMutableList()
        val decoder = Base64.getUrlDecoder()
        val header = Json.parseToJsonElement(decoder.decode(parts[0]).decodeToString()).jsonObject

        val verified = assertIs<KeyAttestationSignatureCheck.Valid>(verifier.verify(jwt, header, listOf(root)))
        assertEquals(JsonPrimitive("test"), verified.claims["sub"])
        assertIs<KeyAttestationSignatureCheck.Invalid>(verifier.verify(jwt, header, listOf(fixture("ec-leaf.pem"))))

        val signature = decoder.decode(parts[2])
        signature[0] = (signature[0].toInt() xor 1).toByte()
        parts[2] = Base64.getUrlEncoder().withoutPadding().encodeToString(signature)
        assertIs<KeyAttestationSignatureCheck.Invalid>(verifier.verify(parts.joinToString("."), header, listOf(root)))
    }

    private fun fixture(name: String): String =
        checkNotNull(javaClass.getResourceAsStream("/client-key-attestation/$name")).bufferedReader().use { it.readText().trim() }
}
