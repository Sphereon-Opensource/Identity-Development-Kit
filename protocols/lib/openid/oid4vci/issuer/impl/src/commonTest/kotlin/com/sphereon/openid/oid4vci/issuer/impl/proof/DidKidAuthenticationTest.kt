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

package com.sphereon.openid.oid4vci.issuer.impl.proof

import com.sphereon.crypto.core.jose.Jwk
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The DID kid rules shared by the JWT proof path and the key-attestation proof path: a DID counts as
 * proven only when its verification method is in the `authentication` relationship and its key is
 * the proven (JWT) or attested (attestation) key.
 */
class DidKidAuthenticationTest {
    private val kid = "did:web:holder.example#key-1"
    private val key = jwk(x = "nUWAoAv3XZith8E7i19OdaxOLYFOwM-Z2EuM02TirT4", y = "HskHU8BjUi1U9Xqi7Swmj8gwAK_0xkcDjEW_71SosEY")
    private val otherKey = jwk(x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")

    private fun jwk(x: String, y: String, kid: String? = null): Jwk =
        Jwk.fromJsonObject(
            buildJsonObject {
                put("kty", "EC")
                put("crv", "P-256")
                put("x", x)
                put("y", y)
                kid?.let { put("kid", it) }
            },
        )

    private fun resolver(authentication: Boolean, assertionMethod: Boolean = false, methodKey: Jwk = key) =
        StubDidResolver(mapOf(kid to didResolution(kid, methodKey, authentication, assertionMethod)))

    @Test
    fun aMethodInAuthenticationYieldsItsKey() = runTest {
        val resolved = resolveAuthenticationMethodKey(resolver(authentication = true), kid)
        assertTrue(resolved.isOk, "an authentication method must resolve: ${if (resolved.isErr) resolved.error else ""}")
        assertEquals(key.toJsonObject(), resolved.value)
    }

    @Test
    fun aMethodOnlyInAssertionMethodIsRefused() = runTest {
        val resolved = resolveAuthenticationMethodKey(resolver(authentication = false, assertionMethod = true), kid)
        assertTrue(resolved.isErr)
        assertEquals("invalid_proof", resolved.error.code)
        assertTrue(resolved.error.message.defaultMessage.contains("authentication"))
    }

    @Test
    fun aKidWithoutFragmentOrWithAnUnresolvableDidIsRefused() = runTest {
        assertTrue(resolveAuthenticationMethodKey(resolver(authentication = true), "did:web:holder.example").isErr)
        assertTrue(resolveAuthenticationMethodKey(StubDidResolver(emptyMap()), kid).isErr)
    }

    @Test
    fun attestedDidKidIsProvenWhenItsAuthenticationKeyMatchesTheAttestedKey() = runTest {
        val verified = verifyAttestedKeyDid(resolver(authentication = true), jwk(x = key.x!!, y = key.y!!, kid = kid))
        assertTrue(verified.isOk, "matching key must verify: ${if (verified.isErr) verified.error else ""}")
        assertEquals("did:web:holder.example", verified.value)
    }

    @Test
    fun attestedDidKidWhoseMethodKeyDiffersFromTheAttestedKeyIsRefused() = runTest {
        val verified = verifyAttestedKeyDid(resolver(authentication = true, methodKey = otherKey), jwk(x = key.x!!, y = key.y!!, kid = kid))
        assertTrue(verified.isErr)
        assertEquals("invalid_proof", verified.error.code)
        assertTrue(verified.error.message.defaultMessage.contains("does not match"))
    }

    @Test
    fun attestedDidKidThatDoesNotResolveOrIsNotInAuthenticationIsRefused() = runTest {
        val attested = jwk(x = key.x!!, y = key.y!!, kid = kid)
        assertTrue(verifyAttestedKeyDid(StubDidResolver(emptyMap()), attested).isErr)
        assertTrue(verifyAttestedKeyDid(resolver(authentication = false, assertionMethod = true), attested).isErr)
    }

    @Test
    fun attestedKeyWithoutADidKidProvesNoDid() = runTest {
        assertNull(verifyAttestedKeyDid(StubDidResolver(emptyMap()), jwk(x = key.x!!, y = key.y!!)).value)
        assertNull(verifyAttestedKeyDid(StubDidResolver(emptyMap()), jwk(x = key.x!!, y = key.y!!, kid = "key-1")).value)
    }
}
