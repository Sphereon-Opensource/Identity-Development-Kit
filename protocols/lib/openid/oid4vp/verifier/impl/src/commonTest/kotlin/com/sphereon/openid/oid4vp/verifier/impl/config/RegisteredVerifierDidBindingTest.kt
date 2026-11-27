/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vp.verifier.impl.config

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.did.models.DidDocument
import com.sphereon.did.models.VerificationMethod
import com.sphereon.did.models.VerificationMethodOrReference
import com.sphereon.did.resolver.DidDereferenceOptions
import com.sphereon.did.resolver.DidDereferenceResult
import com.sphereon.did.resolver.DidResolutionOptions
import com.sphereon.did.resolver.DidResolutionResult
import com.sphereon.did.resolver.DidResolverRegistry
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class RegisteredVerifierDidBindingTest {
    private val key = Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
    private val otherKey = key.copy(x = "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw")

    @Test
    fun resolvesExactWebPathAndWebvhAuthenticationMethod() = runTest {
        for ((method, did) in listOf(
            "web" to "did:web:verifier.example:production",
            "webvh" to "did:webvh:QmExample:verifier.example:production",
        )) {
            val current = document(did)
            val binding = resolveRegisteredVerifierDidBinding(RegisteredDid(current), method, "$did#authentication", key)
            assertEquals(did, binding.did)
            assertEquals("$did#authentication", binding.verificationMethodId)
        }
    }

    @Test
    fun refusesKeysOutsideTheSelectedAuthenticationRelationship() = runTest {
        val did = "did:web:verifier.example"
        val current = document(did)
        assertFailsWith<IllegalStateException> {
            requireVerifierAuthenticationKey(current, "$did#authentication", otherKey)
        }
        assertFailsWith<IllegalStateException> {
            requireVerifierAuthenticationKey(current.copy(authentication = emptyList()), "$did#authentication", key)
        }
        assertFailsWith<IllegalStateException> {
            requireVerifierAuthenticationKey(
                current.copy(authentication = listOf(VerificationMethodOrReference.fromReference("did:web:foreign.example#authentication"))),
                "$did#authentication",
                key,
            )
        }
    }

    private fun document(did: String): DidDocument = DidDocument(
        id = did,
        verificationMethod = listOf(VerificationMethod("#authentication", "JsonWebKey2020", did, publicKeyJwk = key)),
        authentication = listOf(VerificationMethodOrReference.fromReference("#authentication")),
    )

    private class RegisteredDid(private val document: DidDocument) : DidResolverRegistry {
        override fun getResolver(method: String) = null
        override fun getCapabilities(method: String) = null
        override fun getSupportedMethods() = listOf("web", "webvh")
        override fun hasResolver(method: String) = method in getSupportedMethods()

        override suspend fun resolve(did: String, options: DidResolutionOptions): IdkResult<DidResolutionResult, IdkError> {
            assertEquals(document.id, did)
            return Ok(DidResolutionResult.success(document))
        }

        override suspend fun dereference(didUrl: String, options: DidDereferenceOptions): IdkResult<DidDereferenceResult, IdkError> =
            error("The selected method is resolved from the active DID document")
    }
}
