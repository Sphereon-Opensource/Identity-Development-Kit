/* Copyright 2026 Sphereon International B.V. */
package com.sphereon.sdjwt.vc

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.jose.jws.command.CreateJwsOpts
import com.sphereon.crypto.resolution.IdentifierContext
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import com.sphereon.di.session.SessionScope
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.sdjwt.IssueSdJwtArgs
import com.sphereon.sdjwt.PresentSdJwtArgs
import com.sphereon.sdjwt.SdJwtServiceImpl
import com.sphereon.sdjwt.VerifySdJwtArgs
import com.sphereon.sdjwt.dsl.sdJwtPayload
import com.sphereon.sdjwt.testutil.SdJwtTestContext
import com.sphereon.sdjwt.vc.command.VerifySdJwtVcCommandImpl
import com.sphereon.sdjwt.vc.command.VerifySdJwtVcPresentationCommandImpl
import dev.zacsweers.metro.ContributesTo
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock

@ContributesTo(SessionScope::class)
interface SdJwtVcValidationBoundaryGraph {
    val httpClientFactory: HttpClientFactory
}

class SdJwtVcValidationBoundaryTest {
    @Test
    fun nativeWrapperRejectsRealInvalidSignatureWhileBaseRetainsDetailedResult() = runTest {
        val f = Fixture.create(this)
        val issued = f.issue()
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(issued, f.options)).isOk)
        val altered = alterIssuerSignature(issued)
        val detailed = f.base.verifySdJwt(VerifySdJwtArgs(altered, trustedJwks = f.options.trustedJwks))
        assertTrue(detailed.isOk)
        assertFalse(detailed.value.signatureValid)
        assertFalse(detailed.value.isValid)
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(altered, f.options)).isErr)
    }

    @Test
    fun nativeWrapperRejectsExpiredCredentialWithRealValidSignature() = runTest {
        val f = Fixture.create(this)
        val issued = f.issue(expired = true)
        val detailed = f.base.verifySdJwt(VerifySdJwtArgs(issued, trustedJwks = f.options.trustedJwks))
        assertTrue(detailed.isOk)
        assertTrue(detailed.value.signatureValid)
        assertFalse(detailed.value.isValid)
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(issued, f.options)).isErr)
    }

    @Test
    fun nativeWrapperRejectsAlteredDisclosureBeforeReturningVcSuccess() = runTest {
        val f = Fixture.create(this)
        val issued = f.issue()
        val replacement = JsonArray(listOf(JsonPrimitive("different-salt"), JsonPrimitive("given_name"), JsonPrimitive("Mallory")))
            .toString().encodeToByteArray().encodeToBase64Url()
        val altered = issued.substringBefore('~') + "~" + replacement + "~"
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(altered, f.options)).isErr)
    }

    @Test
    fun nativeWrapperBindsVerifiedIssuerToExpectedIssuerAndPinnedKeys() = runTest {
        val f = Fixture.create(this)
        val issued = f.issue()
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(issued, f.options)).isOk)
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(issued, f.options.copy(expectedIssuer = "https://other.example"))).isErr)
        val other = Fixture.create(Any())
        // A valid signature under a header-selected key cannot replace the admitted key set.
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(issued, f.options.copy(trustedJwks = other.options.trustedJwks))).isErr)
        // The explicit native identifier seam remains supported for callers using that contract.
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(issued, f.options.copy(trustedJwks = null, identifier = f.issuer))).isOk)
    }

    @Test
    fun nativeExpectedIssuerNeverCoercesNumericIssuerClaimToString() = runTest {
        val f = Fixture.create(this)
        val issued = f.issue(numericIssuer = true)
        val options = f.options.copy(expectedIssuer = "123")
        assertTrue(f.credential.execute(VerifySdJwtVcArgs(issued, options)).isErr)
        val presented = f.base.presentSdJwt(PresentSdJwtArgs(sdJwt = issued, holderKey = f.holder,
            audience = "https://verifier.example", nonce = "expected-nonce"))
        assertTrue(presented.isOk)
        assertTrue(f.presentation.execute(VerifySdJwtVcPresentationArgs(presented.value.presentation, "expected-nonce", options)).isErr)
    }

    @Test
    fun nativePresentationWrapperChecksRealKeyBindingNonceAndIssuerSignature() = runTest {
        val f = Fixture.create(this)
        val issued = f.issue()
        val presented = f.base.presentSdJwt(PresentSdJwtArgs(sdJwt = issued, holderKey = f.holder,
            audience = "https://verifier.example", nonce = "expected-nonce"))
        assertTrue(presented.isOk)
        val raw = presented.value.presentation
        assertTrue(f.presentation.execute(VerifySdJwtVcPresentationArgs(raw, "expected-nonce", f.options)).isOk)
        assertTrue(f.presentation.execute(VerifySdJwtVcPresentationArgs(raw, "wrong-nonce", f.options)).isErr)
        assertTrue(f.presentation.execute(VerifySdJwtVcPresentationArgs(alterIssuerSignature(raw), "expected-nonce", f.options)).isErr)
        assertTrue(f.presentation.execute(VerifySdJwtVcPresentationArgs(raw, "expected-nonce",
            f.options.copy(expectedIssuer = "https://other.example"))).isErr)
    }

    private class Fixture private constructor(
        native: SdJwtTestContext,
        val issuer: ManagedOptsKeyInfo,
        val holder: ManagedOptsKeyInfo,
        issuerPublic: Jwk,
        private val holderPublic: Jwk,
    ) {
        val base = (native.session.graph as SdJwtServiceImpl.Graph).sdJwtService
        companion object {
            suspend fun create(test: Any): Fixture {
                val native = SdJwtTestContext("vc-validation-boundary", test)
                val issuerPair = native.keyManagerService.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
                val holderPair = native.keyManagerService.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
                return Fixture(native,
                    ManagedOptsKeyInfo(issuerPair.joseToManagedKeyInfo(KeyVisibility.PRIVATE), IdentifierContext()),
                    ManagedOptsKeyInfo(holderPair.joseToManagedKeyInfo(KeyVisibility.PRIVATE), IdentifierContext()),
                    issuerPair.joseToManagedKeyInfo(KeyVisibility.PUBLIC).key as Jwk,
                    holderPair.joseToManagedKeyInfo(KeyVisibility.PUBLIC).key as Jwk)
            }
        }
        val options = SdJwtVcVerificationOpts(validateTypeMetadata = false, validateStatus = false,
            issuerMetadataResolver = NoFetchMetadata,
            trustedJwks = buildJsonObject { put("keys", JsonArray(listOf(issuerPublic.toJsonObject()))) },
            expectedIssuer = "https://issuer.example")
        private val execution = native.session.asCoreApiServiceGraph().serviceExecution
        private val factory = (native.session.graph as SdJwtVcValidationBoundaryGraph).httpClientFactory
        val credential = VerifySdJwtVcCommandImpl(execution, base.commands.verifySdJwt, factory)
        val presentation = VerifySdJwtVcPresentationCommandImpl(execution, base.commands.verifySdJwt, factory)

        suspend fun issue(expired: Boolean = false, numericIssuer: Boolean = false): String {
            val now = Clock.System.now().epochSeconds
            val result = base.issueSdJwt(IssueSdJwtArgs(issuer = issuer,
                payload = sdJwtPayload {
                    iss("https://issuer.example")
                    if (numericIssuer) claim("iss", 123)
                    claim("vct", "https://credentials.example/employee")
                    claim("iat", now - 7200)
                    claim("exp", if (expired) now - 3600 else now + 3600)
                    claim("cnf", buildJsonObject { put("jwk", holderPublic.toMinimalJwk().toJsonObject()) })
                    claimSd("given_name", "Alice")
                },
                opts = CreateJwsOpts(noIssPayloadUpdate = true)))
            assertTrue(result.isOk)
            return result.value.sdJwt
        }
    }

    private object NoFetchMetadata : IssuerMetadataResolver {
        override suspend fun resolve(issuer: String): IssuerMetadataResolutionResult =
            IssuerMetadataResolutionResult.Failure(IssuerMetadataResolutionError.NotFound)
        override fun supports(issuer: String) = true
    }

    private fun alterIssuerSignature(value: String): String {
        val jwt = value.substringBefore('~').split('.').toMutableList()
        jwt[2] = (if (jwt[2].first() == 'A') "B" else "A") + jwt[2].drop(1)
        return jwt.joinToString(".") + value.substring(value.indexOf('~'))
    }
}
