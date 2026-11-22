/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletCodes as Codes
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletElementVerification
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletFormats
import com.sphereon.trust.eudi.wrp.WrpEvaluationStatus
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpPresentationBinding
import com.sphereon.trust.eudi.wrp.WrpSignerTrustEvaluator
import com.sphereon.trust.eudi.wrp.WrpSignerTrustResult
import com.sphereon.trust.eudi.wrp.WrpStatusResolver
import com.sphereon.trust.eudi.wrp.WrpVerificationContext
import com.sphereon.trust.eudi.wrp.impl.der.Der
import com.sphereon.trust.eudi.wrp.withOwnerConsistency
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/** A failing signer trust evaluation, as for a chain that anchors in no admitted list. */
class FailingTrust : WrpSignerTrustEvaluator {
    override suspend fun evaluate(
        chain: List<Certificate>,
        context: WrpVerificationContext,
    ): WrpSignerTrustResult = WrpSignerTrustResult(WrpEvaluationStatus.FAILED, "no admitted anchor")
}

/**
 * Builds business-wallet `verifier_info` elements with keys generated per test: an attestation provider (EBWOID
 * Provider or Business Wallet Provider) with a CA chain, and the requesting wallet's holder key bound through `cnf`.
 */
class EbwTestWorld private constructor(
    val providerKey: TestKey,
    val providerChain: List<Certificate>,
    val holderKey: TestKey,
) {
    val now: Long get() = Clock.System.now().epochSeconds

    suspend fun jws(
        header: JsonObject,
        payload: JsonObject,
        key: TestKey,
    ): String {
        val input = header.toString().encodeToByteArray().encodeToBase64Url() + "." + payload.toString().encodeToByteArray().encodeToBase64Url()
        return input + "." + key.signRaw(input.encodeToByteArray()).encodeToBase64Url()
    }

    fun issuerHeader(typ: String): JsonObject =
        buildJsonObject {
            put("alg", "ES256")
            put("typ", typ)
            put("x5c", JsonArray(providerChain.map { JsonPrimitive(it.der.encodeToBase64()) }))
        }

    /** EBWOID claims shaped like the rb-ebwoid sample, with fresh keys and times. */
    suspend fun ebwoidPayload(
        id: String = "NOFOR.123456789",
        exp: Long = now + 30.days.inWholeSeconds,
        status: JsonElement? = tokenStatus(42),
        extra: Map<String, JsonElement> = emptyMap(),
    ): JsonObject =
        JsonObject(
            buildJsonObject {
                put("iss", "https://ebwoid-provider.example")
                put("vct", WrpBusinessWalletFormats.EBWOID_VCT)
                put("id", id)
                put("name", "Example AS")
                put("attestation_legal_category", "PuB-EAA")
                put("issuing_authority", "Example Register")
                put("issuing_country", "NO")
                put("iat", now - 60)
                put("exp", exp)
                status?.let { put("status", it) }
                put("cnf", buildJsonObject { put("jwk", holderKey.publicJwk()) })
            } + extra,
        )

    /** BWIA claims after CS-05 Annex A.1. */
    suspend fun bwiaPayload(
        ebwoidId: String = "NOFOR.123456789",
        iat: Long = now - 60,
        exp: Long = now + 8.hours.inWholeSeconds,
        statusMaintainedUntil: Long = now + 40.days.inWholeSeconds,
    ): JsonObject =
        buildJsonObject {
            put("sub", "https://wallet-provider.example/instances/7c2e")
            put("iat", iat)
            put("exp", exp)
            put("cnf", buildJsonObject { put("jwk", holderKey.publicJwk()) })
            put("wallet_name", "Example Business Wallet")
            put("wallet_version", "1.2.0")
            put("ebwoid_id", ebwoidId)
            put("legal_name", "Example AS")
            putJsonObject("client_status") {
                put("status", tokenStatus(4211))
                put("exp", statusMaintainedUntil)
            }
        }

    fun tokenStatus(index: Int): JsonObject =
        buildJsonObject {
            putJsonObject("status_list") {
                put("idx", index)
                put("uri", "https://provider.example/statuslists/1")
            }
        }

    suspend fun ebwoid(payload: JsonObject? = null): String = jws(issuerHeader("dc+sd-jwt"), payload ?: ebwoidPayload(), providerKey)

    suspend fun bwia(payload: JsonObject? = null): String = jws(issuerHeader(WrpBusinessWalletFormats.BWIA_TYP), payload ?: bwiaPayload(), providerKey)

    /** `<issuer JWT>~[disclosures~]<KB-JWT>` with the KB-JWT over [nonce], [aud] and the RFC 9901 `sd_hash`. */
    suspend fun present(
        issuerJwt: String,
        nonce: String = NONCE,
        aud: String = CLIENT_ID,
        iat: Long = now,
        holder: TestKey = holderKey,
        disclosures: List<String> = emptyList(),
        sdHashOver: String? = null,
    ): String {
        val prefix = (listOf(issuerJwt) + disclosures).joinToString("~") + "~"
        val sdHash =
            CryptographyProvider.Default
                .get(SHA256)
                .hasher()
                .hash((sdHashOver ?: prefix).encodeToByteArray())
                .encodeToBase64Url()
        val kb =
            jws(
                buildJsonObject {
                    put("alg", "ES256")
                    put("typ", "kb+jwt")
                },
                buildJsonObject {
                    put("nonce", nonce)
                    put("aud", aud)
                    put("iat", iat)
                    put("sd_hash", sdHash)
                },
                holder,
            )
        return prefix + kb
    }

    companion object {
        const val NONCE = "n-0S6_WzA2Mj"
        const val CLIENT_ID = "x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk"

        suspend fun create(caName: String = "Test Provider CA"): EbwTestWorld {
            val caKey = TestPki.newKey()
            val ca = TestPki.ca(caKey, caName)
            val providerKey = TestPki.newKey()
            val provider =
                TestPki.certificate(
                    subjectName = TestPki.cn("Test Attestation Provider"),
                    issuerName = TestPki.cn(caName),
                    subjectSpki = providerKey.spkiDer(),
                    signer = caKey,
                    extensions = listOf(X509CertificateExtensionSpec(WrpOids.EXT_KEY_USAGE, true, Der.namedBits(0))),
                )
            return EbwTestWorld(providerKey, listOf(provider, ca), TestPki.newKey())
        }
    }
}

class WrpBusinessWalletElementVerifierTest {
    private val binding = WrpPresentationBinding(EbwTestWorld.NONCE, EbwTestWorld.CLIENT_ID)

    private suspend fun verify(
        format: String,
        presentation: String,
        trust: WrpSignerTrustEvaluator? = PassingTrust(),
        status: WrpStatusResolver = FixedStatus(WrpEvaluationStatus.PASSED),
        presentationBinding: WrpPresentationBinding = binding,
    ): WrpBusinessWalletElementVerification =
        DefaultWrpBusinessWalletElementVerifier(status).verify(format, presentation, presentationBinding, WrpVerificationContext(), trust)

    private fun WrpBusinessWalletElementVerification.codes(): Set<String> = issues.map { it.code }.toSet()

    @Test
    fun validEbwoidIsAccepted() =
        runTest {
            val world = EbwTestWorld.create()
            val result = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid()))
            assertTrue(result.accepted, result.issues.toString())
            assertEquals("NOFOR.123456789", result.organizationIdentifier)
            assertEquals("Example AS", result.organizationName)
        }

    @Test
    fun validWalletUnitIsAccepted() =
        runTest {
            val world = EbwTestWorld.create()
            val result = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia()))
            assertTrue(result.accepted, result.issues.toString())
            assertEquals("https://wallet-provider.example/instances/7c2e", result.walletUnitIdentifier)
            assertEquals("NOFOR.123456789", result.organizationIdentifier)
        }

    @Test
    fun badIssuerSignatureFails() =
        runTest {
            val world = EbwTestWorld.create()
            val forged = world.jws(world.issuerHeader("dc+sd-jwt"), world.ebwoidPayload(), TestPki.newKey())
            val result = verify(WrpBusinessWalletFormats.EBWOID, world.present(forged))
            assertEquals(WrpEvaluationStatus.FAILED, result.signature)
            assertTrue(Codes.SIGNATURE in result.codes())
            assertFalse(result.accepted)

            val forgedBwia = world.jws(world.issuerHeader(WrpBusinessWalletFormats.BWIA_TYP), world.bwiaPayload(), TestPki.newKey())
            assertEquals(WrpEvaluationStatus.FAILED, verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(forgedBwia)).signature)
        }

    @Test
    fun keyBindingSignedByAnotherKeyFails() =
        runTest {
            val world = EbwTestWorld.create()
            val result = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia(), holder = TestPki.newKey()))
            assertEquals(WrpEvaluationStatus.FAILED, result.keyBinding)
            assertTrue(Codes.KB_SIGNATURE in result.codes())
            assertFalse(result.accepted)
        }

    @Test
    fun wrongNonceOrAudienceFails() =
        runTest {
            val world = EbwTestWorld.create()
            val wrongNonce = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid(), nonce = "other-nonce"))
            assertEquals(WrpEvaluationStatus.FAILED, wrongNonce.keyBinding)
            assertTrue(Codes.KB_NONCE in wrongNonce.codes())

            val wrongAudience = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia(), aud = "x509_hash:another-verifier"))
            assertEquals(WrpEvaluationStatus.FAILED, wrongAudience.keyBinding)
            assertTrue(Codes.KB_AUDIENCE in wrongAudience.codes())

            val noRequestNonce = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid()), presentationBinding = WrpPresentationBinding(null, EbwTestWorld.CLIENT_ID))
            assertEquals(WrpEvaluationStatus.FAILED, noRequestNonce.keyBinding)
        }

    @Test
    fun sdHashOverAnotherPresentationFails() =
        runTest {
            val world = EbwTestWorld.create()
            val result = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid(), sdHashOver = world.bwia() + "~"))
            assertEquals(WrpEvaluationStatus.FAILED, result.keyBinding)
            assertTrue(Codes.KB_SD_HASH in result.codes())
        }

    @Test
    fun keyBindingFromAnotherRequestCannotBeMoved() =
        runTest {
            val world = EbwTestWorld.create()
            // The KB-JWT of the wallet unit element replayed behind the EBWOID: sd_hash names the other presentation.
            val walletUnit = world.present(world.bwia())
            val moved = world.ebwoid() + "~" + walletUnit.substringAfterLast('~')
            val result = verify(WrpBusinessWalletFormats.EBWOID, moved)
            assertEquals(WrpEvaluationStatus.FAILED, result.keyBinding)
        }

    @Test
    fun staleKeyBindingFails() =
        runTest {
            val world = EbwTestWorld.create()
            val result = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid(), iat = world.now - 30.minutes.inWholeSeconds))
            assertEquals(WrpEvaluationStatus.FAILED, result.keyBinding)
            assertTrue(Codes.KB_IAT in result.codes())
        }

    @Test
    fun untrustedSignerIsNotAccepted() =
        runTest {
            val world = EbwTestWorld.create()
            val presentation = world.present(world.ebwoid())
            val failing = verify(WrpBusinessWalletFormats.EBWOID, presentation, trust = FailingTrust())
            assertEquals(WrpEvaluationStatus.PASSED, failing.signature)
            assertEquals(WrpEvaluationStatus.FAILED, failing.trust.status)
            assertTrue(Codes.TRUST_FAILED in failing.codes())
            assertFalse(failing.accepted)

            val noUsage = verify(WrpBusinessWalletFormats.EBWOID, presentation, trust = null)
            assertEquals(WrpEvaluationStatus.PASSED, noUsage.keyBinding)
            assertEquals(WrpEvaluationStatus.NOT_EVALUATED, noUsage.trust.status)
            assertTrue(Codes.TRUST_NOT_EVALUATED in noUsage.codes())
            assertFalse(noUsage.accepted)
        }

    @Test
    fun expiredAttestationsFail() =
        runTest {
            val world = EbwTestWorld.create()
            val ebwoid = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid(world.ebwoidPayload(exp = world.now - 3600))))
            assertEquals(WrpEvaluationStatus.FAILED, ebwoid.validity)
            assertTrue(Codes.EXPIRED in ebwoid.codes())
            assertFalse(ebwoid.accepted)

            val bwia = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia(world.bwiaPayload(iat = world.now - 10.hours.inWholeSeconds, exp = world.now - 3600))))
            assertEquals(WrpEvaluationStatus.FAILED, bwia.validity)
            assertFalse(bwia.accepted)
        }

    @Test
    fun selectivelyDisclosedEbwoidFails() =
        runTest {
            val world = EbwTestWorld.create()
            val disclosure = "[\"salt\",\"name\",\"Example AS\"]".encodeToByteArray().encodeToBase64Url()
            val result = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid(), disclosures = listOf(disclosure)))
            assertEquals(WrpEvaluationStatus.FAILED, result.content)
            assertTrue(Codes.SELECTIVE_DISCLOSURE in result.codes())
        }

    @Test
    fun ebwoidInterimStatusShapeIsNotEvaluated() =
        runTest {
            val world = EbwTestWorld.create()
            val interim =
                buildJsonObject {
                    put("type", "status-list")
                    put("status_list_credential", "https://issuer.example.com/status/1")
                    put("status_list_index", 42)
                    put("status_purpose", "revocation")
                }
            val result = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid(world.ebwoidPayload(status = interim))))
            assertEquals(WrpEvaluationStatus.NOT_EVALUATED, result.status)
            assertTrue(Codes.STATUS_MECHANISM_UNSPECIFIED in result.codes())
            assertFalse(result.accepted)
        }

    @Test
    fun revokedOrUnmaintainedWalletUnitStatusIsNotAccepted() =
        runTest {
            val world = EbwTestWorld.create()
            val revoked = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia()), status = FixedStatus(WrpEvaluationStatus.FAILED, 1))
            assertEquals(WrpEvaluationStatus.FAILED, revoked.status)
            assertFalse(revoked.accepted)

            val unmaintained = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia(world.bwiaPayload(statusMaintainedUntil = world.now - 60))))
            assertEquals(WrpEvaluationStatus.NOT_EVALUATED, unmaintained.status)
            assertTrue(Codes.STATUS_NOT_MAINTAINED in unmaintained.codes())
            assertFalse(unmaintained.accepted)
        }

    @Test
    fun longLivedWalletUnitAttestationFails() =
        runTest {
            val world = EbwTestWorld.create()
            val result = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia(world.bwiaPayload(exp = world.now + 2.days.inWholeSeconds))))
            assertEquals(WrpEvaluationStatus.FAILED, result.content)
            assertTrue(Codes.LIFETIME_TOO_LONG in result.codes())
        }

    @Test
    fun walletUnitOfAnotherOwnerFails() =
        runTest {
            val world = EbwTestWorld.create()
            val ebwoid = verify(WrpBusinessWalletFormats.EBWOID, world.present(world.ebwoid()))
            val walletUnit = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.present(world.bwia(world.bwiaPayload(ebwoidId = "SEBOLREG.999999999"))))
            val checked = listOf(ebwoid, walletUnit).withOwnerConsistency()
            assertTrue(checked[0].accepted)
            assertEquals(WrpEvaluationStatus.FAILED, checked[1].content)
            assertTrue(Codes.OWNER_MISMATCH in checked[1].codes())
        }

    @Test
    fun unreadableElementsFail() =
        runTest {
            assertEquals(WrpEvaluationStatus.FAILED, verify(WrpBusinessWalletFormats.EBWOID, "not-a-presentation").signature)
            assertEquals(WrpEvaluationStatus.FAILED, verify("registrar_dataset", "a~b").content)
            val world = EbwTestWorld.create()
            val missingKb = verify(WrpBusinessWalletFormats.WALLET_UNIT, world.bwia() + "~")
            assertEquals(WrpEvaluationStatus.FAILED, missingKb.keyBinding)
            assertTrue(Codes.KB_MISSING in missingKb.codes())
        }
}
