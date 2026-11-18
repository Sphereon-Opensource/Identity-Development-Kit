/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.trust.eudi.wrp.WrpActor
import com.sphereon.trust.eudi.wrp.WrpEvaluationStatus
import com.sphereon.trust.eudi.wrp.WrpIntermediary
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateVerification
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpSignerTrustEvaluator
import com.sphereon.trust.eudi.wrp.WrpStatusResolver
import com.sphereon.trust.eudi.wrp.WrpVerificationCodes as Codes
import com.sphereon.trust.eudi.wrp.WrpVerificationContext
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class WrpRegistrationCertificateVerifierTest {
    private fun verifier(
        trust: WrpSignerTrustEvaluator = PassingTrust(),
        status: WrpStatusResolver = FixedStatus(WrpEvaluationStatus.PASSED),
    ) = DefaultWrpRegistrationCertificateVerifier(DefaultWrpRegistrationCertificateCodec(), trust, status)

    private suspend fun verify(
        world: WrpTestWorld,
        serialized: WrpSerializedRegistrationCertificate,
        trust: WrpSignerTrustEvaluator = PassingTrust(),
        status: WrpStatusResolver = FixedStatus(WrpEvaluationStatus.PASSED),
        context: WrpVerificationContext = WrpVerificationContext(accessCertificate = world.accessCertificate),
    ): WrpRegistrationCertificateVerification = verifier(trust, status).verify(serialized, context).getOrThrow()

    private fun WrpRegistrationCertificateVerification.codes(): Set<String> = issues.map { it.code }.toSet()

    @Test
    fun conformingJwtIsAccepted() =
        runTest {
            val world = WrpTestWorld.create()
            val trust = PassingTrust()
            val result = verify(world, world.sign(world.payload()), trust = trust)
            assertTrue(result.accepted, result.issues.toString())
            assertTrue(result.signatureValid)
            assertEquals(world.providerChain.map { it.fingerPrint }, trust.seen.map { it.fingerPrint })
            assertEquals("test-wrprc-anchor", result.trust.anchor)
        }

    @Test
    fun conformingCwtIsAccepted() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload(), WrpRegistrationCertificateFormat.CWT))
            assertTrue(result.accepted, result.issues.toString())
            assertEquals(WrpRegistrationCertificateFormat.CWT, result.format)
        }

    @Test
    fun defaultEvaluatorsFailClosed() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload()), trust = NotEvaluatedWrpSignerTrustEvaluator(), status = NotEvaluatedWrpStatusResolver())
            assertTrue(result.signatureValid)
            assertFalse(result.accepted)
            assertEquals(WrpEvaluationStatus.NOT_EVALUATED, result.trust.status)
            assertEquals(WrpEvaluationStatus.NOT_EVALUATED, result.status.status)
            assertTrue(Codes.TRUST_FAILED in result.codes())
            assertTrue(Codes.STATUS_FAILED in result.codes())
        }

    @Test
    fun revokedStatusIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload()), status = FixedStatus(WrpEvaluationStatus.FAILED, 1))
            assertFalse(result.accepted)
            assertTrue(Codes.STATUS_FAILED in result.codes())
        }

    @Test
    fun missingStatusReferenceIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload().copy(status = null)))
            assertFalse(result.accepted)
            assertTrue(Codes.STATUS_MISSING in result.codes())
        }

    @Test
    fun wrongTypIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val serialized = world.sign(world.payload())
            // Re-sign with a different typ to isolate the typ check from the signature check.
            val parts = serialized.compactJwt!!.split('.')
            val header = parts[0].decodeFromBase64Url().decodeToString().replace("rc-wrp+jwt", "jwt")
            val input = header.encodeToByteArray().encodeToBase64Url() + "." + parts[1]
            val resigned = WrpSerializedRegistrationCertificate.jwt(input + "." + world.providerKey.signRaw(input.encodeToByteArray()).encodeToBase64Url())
            val result = verify(world, resigned)
            assertTrue(result.signatureValid)
            assertFalse(result.accepted)
            assertTrue(Codes.TYP in result.codes())
        }

    @Test
    fun badSignatureIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val other = TestPki.newKey()
            val result = verify(world, world.sign(world.payload(), key = other))
            assertFalse(result.signatureValid)
            assertFalse(result.accepted)
            assertTrue(Codes.SIGNATURE in result.codes())
        }

    @Test
    fun tamperedPayloadIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val parts = world.sign(world.payload()).compactJwt!!.split('.')
            val forged = world.payload().copy(name = "Someone Else")
            val forgedPayload = forged.toJsonObject().toString().encodeToByteArray().encodeToBase64Url()
            val result = verify(world, WrpSerializedRegistrationCertificate.jwt(parts[0] + "." + forgedPayload + "." + parts[2]))
            assertFalse(result.signatureValid)
            assertTrue(Codes.SIGNATURE in result.codes())
        }

    @Test
    fun missingPolicyIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload().copy(policyId = listOf("1.2.3"))))
            assertFalse(result.accepted)
            assertTrue(Codes.POLICY_ID in result.codes())
        }

    @Test
    fun expiredCertificateIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val past = Clock.System.now() - 30.days
            val result = verify(world, world.sign(world.payload().copy(iat = (past - 10.days).epochSeconds, exp = past.epochSeconds)))
            assertFalse(result.accepted)
            assertTrue(Codes.EXPIRED in result.codes())
        }

    @Test
    fun expiryBeyondTwelveMonthsIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val now = Clock.System.now()
            val result = verify(world, world.sign(world.payload().copy(iat = now.epochSeconds, exp = (now + 370.days).epochSeconds)))
            assertFalse(result.accepted)
            assertTrue(Codes.EXP_TOO_LONG in result.codes())
            val withinYear = verify(world, world.sign(world.payload().copy(iat = now.epochSeconds, exp = (now + 360.days).epochSeconds)))
            assertTrue(withinYear.accepted, withinYear.issues.toString())
        }

    @Test
    fun futureIssuanceIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload().copy(iat = (Clock.System.now() + 1.days).epochSeconds)))
            assertTrue(Codes.IAT_FUTURE in result.codes())
            val missing = verify(world, world.sign(world.payload().copy(iat = null)))
            assertTrue(Codes.IAT_MISSING in missing.codes())
        }

    @Test
    fun subjectMismatchIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload().copy(sub = "LEIXG-SOMEONEELSE")))
            assertFalse(result.accepted)
            assertTrue(Codes.SUB_MISMATCH in result.codes())
            val missing = verify(world, world.sign(world.payload().copy(sub = null)))
            assertTrue(Codes.SUB_MISSING in missing.codes())
        }

    @Test
    fun missingAccessCertificateIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload()), context = WrpVerificationContext())
            assertFalse(result.accepted)
            assertTrue(Codes.ACCESS_CERTIFICATE_MISSING in result.codes())
        }

    @Test
    fun intermediaryPresentingOnBehalfOfTheRelyingPartyIsAccepted() =
        runTest {
            val world = WrpTestWorld.create()
            val intermediaryId = world.intermediaryAccessCertificate.identifier!!.raw
            val payload = world.payload().copy(intermediary = WrpIntermediary(intermediaryId, "Intermediary Services Ltd."), act = WrpActor(intermediaryId))
            val result = verify(world, world.sign(payload), context = WrpVerificationContext(accessCertificate = world.intermediaryAccessCertificate))
            assertTrue(result.accepted, result.issues.toString())
        }

    @Test
    fun intermediaryMismatchIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val payload = world.payload().copy(intermediary = WrpIntermediary("LEIXG-OTHER-INTERMEDIARY"))
            val result = verify(world, world.sign(payload), context = WrpVerificationContext(accessCertificate = world.intermediaryAccessCertificate))
            assertFalse(result.accepted)
            assertTrue(Codes.INTERMEDIARY_MISMATCH in result.codes())
            // The relying party's own access certificate does not satisfy an intermediated certificate either.
            val direct = verify(world, world.sign(payload))
            assertTrue(Codes.INTERMEDIARY_MISMATCH in direct.codes())
            val inconsistent = payload.copy(intermediary = WrpIntermediary(world.intermediaryAccessCertificate.identifier!!.raw), act = WrpActor("LEIXG-X"))
            val inconsistentResult = verify(world, world.sign(inconsistent), context = WrpVerificationContext(accessCertificate = world.intermediaryAccessCertificate))
            assertTrue(Codes.INTERMEDIARY_MISMATCH in inconsistentResult.codes())
        }

    @Test
    fun serviceMismatchIsRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val result = verify(world, world.sign(world.payload().copy(serviceId = "another-service")))
            assertFalse(result.accepted)
            assertTrue(Codes.SERVICE_MISMATCH in result.codes())
        }

    @Test
    fun entitlementsAreRequired() =
        runTest {
            val world = WrpTestWorld.create()
            val none = verify(world, world.sign(world.payload().copy(entitlements = emptyList())))
            assertTrue(Codes.ENTITLEMENTS_MISSING in none.codes())
            val subOnly = verify(world, world.sign(world.payload().copy(entitlements = listOf("https://uri.etsi.org/19475/SubEntitlement/other/x"))))
            assertTrue(Codes.ENTITLEMENTS_MISSING in subOnly.codes())
            assertTrue(Codes.SUB_ENTITLEMENT_WITHOUT_PSP in subOnly.codes())
            val unknown = verify(world, world.sign(world.payload().copy(entitlements = world.payload().entitlements!! + "https://example.com/e")))
            assertTrue(unknown.accepted, unknown.issues.toString())
            assertTrue(Codes.ENTITLEMENT_UNKNOWN in unknown.codes())
        }

    @Test
    fun expectedFormatAndMissingChainAreRejected() =
        runTest {
            val world = WrpTestWorld.create()
            val cwt = world.sign(world.payload(), WrpRegistrationCertificateFormat.CWT)
            val wrongFormat = verify(world, cwt, context = WrpVerificationContext(accessCertificate = world.accessCertificate, expectedFormat = WrpRegistrationCertificateFormat.JWT))
            assertTrue(Codes.FORMAT in wrongFormat.codes())

            val header = """{"typ":"rc-wrp+jwt","alg":"ES256"}""".encodeToByteArray().encodeToBase64Url()
            val body = world.payload().toJsonObject().toString().encodeToByteArray().encodeToBase64Url()
            val noChain = verify(world, WrpSerializedRegistrationCertificate.jwt("$header.$body.AAAA"))
            assertFalse(noChain.accepted)
            assertTrue(Codes.X5C_MISSING in noChain.codes())
            assertEquals(WrpEvaluationStatus.NOT_EVALUATED, noChain.trust.status)
        }

    @Test
    fun undecodableInputIsAnError() =
        runTest {
            assertTrue(verifier().verify(WrpSerializedRegistrationCertificate.jwt("x.y.z"), WrpVerificationContext()).isErr)
            assertTrue(verifier().verify(WrpSerializedRegistrationCertificate.cwt(byteArrayOf(1, 2)), WrpVerificationContext()).isErr)
            assertTrue(WrpRegistrationCertificate().policyId == null)
        }
}
