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
 *
 */

package com.sphereon.credential.claims.mapper.impl.resolver

import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.toCborByteString
import com.sphereon.cbor.toCborString
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.cose.CoseHeaderCbor
import com.sphereon.crypto.core.cose.CoseSign1
import com.sphereon.crypto.core.cose.CoseSign1CborCodecImpl
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.openid.oid4vp.common.CredentialFormat
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class W3cVcClaimResolverTest {
    private val resolver = W3cVcClaimResolver()

    private fun jwt(payload: String, header: String = V1_HEADER): String =
        "${header.encodeToByteArray().encodeToBase64Url()}.${payload.encodeToByteArray().encodeToBase64Url()}.c2ln"

    private fun prop(name: String) = ClaimPathSegment.Property(name)

    // OB3 as a VCDM 1.1 JWT: `vc` wrapper plus the iss/nbf/exp/jti/sub registered claims.
    private val ob3Jwt = jwt(
        """
        {"iss":"did:web:issuer.example","sub":"did:example:holder","nbf":1700000000,"exp":1800000000,"jti":"urn:uuid:1",
         "vc":{"@context":["$V1","https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"],
          "id":"urn:uuid:1",
          "type":["VerifiableCredential","OpenBadgeCredential"],
          "issuer":{"id":"did:web:issuer.example","name":"Issuer"},
          "credentialSubject":{"id":"did:example:holder","type":["AchievementSubject"],"achievement":{"id":"urn:a:1","type":["Achievement"],"name":"Badge","criteria":{"narrative":"Do it"}}},
          "evidence":[{"id":"https://e.example/1","type":["Evidence"],"name":"One"},{"id":"https://e.example/2","type":["Evidence"]}]}}
        """.trimIndent(),
    )

    @Test
    fun supportsW3cVcFormatsOnly() {
        assertEquals(
            setOf(
                CredentialFormat.JWT_VC_JSON, CredentialFormat.JWT_VC_JSON_LD, CredentialFormat.LDP_VC, CredentialFormat.VC,
                CredentialFormat.VC_JWT, CredentialFormat.VC_COSE,
            ),
            resolver.supportedFormats,
        )
        assertFalse(resolver.supports(CredentialFormat.SD_JWT_VC))
        assertFalse(resolver.supports(CredentialFormat.MSO_MDOC))
        assertFalse(resolver.supports(CredentialFormat.W3C_VC_SD_JWT))
    }

    private fun vcCose(document: String): String {
        val cose =
            CoseSign1<Any>(
                protectedHeader =
                    CoseHeaderCbor(
                        alg = CoseAlgorithm.ES256,
                        contentType = VcCose.CONTENT_TYPE.toCborString(),
                        kid = "did:web:issuer.example#key-1".toCborByteString(Encoding.UTF8),
                        typ = VcCose.MEDIA_TYPE.toCborString(),
                    ),
                unprotectedHeader = null,
                payload = CborByteString(document.encodeToByteArray()),
                signature = CborByteString(ByteArray(64) { 1 }),
            )
        return VcCose.wireValue(CoseSign1CborCodecImpl().encode(cose).value)
    }

    @Test
    fun vcdm20CoseCredentialIsTheCosePayload() = runTest {
        val credential = vcCose(
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential","ExampleDegree"],"issuer":"did:web:issuer.example","credentialSubject":{"id":"did:example:holder","degree":{"name":"BSc"}}}""",
        )
        val result = resolver.extractAllClaims(credential, CredentialFormat.VC_COSE)
        assertTrue(result.isOk, result.toString())
        val byPath = result.value.associate { it.path to it.value }
        assertEquals(JsonPrimitive("ExampleDegree"), byPath[listOf(prop("type"), ClaimPathSegment.Index(1))])
        assertEquals(JsonPrimitive("BSc"), byPath[listOf(prop("credentialSubject"), prop("degree"), prop("name"))])
        assertEquals(JsonPrimitive("did:web:issuer.example"), resolver.extractClaim(credential, CredentialFormat.VC_COSE, listOf("issuer")).value)
        assertEquals(
            1,
            resolver.extractClaims(credential, CredentialFormat.VC_COSE, listOf(listOf(prop("credentialSubject"), prop("id")))).value.size,
        )
    }

    @Test
    fun vcCoseFailsClosedForAnythingButAVcdm20CosePayload() = runTest {
        val vcdm11 = vcCose(
            """{"@context":["$V1"],"type":["VerifiableCredential"],"issuer":"did:web:issuer.example","issuanceDate":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:holder"}}""",
        )
        assertTrue(resolver.extractAllClaims(vcdm11, CredentialFormat.VC_COSE).isErr)
        assertTrue(resolver.extractAllClaims("not-a-cose-credential", CredentialFormat.VC_COSE).isErr)
        assertTrue(resolver.extractAllClaims(jwt("""{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"x","credentialSubject":{}}"""), CredentialFormat.VC_COSE).isErr)
    }

    @Test
    fun ob3JwtVcIsUnwrappedWithoutProtocolRoots() = runTest {
        val result = resolver.extractAllClaims(ob3Jwt, CredentialFormat.JWT_VC_JSON)
        assertTrue(result.isOk)
        val byPath = result.value.associate { it.path to it.value }
        val roots = result.value.map { (it.path.first() as ClaimPathSegment.Property).name }.toSet()
        assertTrue(roots.intersect(setOf("iss", "sub", "nbf", "exp", "jti", "vc")).isEmpty(), "protocol roots leaked: $roots")
        assertEquals(JsonPrimitive("OpenBadgeCredential"), byPath[listOf(prop("type"), ClaimPathSegment.Index(1))])
        assertEquals(JsonPrimitive("did:web:issuer.example"), byPath[listOf(prop("issuer"), prop("id"))])
        assertEquals(JsonPrimitive("2023-11-14T22:13:20Z"), byPath[listOf(prop("issuanceDate"))])
        assertEquals(
            JsonPrimitive("Badge"),
            byPath[listOf(prop("credentialSubject"), prop("achievement"), prop("name"))],
        )
        assertEquals(
            JsonPrimitive("Do it"),
            byPath[listOf(prop("credentialSubject"), prop("achievement"), prop("criteria"), prop("narrative"))],
        )
        assertEquals(JsonPrimitive("https://e.example/2"), byPath[listOf(prop("evidence"), ClaimPathSegment.Index(1), prop("id"))])
    }

    @Test
    fun vcdm11JwtKeepsIssuanceDate() = runTest {
        val credential = jwt(
            """{"iss":"did:example:i","nbf":1577836800,"exp":1893456000,"vc":{"@context":["$V1"],"type":["VerifiableCredential"],"credentialSubject":{"name":"N"}}}""",
        )
        val result = resolver.extractAllClaims(credential, CredentialFormat.JWT_VC_JSON)
        assertTrue(result.isOk, if (result.isErr) result.error.message.defaultMessage else "")
        val byPath = result.value.associate { it.path to it.value }
        assertEquals(JsonPrimitive("2020-01-01T00:00:00Z"), byPath[listOf(prop("issuanceDate"))])
        assertEquals(JsonPrimitive("2030-01-01T00:00:00Z"), byPath[listOf(prop("expirationDate"))])
        assertEquals(JsonPrimitive("did:example:i"), byPath[listOf(prop("issuer"))])
        assertNull(byPath[listOf(prop("iss"))])
    }

    @Test
    fun vcdm20JoseCredentialIsTheRootWithoutJwtRegisteredClaims() = runTest {
        val credential = jwt(
            """{"@context":["$V2"],"type":["VerifiableCredential"],"issuer":"did:example:i","validFrom":"2026-01-01T00:00:00Z","validUntil":"2027-01-01T00:00:00Z","credentialSubject":{"id":"did:example:s"},"iss":"did:example:i","iat":1700000000,"exp":1800000000}""",
            """{"alg":"ES256","typ":"vc+jwt"}""",
        )
        val result = resolver.extractAllClaims(credential, CredentialFormat.VC_JWT)
        assertTrue(result.isOk, if (result.isErr) result.error.message.defaultMessage else "")
        val roots = result.value.map { (it.path.first() as ClaimPathSegment.Property).name }.toSet()
        assertEquals(setOf("@context", "type", "issuer", "validFrom", "validUntil", "credentialSubject"), roots)
    }

    @Test
    fun jwtFormatMustMatchTheVcdmVersion() = runTest {
        // VCDM 1.1 identifiers (jwt_vc_json, jwt_vc_json-ld) carry the vc claim; vc+jwt is VCDM 2.0 only
        assertTrue(resolver.extractAllClaims(ob3Jwt, CredentialFormat.VC_JWT).isErr)
        assertTrue(resolver.extractAllClaims(ob3Jwt, CredentialFormat.JWT_VC_JSON_LD).isOk)
        val vcdm20 = jwt(
            """{"@context":["$V2"],"type":["VerifiableCredential"],"issuer":"did:example:i","validFrom":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:s"}}""",
            """{"alg":"ES256","typ":"vc+jwt"}""",
        )
        assertTrue(resolver.extractAllClaims(vcdm20, CredentialFormat.JWT_VC_JSON).isErr)
        assertTrue(resolver.extractAllClaims(vcdm20, CredentialFormat.JWT_VC_JSON_LD).isErr)
    }

    @Test
    fun vcdm20DataIntegrityIsVcAndNeverLdpVc() = runTest {
        val credential = """{"@context":["$V2"],"type":["VerifiableCredential"],"issuer":"did:example:i",
            "validFrom":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:s","name":"N"},"proof":{"type":"DataIntegrityProof","proofValue":"z123"}}"""
        assertTrue(resolver.extractAllClaims(credential, CredentialFormat.LDP_VC).isErr, "a VCDM 2.0 document is not ldp_vc")
        val vcdm11 = """{"@context":["$V1"],"type":["VerifiableCredential"],"issuer":"did:example:i",
            "issuanceDate":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:s"},"proof":{"type":"DataIntegrityProof","proofValue":"z123"}}"""
        assertTrue(resolver.extractAllClaims(vcdm11, CredentialFormat.VC).isErr, "a VCDM 1.1 document is not vc")
        assertTrue(resolver.extractAllClaims(vcdm11, CredentialFormat.LDP_VC).isOk)
    }

    @Test
    fun vcExcludesProof() = runTest {
        val credential = """{"@context":["$V2"],"type":["VerifiableCredential"],"issuer":"did:example:i",
            "validFrom":"2026-01-01T00:00:00Z","credentialSubject":{"id":"did:example:s","name":"N"},"proof":{"type":"DataIntegrityProof","proofValue":"z123"}}"""
        val result = resolver.extractAllClaims(credential, CredentialFormat.VC)
        assertTrue(result.isOk)
        val byPath = result.value.associate { it.path to it.value }
        assertTrue(result.value.none { (it.path.first() as ClaimPathSegment.Property).name == "proof" })
        assertEquals(JsonPrimitive("did:example:i"), byPath[listOf(prop("issuer"))])
        assertEquals(JsonPrimitive("N"), byPath[listOf(prop("credentialSubject"), prop("name"))])
    }

    @Test
    fun extractClaimAndExactPathsReadTheUnwrappedBody() = runTest {
        val single = resolver.extractClaim(ob3Jwt, CredentialFormat.JWT_VC_JSON, listOf("credentialSubject", "achievement", "name"))
        assertTrue(single.isOk)
        assertEquals(JsonPrimitive("Badge"), single.value)
        assertNull(resolver.extractClaim(ob3Jwt, CredentialFormat.JWT_VC_JSON, listOf("iss")).value)
        val paths = resolver.extractClaims(
            ob3Jwt,
            CredentialFormat.JWT_VC_JSON,
            listOf(listOf(prop("evidence"), ClaimPathSegment.AnyArrayElement, prop("id"))),
        )
        assertEquals(2, paths.value.size)
    }

    @Test
    fun malformedInputFailsClosed() = runTest {
        for (bad in listOf("not-a-jwt", "a.b", "a.%%%.c", jwt("[1,2]"), jwt("not json"), jwt("""{"iss":"x"}"""))) {
            val result = resolver.extractAllClaims(bad, CredentialFormat.JWT_VC_JSON)
            assertTrue(result.isErr, "expected failure for $bad")
            assertEquals("EXTRACTION_FAILED", result.error.code)
        }
        assertTrue(resolver.extractAllClaims("{not json", CredentialFormat.LDP_VC).isErr)
        assertTrue(resolver.extractAllClaims("[]", CredentialFormat.LDP_VC).isErr)
    }

    @Test
    fun jwtWithoutVcClaimFailsForJwtVcJson() = runTest {
        val result = resolver.extractAllClaims(jwt("""{"iss":"did:example:i","sub":"x","nbf":1700000000}"""), CredentialFormat.JWT_VC_JSON)
        assertTrue(result.isErr)
        assertEquals("EXTRACTION_FAILED", result.error.code)
    }

    @Test
    fun unsupportedFormatIsRejected() = runTest {
        assertTrue(resolver.extractAllClaims(ob3Jwt, CredentialFormat.SD_JWT_VC).isErr)
    }

    private companion object {
        const val V1_HEADER = """{"alg":"ES256","typ":"JWT"}"""
        const val V1 = "https://www.w3.org/2018/credentials/v1"
        const val V2 = "https://www.w3.org/ns/credentials/v2"
    }
}
