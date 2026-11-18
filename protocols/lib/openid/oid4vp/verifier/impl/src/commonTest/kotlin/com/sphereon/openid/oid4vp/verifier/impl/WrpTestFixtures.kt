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

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.crypto.core.x509.certificateFromBase64Der
import com.sphereon.trust.eudi.wrp.WrpClaim
import com.sphereon.trust.eudi.wrp.WrpCredential
import com.sphereon.trust.eudi.wrp.WrpCredentialMeta
import com.sphereon.trust.eudi.wrp.WrpEntitlements
import com.sphereon.trust.eudi.wrp.WrpLocalizedValue
import com.sphereon.trust.eudi.wrp.WrpOids
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificateFormat
import com.sphereon.trust.eudi.wrp.WrpSerializedRegistrationCertificate
import com.sphereon.trust.eudi.wrp.impl.DefaultWrpRegistrationCertificateCodec
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Clock

/**
 * Test certificates (P-256, valid 2026-2046) and registration certificate builders for the EUDI relying-party tests.
 *
 * [WRPAC] is an access certificate (TS 119 411-8: NCP-l policy with cpsURI, organizationIdentifier NTRNL-12345678,
 * SAN contacts, OU service-1) issued by [CA]. [NOT_WRPAC] has no access certificate policy, [WRPAC_P384] a P-384 key.
 * [PROVIDER] signs registration certificates; the signatures of the built tokens are placeholders, the tests decode only.
 */
internal object WrpTestFixtures {
    const val ACCESS_CERTIFICATE_IDENTIFIER = "NTRNL-12345678"

    const val CA =
            "MIIBjzCCATagAwIBAgIUEMP3PQ/fKldtg8ewwS6u5h3f5uswCgYIKoZIzj0EAwIwJjEXMBUGA1UEAwwOVGVzdCBBY2Nlc3MgQ0Ex" +
            "CzAJBgNVBAYTAk5MMB4XDTI2MDEwMTAwMDAwMFoXDTQ2MDEwMTAwMDAwMFowJjEXMBUGA1UEAwwOVGVzdCBBY2Nlc3MgQ0ExCzAJ" +
            "BgNVBAYTAk5MMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEh+BZjOF0fp9RgWGkQzRg0wU6IyeFa/p2BsFBu5xPYwruazarSFOg" +
            "5WQTx0k07A7bGsDuknm2Oz1aimv6NIwrfqNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFHD4" +
            "JLFSGrK9RteN3bK3aE3P/G/gMAoGCCqGSM49BAMCA0cAMEQCIA74yXo2JH/EhwjEfD1vobNOKGBtzmOmb9Uro9lpcitBAiAQKoYD" +
            "rX1z80x0oZmYBHUpqgiA6gE/SsdWtjz90qQyOQ=="

    const val WRPAC =
            "MIICpTCCAkugAwIBAgIUdzP0cnVq3Iv90IsiIefv3WUhz0gwCgYIKoZIzj0EAwIwJjEXMBUGA1UEAwwOVGVzdCBBY2Nlc3MgQ0Ex" +
            "CzAJBgNVBAYTAk5MMB4XDTI2MDEwMTAwMDAwMFoXDTQ2MDEwMTAwMDAwMFowgYcxJjAkBgNVBAMMHUV4YW1wbGUgUmVseWluZyBQ" +
            "YXJ0eSBTZXJ2aWNlMSMwIQYDVQQKDBpFeGFtcGxlIFJlbHlpbmcgUGFydHkgQi5WLjEXMBUGA1UEYQwOTlRSTkwtMTIzNDU2Nzgx" +
            "CzAJBgNVBAYTAk5MMRIwEAYDVQQLDAlzZXJ2aWNlLTEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT8SBCr4suLnWcJqKM4Y+fk" +
            "CzQJ1Qt29xC15jGSDrfMFUWNFoQEt/kApWuM+ydKWzkXKJL3O4UaEoSOOqCoCvD4o4H0MIHxMAwGA1UdEwEB/wQCMAAwDgYDVR0P" +
            "AQH/BAQDAgeAMFEGA1UdEQRKMEiGHmh0dHBzOi8vcnAuZXhhbXBsZS5jb20vc3VwcG9ydIEWc3VwcG9ydEBycC5leGFtcGxlLmNv" +
            "bYIOcnAuZXhhbXBsZS5jb20wHwYDVR0jBBgwFoAUcPgksVIasr1G143dsrdoTc/8b+AwHQYDVR0OBBYEFGTsLGHhNIKKBaPDdZx2" +
            "h+qEQqGKMD4GA1UdIAQ3MDUwMwYHBACL7EYBAjAoMCYGCCsGAQUFBwIBFhpodHRwczovL2NhLmV4YW1wbGUuY29tL2NwczAKBggq" +
            "hkjOPQQDAgNIADBFAiEAnpEtvkCKkUi4Oxo98AWKzqTDlGheRKU/ymLUA98Cl80CIFVsoHLze2pmYdF6lqim7HNz3qm0pDl+JrHW" +
            "+h3ieFMM"

    const val NOT_WRPAC =
            "MIICTTCCAfKgAwIBAgIUcX7wUvLUBz0lHzFMz0rwzIP7Ye0wCgYIKoZIzj0EAwIwJjEXMBUGA1UEAwwOVGVzdCBBY2Nlc3MgQ0Ex" +
            "CzAJBgNVBAYTAk5MMB4XDTI2MDEwMTAwMDAwMFoXDTQ2MDEwMTAwMDAwMFowbzEiMCAGA1UEAwwZUGxhaW4gU2lnbmluZyBDZXJ0" +
            "aWZpY2F0ZTEjMCEGA1UECgwaRXhhbXBsZSBSZWx5aW5nIFBhcnR5IEIuVi4xFzAVBgNVBGEMDk5UUk5MLTEyMzQ1Njc4MQswCQYD" +
            "VQQGEwJOTDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDY2/7qma2fgAXK4TmfvSGwDQuGzb7HvlVxKhAkuwhpVqds53aEhJl7Y" +
            "nWgcRjDx9l+PyISirNfIOGjue3XMyLWjgbQwgbEwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwUQYDVR0RBEowSIYeaHR0" +
            "cHM6Ly9ycC5leGFtcGxlLmNvbS9zdXBwb3J0gRZzdXBwb3J0QHJwLmV4YW1wbGUuY29tgg5ycC5leGFtcGxlLmNvbTAfBgNVHSME" +
            "GDAWgBRw+CSxUhqyvUbXjd2yt2hNz/xv4DAdBgNVHQ4EFgQUAh1vulti85WpqCSYl3NjMl4zTQIwCgYIKoZIzj0EAwIDSQAwRgIh" +
            "AK5C2WmCiauY+Kh1nEkdc/scdsmN4TXE/mn7MDYeB8ApAiEA8Ql7SpJ+tSpYilNOcmMsfcdyRku29UmaF3jcVIEMlqQ="

    const val WRPAC_P384 =
            "MIICpTCCAkugAwIBAgIUFWOxSRb2/vPqxRcZ2oNL1WVis9QwCgYIKoZIzj0EAwIwJjEXMBUGA1UEAwwOVGVzdCBBY2Nlc3MgQ0Ex" +
            "CzAJBgNVBAYTAk5MMB4XDTI2MDEwMTAwMDAwMFoXDTQ2MDEwMTAwMDAwMFowazEeMBwGA1UEAwwVRXhhbXBsZSBQLTM4NCBTZXJ2" +
            "aWNlMSMwIQYDVQQKDBpFeGFtcGxlIFJlbHlpbmcgUGFydHkgQi5WLjEXMBUGA1UEYQwOTlRSTkwtMTIzNDU2NzgxCzAJBgNVBAYT" +
            "Ak5MMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE6UVjGdGs5UNhraZTI23uS2Clz4V6dUPM6W0G98s5o7PbgtlfSAH0fnyv+pI2pTjT" +
            "bzXUEYj0Cjg6aRnDNp6dkHGU1ShlDnsLU4LAdWpQpjVyNkR3c96jeXbLSIaVyAPDo4H0MIHxMAwGA1UdEwEB/wQCMAAwDgYDVR0P" +
            "AQH/BAQDAgeAMFEGA1UdEQRKMEiGHmh0dHBzOi8vcnAuZXhhbXBsZS5jb20vc3VwcG9ydIEWc3VwcG9ydEBycC5leGFtcGxlLmNv" +
            "bYIOcnAuZXhhbXBsZS5jb20wHwYDVR0jBBgwFoAUcPgksVIasr1G143dsrdoTc/8b+AwHQYDVR0OBBYEFH2BChczfAsIW9jm19B3" +
            "4CbbY/zLMD4GA1UdIAQ3MDUwMwYHBACL7EYBAjAoMCYGCCsGAQUFBwIBFhpodHRwczovL2NhLmV4YW1wbGUuY29tL2NwczAKBggq" +
            "hkjOPQQDAgNIADBFAiEAiJsmYIQdRHmyWHp8HaZyrOIYeq/GIvu3kWwSjCv1brMCIGpPDKrCk05WaN/vjG1UPG43u8n4Nk5kZySM" +
            "SsPttFwU"

    const val PROVIDER =
            "MIICqzCCAlGgAwIBAgIUb5wcKvQ4OpNHv+c71bC6d2iwhrgwCgYIKoZIzj0EAwIwQTEyMDAGA1UEAwwpVGVzdCBSZWdpc3RyYXRp" +
            "b24gQ2VydGlmaWNhdGUgUHJvdmlkZXIgQ0ExCzAJBgNVBAYTAk5MMB4XDTI2MDEwMTAwMDAwMFoXDTQ2MDEwMTAwMDAwMFowczEv" +
            "MC0GA1UEAwwmVGVzdCBSZWdpc3RyYXRpb24gQ2VydGlmaWNhdGUgUHJvdmlkZXIxGjAYBgNVBAoMEUV4YW1wbGUgUmVnaXN0cmFy" +
            "MRcwFQYDVQRhDA5OVFJOTC04NzY1NDMyMTELMAkGA1UEBhMCTkwwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARxr1VPHBr4TbXM" +
            "/0vm78pD4cUcfUBGUweucRFE//hg/W02zh+v0h1GWr3ugQ6UF726RqqNtDrHCgNq5FzxZ9xAo4H0MIHxMAwGA1UdEwEB/wQCMAAw" +
            "DgYDVR0PAQH/BAQDAgeAMFEGA1UdEQRKMEiGHmh0dHBzOi8vcnAuZXhhbXBsZS5jb20vc3VwcG9ydIEWc3VwcG9ydEBycC5leGFt" +
            "cGxlLmNvbYIOcnAuZXhhbXBsZS5jb20wHwYDVR0jBBgwFoAUa+apjLjj7eZyxabzQiVlG1TnWR8wHQYDVR0OBBYEFBwCGT6KZFhj" +
            "LEN8WqUthLyJ58yuMD4GA1UdIAQ3MDUwMwYHBACL7EYBAjAoMCYGCCsGAQUFBwIBFhpodHRwczovL2NhLmV4YW1wbGUuY29tL2Nw" +
            "czAKBggqhkjOPQQDAgNIADBFAiAyOxnTDSu8sI6LGPDvOw5Id1n2jybBpEfRSv0kbZ2ndwIhALQSDqnQT3Mo4Ge7QpVolBr2uLOv" +
            "mjTy1Cz/JU0i/cXi"

    /** Private JWK of [WRPAC] for tests that sign with the access certificate key. */
    const val WRPAC_PRIVATE_JWK =
        """{"kty":"EC","crv":"P-256","x":"_EgQq-LLi51nCaijOGPn5As0CdULdvcQteYxkg63zBU","y":"RY0WhAS3-QCla4z7J0pbORcokvc7hRoShI46oKgK8Pg","d":"oWmqDJXw15AerGmNIUndic3wwN9SE2SxYNs1sj8PzcE"}"""

    private val codec = DefaultWrpRegistrationCertificateCodec()

    fun sdJwtCredential(
        vct: String,
        vararg claims: String,
    ): WrpCredential =
        WrpCredential(
            format = "dc+sd-jwt",
            meta = WrpCredentialMeta(vctValues = listOf(vct)),
            claim = claims.map { WrpClaim(path = it.split('.').map(::JsonPrimitive)) }.takeIf { it.isNotEmpty() },
        )

    fun mdocCredential(
        doctype: String,
        namespace: String,
        vararg elements: String,
    ): WrpCredential =
        WrpCredential(
            format = "mso_mdoc",
            meta = WrpCredentialMeta(doctypeValue = doctype),
            claim = elements.map { WrpClaim(path = listOf(JsonPrimitive(namespace), JsonPrimitive(it))) }.takeIf { it.isNotEmpty() },
        )

    fun payload(
        intendedUseId: String? = null,
        credentials: List<WrpCredential>? = null,
        providesAttestations: List<WrpCredential>? = null,
        sub: String = ACCESS_CERTIFICATE_IDENTIFIER,
        expiresInSeconds: Long? = 180L * 24 * 3600,
    ): WrpRegistrationCertificate {
        val now = Clock.System.now().epochSeconds
        return WrpRegistrationCertificate(
            name = "Example Relying Party",
            sub = sub,
            country = "NL",
            registryUri = "https://registrar.example.com/wrp",
            entitlements = listOf(if (providesAttestations != null) WrpEntitlements.NON_Q_EAA_PROVIDER else WrpEntitlements.SERVICE_PROVIDER),
            privacyPolicy = "https://rp.example.com/privacy",
            policyId = listOf(WrpOids.REGISTRATION_CERTIFICATE_POLICY),
            iat = now - 60,
            exp = expiresInSeconds?.let { now + it },
            credentials = credentials,
            purpose = intendedUseId?.let { listOf(WrpLocalizedValue("en", "Purpose of $it")) },
            intendedUseId = intendedUseId,
            providesAttestations = providesAttestations,
        )
    }

    /** A serialized registration certificate with a placeholder signature by [PROVIDER]. */
    fun registrationCertificate(
        payload: WrpRegistrationCertificate,
        format: WrpRegistrationCertificateFormat = WrpRegistrationCertificateFormat.JWT,
    ): WrpSerializedRegistrationCertificate {
        val input = codec.prepare(payload, "ES256", listOf(certificateFromBase64Der(PROVIDER)), format).getOrThrow()
        return codec.assemble(input, ByteArray(64) { 7 }).getOrThrow()
    }

    /** [registrationCertificate] as configured: the compact JWT, or base64url of a CWT. */
    fun configured(
        payload: WrpRegistrationCertificate,
        format: WrpRegistrationCertificateFormat = WrpRegistrationCertificateFormat.JWT,
    ): String {
        val serialized = registrationCertificate(payload, format)
        return serialized.compactJwt ?: codec.toInfoData(serialized)
    }

    fun infoData(serialized: WrpSerializedRegistrationCertificate): String = codec.toInfoData(serialized)
}
