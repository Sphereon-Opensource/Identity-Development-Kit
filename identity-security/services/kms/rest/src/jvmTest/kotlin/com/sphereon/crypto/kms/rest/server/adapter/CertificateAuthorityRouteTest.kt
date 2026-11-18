/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.crypto.core.kms.command.CreateRawSignatureArgs
import com.sphereon.crypto.core.kms.command.CreateRawSignatureCommand
import com.sphereon.crypto.core.kms.command.CreateRawSignatureResult
import com.sphereon.crypto.core.kms.command.GetKeyResult
import com.sphereon.crypto.core.kms.command.SignatureEncoding
import com.sphereon.core.api.conf.AppConfigService
import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.ConfigService
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.conf.TenantConfigService
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.IdkScope
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterDispatcher
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterRouteSelector
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalog
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalogDiagnostics
import com.sphereon.core.api.http.dispatch.HttpAdapterRouteSelection
import com.sphereon.core.api.log.AsyncLogService
import com.sphereon.core.api.log.LogMessage
import com.sphereon.core.api.log.LogService
import com.sphereon.core.api.log.LoggerConfig
import com.sphereon.core.api.log.SessionLogManager
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.core.api.session.CommandInvocationContext
import com.sphereon.core.api.session.EmptyInterceptorChain
import com.sphereon.crypto.certificate.persistence.CertificateReferenceStore
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.ManagedKeyInfo
import com.sphereon.crypto.core.interop.derPublicKeyToJwk
import com.sphereon.crypto.core.kms.CertificateService
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.KmsProvider
import com.sphereon.crypto.key.persistence.KeyReferenceStore
import com.sphereon.crypto.kms.CertificateAuthorityServiceImpl
import com.sphereon.crypto.kms.InMemoryIssuedCertificateStore
import com.sphereon.crypto.kms.rest.api.command.GetCertificateReferenceServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ListCertificateReferencesServiceCommand
import com.sphereon.crypto.kms.rest.api.command.RegisterCertificateReferenceServiceCommand
import com.sphereon.crypto.kms.rest.server.command.GetCertificateRevocationListServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.IssueCertificateFromCsrServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.IssueCertificateServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.RevokeCertificateServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.service.CertificateReferenceRegistrar
import com.sphereon.crypto.kms.rest.server.service.CertificatesRestServiceImpl
import com.sphereon.crypto.kms.rest.server.service.KeyReferenceProviderIds
import com.sphereon.crypto.kms.rest.server.service.PlatformManagedCertificateAliasLister
import com.sphereon.crypto.kms.rest.server.service.ProviderCertificateReferenceInspector
import com.sphereon.crypto.kms.rest.server.service.ProviderKeyReferenceInspector
import com.sphereon.crypto.kms.rest.server.service.SessionCertificateIssuanceExecutor
import com.sphereon.di.context.TenantContextData
import com.sphereon.di.context.UserContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DERIA5String
import org.bouncycastle.asn1.DERPrintableString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.PolicyQualifierInfo
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.lang.reflect.Proxy
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.security.auth.x500.X500Principal
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Drives issue, issue-from-csr, revoke and CRL through the KMS HTTP adapter, the commands, the REST
 * service and the certificate authority, with a CA key held by a JCA-backed KMS provider.
 */
class CertificateAuthorityRouteTest {
    private val caKeyPair = ecKeyPair()
    private val execution = testExecution()
    private val factory = CertificateFactory.getInstance("X.509")
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun issuesFromCsrWithProfileRevokesAndServesTheCrl() =
        runTest {
            val routes = routes()

            val caResponse = routes.send("POST", "/certificates/issue", caIssueBody())
            assertEquals(200, caResponse.statusCode, caResponse.body)
            val caCertificate = certificate(caResponse)
            caCertificate.verify(caKeyPair.public)
            assertEquals(1, caCertificate.basicConstraints)

            val subjectKeyPair = ecKeyPair()
            val csr =
                JcaPKCS10CertificationRequestBuilder(X500Principal("CN=Csr Name,C=NL"), subjectKeyPair.public)
                    .build(JcaContentSignerBuilder("SHA256withECDSA").build(subjectKeyPair.private))
            val leafResponse = routes.send("POST", "/certificates/issue-from-csr", csrIssueBody(csr.encoded, caCertificate.encoded))
            assertEquals(200, leafResponse.statusCode, leafResponse.body)
            val leaf = certificate(leafResponse)
            leaf.verify(caKeyPair.public)
            assertEquals(caCertificate.subjectX500Principal, leaf.issuerX500Principal)
            val subject = X500Name.getInstance(leaf.subjectX500Principal.encoded)
            assertEquals("NTRBE-0123456789", subject.getRDNs(BCStyle.ORGANIZATION_IDENTIFIER).single().first.value.toString())
            assertEquals("Example Service", subject.getRDNs(BCStyle.CN).single().first.value.toString())
            val holder = JcaX509CertificateHolder(leaf)
            val policy = CertificatePolicies.fromExtensions(holder.extensions).policyInformation.single()
            assertEquals("1.3.6.1.4.1.99999.1.2", policy.policyIdentifier.id)
            assertEquals(
                "https://ca.example.com/cps",
                DERIA5String.getInstance(PolicyQualifierInfo.getInstance(policy.policyQualifiers.getObjectAt(0)).qualifier).string,
            )
            val otherName =
                ASN1Sequence.getInstance(
                    GeneralNames.fromExtensions(holder.extensions, Extension.subjectAlternativeName).names.single { it.tagNo == GeneralName.otherName }.name,
                )
            assertEquals(
                "+3225550100",
                DERPrintableString.getInstance(ASN1TaggedObject.getInstance(otherName.getObjectAt(1)).explicitBaseObject).string,
            )
            val serial = json.parseToJsonElement(assertNotNull(leafResponse.body)).jsonObject["serialNumber"]!!.jsonPrimitive.content
            assertEquals(leaf.serialNumber, java.math.BigInteger(serial, 16))

            val revoked = routes.send("POST", "/certificate-authorities/$CA_ALIAS/revocations", """{"serialNumber":"$serial","reason":"keyCompromise"}""", PROVIDER_QUERY)
            assertEquals(200, revoked.statusCode, revoked.body)
            assertEquals("keyCompromise", json.parseToJsonElement(assertNotNull(revoked.body)).jsonObject["reason"]!!.jsonPrimitive.content)

            val repeated = routes.send("POST", "/certificate-authorities/$CA_ALIAS/revocations", """{"serialNumber":"$serial","reason":"superseded"}""", PROVIDER_QUERY)
            assertEquals(409, repeated.statusCode, repeated.body)

            val unknown = routes.send("POST", "/certificate-authorities/$CA_ALIAS/revocations", """{"serialNumber":"0abc"}""", PROVIDER_QUERY)
            assertEquals(404, unknown.statusCode, unknown.body)

            val crlResponse = routes.send("GET", "/certificate-authorities/$CA_ALIAS/crl", null, PROVIDER_QUERY)
            assertEquals(200, crlResponse.statusCode, crlResponse.body)
            assertEquals("application/pkix-crl", crlResponse.contentType)
            val crl = factory.generateCRL(ByteArrayInputStream(assertNotNull(crlResponse.bodyBytes))) as X509CRL
            crl.verify(caKeyPair.public)
            assertEquals(caCertificate.subjectX500Principal, crl.issuerX500Principal)
            assertTrue(crl.isRevoked(leaf))
            assertTrue(!crl.isRevoked(caCertificate))
            assertEquals(java.security.cert.CRLReason.KEY_COMPROMISE, crl.getRevokedCertificate(leaf.serialNumber).revocationReason)
        }

    @Test
    fun issueRejectsARequestWithoutSubject() =
        runTest {
            val response =
                routes().send(
                    "POST",
                    "/certificates/issue",
                    """{"issuerKeyInfo":{"providerId":"$PROVIDER_ID","alias":"$CA_ALIAS"},"subjectKeyInfo":${caJwkKeyInfo()}}""",
                )
            assertEquals(400, response.statusCode, response.body)
        }

    // ---------------------------------------------------------------------------------------------

    private class Routes(
        private val adapter: CertificatesHttpAdapter,
        private val execution: SessionExecution,
    ) {
        private val selector = DefaultHttpAdapterRouteSelector(catalog(adapter))
        private val dispatcher = DefaultHttpAdapterDispatcher(mapOf(adapter.id to lazyOf(adapter)), execution)

        suspend fun send(
            method: String,
            path: String,
            body: String?,
            query: Map<String, String?> = emptyMap(),
        ): GenericHttpResponse {
            val match = assertIs<HttpAdapterRouteSelection.Selected>(selector.select(method, path, setOf(CertificatesHttpAdapter.ID))).match
            val request = GenericHttpRequest.withTextBody(method = method, path = path, body = body, queryParameters = query)
            return withContext(CommandInvocationContext.externalBoundary()) { dispatcher.dispatch(request, match) }
        }

        private fun catalog(adapter: CertificatesHttpAdapter) =
            object : HttpAdapterCatalog {
                override val descriptions = listOf(adapter.describe())
                override val diagnostics = HttpAdapterCatalogDiagnostics(emptyList())
                override fun describeAll() = descriptions
                override fun descriptionById(id: String) = descriptions.singleOrNull { it.id == id }
                override fun requireNoCollisions() = Unit
            }
    }

    private fun routes(): Routes {
        val kms = keyManager()
        val authority = CertificateAuthorityServiceImpl(kms, InMemoryIssuedCertificateStore(), execution, createRawSignature())
        val service =
            CertificatesRestServiceImpl(
                kms = kms,
                certificateService = unused(CertificateService::class.java),
                certificateIssuanceExecutor = SessionCertificateIssuanceExecutor(authority),
                certificateReferenceRegistrar =
                    CertificateReferenceRegistrar(
                        certificateReferenceStore = unused(CertificateReferenceStore::class.java),
                        keyReferenceStore = unused(KeyReferenceStore::class.java),
                        keyInspector = unused(ProviderKeyReferenceInspector::class.java),
                        providerInspector = unused(ProviderCertificateReferenceInspector::class.java),
                        keyReferenceProviderIds = unused(KeyReferenceProviderIds::class.java),
                        execution = execution,
                    ),
                platformManagedCertificateAliasLister = unused(PlatformManagedCertificateAliasLister::class.java),
            )
        val adapter =
            CertificatesHttpAdapter(
                certificatesService = service,
                issueCertificateCommand = IssueCertificateServiceCommandImpl(execution, service),
                issueCertificateFromCsrCommand = IssueCertificateFromCsrServiceCommandImpl(execution, service),
                registerCommand = unused(RegisterCertificateReferenceServiceCommand::class.java),
                listCertificateReferencesCommand = unused(ListCertificateReferencesServiceCommand::class.java),
                getCertificateReferenceCommand = unused(GetCertificateReferenceServiceCommand::class.java),
                revokeCertificateCommand = RevokeCertificateServiceCommandImpl(execution, service),
                getCertificateRevocationListCommand = GetCertificateRevocationListServiceCommandImpl(execution, service),
            )
        return Routes(adapter, execution)
    }

    private fun caJwkKeyInfo(): String {
        val jwk = derPublicKeyToJwk(caKeyPair.public.encoded)
        return """{"key":{"kty":"EC","crv":"P-256","x":"${jwk.x}","y":"${jwk.y}"},"providerId":"$PROVIDER_ID","alias":"$CA_ALIAS"}"""
    }

    private fun caIssueBody(): String =
        """
        {
          "issuerKeyInfo": {"providerId": "$PROVIDER_ID", "alias": "$CA_ALIAS"},
          "subjectKeyInfo": ${caJwkKeyInfo()},
          "subjectAttributes": [
            {"type": "C", "value": "BE"},
            {"type": "O", "value": "Example Access CA"},
            {"type": "organizationIdentifier", "value": "NTRBE-0000000001"},
            {"type": "CN", "value": "Example Access CA 1"}
          ],
          "profile": {
            "basicConstraints": {"ca": true, "pathLength": 1},
            "keyUsage": ["keyCertSign", "cRLSign"]
          },
          "notBefore": "2026-01-01T00:00:00Z",
          "notAfter": "2036-01-01T00:00:00Z"
        }
        """.trimIndent()

    private fun csrIssueBody(
        csr: ByteArray,
        issuerCertificate: ByteArray,
    ): String {
        val encoder = Base64.getEncoder()
        return """
            {
              "issuerKeyInfo": {"providerId": "$PROVIDER_ID", "alias": "$CA_ALIAS"},
              "issuerCertificate": "${encoder.encodeToString(issuerCertificate)}",
              "csr": {"der": "${encoder.encodeToString(csr)}"},
              "subjectAttributes": [
                {"type": "C", "value": "BE"},
                {"type": "O", "value": "Example Relying Party"},
                {"type": "2.5.4.97", "value": "NTRBE-0123456789"},
                {"type": "CN", "value": "Example Service"}
              ],
              "profile": {
                "keyUsage": ["digitalSignature"],
                "subjectAlternativeNames": [
                  {"type": "uri", "value": "https://rp.example.be"},
                  {"type": "otherName", "value": "+3225550100", "otherNameTypeId": "2.5.4.20", "otherNameEncoding": "printable"}
                ],
                "certificatePolicies": [{"policyId": "1.3.6.1.4.1.99999.1.2", "cpsUris": ["https://ca.example.com/cps"]}],
                "crlDistributionPointUris": ["https://ca.example.com/crl"]
              },
              "notAfter": "2027-01-01T00:00:00"
            }
            """.trimIndent()
    }

    private fun certificate(response: GenericHttpResponse): X509Certificate {
        val body = json.parseToJsonElement(assertNotNull(response.body)).jsonObject
        val der = Base64.getDecoder().decode(body["certificate"]!!.jsonPrimitive.content)
        return factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    /**
     * A key manager holding the CA key in JCA. The certificate authority reads the key through the key manager service
     * (so it also works against a remote KMS); the REST service, which runs inside the KMS, still inspects the provider.
     */
    private fun keyManager(): KeyManagerService {
        val provider = caProvider()
        return Proxy.newProxyInstance(KeyManagerService::class.java.classLoader, arrayOf(KeyManagerService::class.java)) { _, method, args ->
            when (method.name) {
                "defaultProviderId" -> PROVIDER_ID
                "getProviderById" -> provider
                "getKeyResult" -> Ok(GetKeyResult(caManagedKey()))
                else -> error("KeyManagerService.${method.name} must not be called")
            }
        } as KeyManagerService
    }

    /** The routed signature command the certificate authority signs with; raw r || s like the software provider. */
    private fun createRawSignature(): CreateRawSignatureCommand =
        Proxy.newProxyInstance(CreateRawSignatureCommand::class.java.classLoader, arrayOf(CreateRawSignatureCommand::class.java)) { _, method, args ->
            when (method.name) {
                "execute" -> Ok(CreateRawSignatureResult(caSign((args!![0] as CreateRawSignatureArgs).input), SignatureEncoding.RAW))
                else -> error("CreateRawSignatureCommand.${method.name} must not be called")
            }
        } as CreateRawSignatureCommand

    private fun caManagedKey() =
        ManagedKeyInfo.fromKeyInfo(
            KeyInfo(key = derPublicKeyToJwk(caKeyPair.public.encoded).copy(kid = "$CA_ALIAS-kid"), alias = CA_ALIAS, kid = "$CA_ALIAS-kid", providerId = PROVIDER_ID),
        )

    private fun caSign(input: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(caKeyPair.private)
            update(input)
            sign()
        }

    /** The provider view of the same CA key, for the KMS-side REST service. */
    private fun caProvider(): KmsProvider {
        val managed = caManagedKey()
        return Proxy.newProxyInstance(KmsProvider::class.java.classLoader, arrayOf(KmsProvider::class.java)) { _, method, args ->
            when (method.name) {
                "getKey" -> managed
                "rawSignatureEncoding" -> null
                "createRawSignature" -> caSign(args!![1] as ByteArray)
                else -> error("KmsProvider.${method.name} must not be called")
            }
        } as KmsProvider
    }

    private fun ecKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun testExecution(): SessionExecution {
        val context =
            object : SessionContext {
                override val sessionId = "certificate-authority-route-session"
                override val context: UserContext =
                    object : UserContext {
                        override val id = "certificate-authority-route-user"
                        override val tenant: TenantContextData = object : TenantContextData {
                            override val tenantId = "certificate-authority-route-tenant"
                        }
                        override val principal: Any? = "certificate-authority-route-principal"
                        override val secureDetails = null
                    }
            }
        return object : SessionExecution {
            override val tenantId = "certificate-authority-route-tenant"
            override val principalId = "certificate-authority-route-principal"
            override val correlationId = "certificate-authority-route-correlation"
            override val sessionContextManager: SessionContextManager get() = error("unused")
            override val sessionContext = context
            override val log: SessionLogService = TestLog(context)
            override val interceptorChain = EmptyInterceptorChain
            override val conf: ContextConfig = TestContextConfig
        }
    }

    private object TestContextConfig : ContextConfig {
        override val app: AppConfigService get() = error("unused")
        override val tenant: TenantConfigService get() = error("unused")
        override val principal: PrincipalConfigService get() = error("unused")
        override fun conf(level: ConfigLevel): ConfigService = error("unused")
    }

    private class TestLog(override val sessionContext: SessionContext) : SessionLogService {
        override val id = "certificate-authority-route-log"
        override val isEnabled = false
        override val scope = IdkScope.SESSION
        override val logManager: SessionLogManager get() = kotlin.error("unused")
        override suspend fun setConfig(config: LoggerConfig): LogService = this
        override fun executeAsync(message: LogMessage): IdkResult<Unit, IdkErrorType> = Ok(Unit)
        override fun toAsync(): AsyncLogService = kotlin.error("unused")
    }

    private fun <T> unused(type: Class<T>): T =
        type.cast(Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, _ -> error("${type.simpleName}.${method.name} must not be called") })

    private companion object {
        const val PROVIDER_ID = "ca-provider"
        const val CA_ALIAS = "access-ca-key"
        val PROVIDER_QUERY = mapOf<String, String?>("providerId" to PROVIDER_ID)
    }
}
