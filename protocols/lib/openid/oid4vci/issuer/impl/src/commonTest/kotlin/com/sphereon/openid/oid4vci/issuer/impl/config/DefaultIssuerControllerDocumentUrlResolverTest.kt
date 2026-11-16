package com.sphereon.openid.oid4vci.issuer.impl.config

import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DefaultIssuerControllerDocumentUrlResolverTest {
    @Test
    fun `standalone controller identity uses configured HTTPS issuer URL`() = runTest {
        val result = DefaultIssuerControllerDocumentUrlResolver(provider("https://issuer.example/tenant/"))
            .resolve()

        assertEquals("https://issuer.example/tenant", result.getOrElse { error(it.message) })
    }

    @Test
    fun `standalone controller identity refuses unsafe or non HTTPS issuer URLs`() = runTest {
        val invalid = listOf(
            "http://issuer.example/tenant",
            "https://user@issuer.example/tenant",
            "https://issuer.example/tenant?query",
            "https://issuer.example/tenant#fragment",
            "https://issuer.example:bad/tenant",
            "https://issuer.example/a/../tenant",
        )

        for (url in invalid) {
            assertTrue(
                DefaultIssuerControllerDocumentUrlResolver(provider(url)).resolve().isErr,
                "unsafe controller URL must be refused: $url",
            )
        }
    }

    private fun provider(url: String): Oid4vciIssuerConfigProvider = object : Oid4vciIssuerConfigProvider {
        override val issuerIdentifier: String = url
        override val credentialConfigurations: Map<String, CredentialConfigurationSupported> = emptyMap()
        override val authorizationServers: List<String>? = null
        override val display: List<com.sphereon.openid.oid4vc.common.DisplayProperties>? = null
    }
}
