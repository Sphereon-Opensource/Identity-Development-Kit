/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.openid.oid4vci.issuer.impl.http.describe

import com.sphereon.openid.oid4vci.issuer.impl.http.command.GetIssuerMetadataEndpointCommand
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The app-scope route catalog selects the pattern a metadata request matched; the issuer session's metadata command
 * must declare that pattern, or the adapter's identity guard refuses dispatch ("does not declare selected pattern").
 * One tenant-neutral catalog serves every hosted issuer, so every pattern it can select must be declared by the
 * session command of every hosted issuer: a bare-origin issuer, a path-bearing deployment issuer and tenant issuers
 * under it. Before the fix, a path-bearing `oid4vci.issuer.identifier` (`https://host/oid4vci`) made the catalog emit
 * `/.well-known/openid-credential-issuer/oid4vci`, which a tenant issuer `https://host/oid4vci/acme` does not declare.
 */
class IssuerMetadataCatalogSessionAgreementTest {
    private val hostedIssuers =
        listOf(
            "https://host.example",
            "https://host.example/oid4vci",
            "https://host.example/oid4vci/acme",
            "https://acme.host.example/oid4vci/acme",
        )

    @Test
    fun `every spec-form pattern the catalog can select is declared by every hosted issuer session`() {
        val catalog = Oid4vciIssuerMetadataDescriptorProvider.catalogDescription().endpoints.flatMap { it.pathPatterns }
        for (issuer in hostedIssuers) {
            val declared = GetIssuerMetadataEndpointCommand.descriptorFor(issuer).pathPatterns
            val undeclared = catalog.filterNot { it in declared }
            assertTrue(undeclared.isEmpty(), "catalog patterns $undeclared are not declared by the session command of $issuer ($declared)")
        }
    }

    @Test
    fun `every legacy prefix pattern the catalog can select is declared by every hosted issuer session`() {
        val catalog = Oid4vciIssuerMetadataLegacyPrefixDescriptorProvider.catalogDescription().endpoints.flatMap { it.pathPatterns }
        for (issuer in hostedIssuers) {
            val declared = GetIssuerMetadataEndpointCommand.descriptorFor(issuer).pathPatterns
            val undeclared = catalog.filterNot { it in declared }
            assertTrue(undeclared.isEmpty(), "catalog patterns $undeclared are not declared by the session command of $issuer ($declared)")
        }
    }

    @Test
    fun `the catalog routes the spec form with the issuer path as a suffix of the well-known segment`() {
        assertEquals(
            listOf(
                GetIssuerMetadataEndpointCommand.BARE_PATH,
                "${GetIssuerMetadataEndpointCommand.BARE_PATH}/{issuerPath...}",
            ),
            Oid4vciIssuerMetadataDescriptorProvider.catalogDescription().endpoints.flatMap { it.pathPatterns },
        )
        // The session command recovers the issuer path from the suffix form for both a bare-origin and a path-bearing
        // issuer, and validates it against its own identifier.
        assertEquals("", GetIssuerMetadataEndpointCommand.requestedIssuerPath(GetIssuerMetadataEndpointCommand.BARE_PATH))
        assertEquals(
            GetIssuerMetadataEndpointCommand.extractIssuerPath("https://host.example/oid4vci/acme"),
            GetIssuerMetadataEndpointCommand.requestedIssuerPath("${GetIssuerMetadataEndpointCommand.BARE_PATH}/oid4vci/acme"),
        )
    }
}
