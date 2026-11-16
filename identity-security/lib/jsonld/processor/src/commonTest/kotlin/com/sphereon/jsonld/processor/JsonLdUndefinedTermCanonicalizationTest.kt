package com.sphereon.jsonld.processor

import com.sphereon.jsonld.loader.BuiltInContextLinkedDataDocumentLoader
import com.sphereon.jsonld.loader.DefaultBuiltInContextRegistry
import com.sphereon.jsonld.rdfcanon.RdfDatasetCanonicalizer
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The bundled VCDM 2.0 base context, like the published https://www.w3.org/ns/credentials/v2, defines no `@vocab`.
 * A credential's own claim and type names that no context defines therefore have no absolute IRI.
 *
 * RDF canonicalisation must not lose them silently: a Data Integrity proof over a dataset without them would leave
 * those claims unsigned. Expansion keeps the undefined name and canonicalisation refuses it.
 */
class JsonLdUndefinedTermCanonicalizationTest {
    private val processor = JsonLdProcessor(BuiltInContextLinkedDataDocumentLoader(DefaultBuiltInContextRegistry()))

    private val rawCredential = Json.parseToJsonElement(
        """
        {
          "@context": ["https://www.w3.org/ns/credentials/v2"],
          "type": ["VerifiableCredential", "ClubMembershipCredential"],
          "issuer": "did:example:issuer",
          "validFrom": "2026-11-07T00:00:00Z",
          "name": "Club membership card",
          "credentialSubject": {"id": "did:example:holder", "memberNumber": "M-1"}
        }
        """.trimIndent(),
    ).jsonObject

    @Test
    fun theVcdm20BaseContextLeavesUndefinedClaimAndTypeNamesWithoutAnAbsoluteIri() = runTest {
        val credential = processor.expand(rawCredential).single().jsonObject
        val types = credential.getValue("@type").let { it as kotlinx.serialization.json.JsonArray }.map { (it as JsonPrimitive).content }
        assertEquals(listOf("https://www.w3.org/2018/credentials#VerifiableCredential", "ClubMembershipCredential"), types)
        val subject = (credential.getValue("https://www.w3.org/2018/credentials#credentialSubject") as kotlinx.serialization.json.JsonArray)
            .single() as JsonObject
        assertTrue("memberNumber" in subject, "the undefined claim name is kept, not dropped: ${subject.keys}")
        assertTrue("https://schema.org/name" in credential, "a term the base context defines expands normally")
    }

    @Test
    fun canonicalisationRefusesTheUndefinedNamesInsteadOfDroppingThem() = runTest {
        val dataset = processor.toRdf(rawCredential)
        val failure = assertFailsWith<IllegalArgumentException> { RdfDatasetCanonicalizer().canonicalize(dataset) }
        assertEquals("An RDF IRI must be absolute", failure.message)
    }
}
