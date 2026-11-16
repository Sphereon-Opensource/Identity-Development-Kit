/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.jsonld.processor.JsonLdProcessor
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Data Integrity cryptosuites other than the JCS ones canonicalise the credential as an RDF dataset. The JCS suites
 * (`eddsa-jcs-2022`, `ecdsa-jcs-2019`) canonicalise the JSON itself and need no JSON-LD vocabulary for its terms.
 */
internal fun requiresRdfCanonicalization(cryptosuite: String): Boolean = !cryptosuite.contains("-jcs-")

/**
 * The properties, types and node identifiers of [credential] that do not expand to an absolute IRI under its own
 * `@context`, described for an error message (for example `property 'memberNumber'`).
 *
 * RDF canonicalisation can only represent absolute IRIs. The VCDM 1.1 and 2.0 base contexts define no `@vocab`, so a
 * claim or type that no context in the credential defines has no IRI. Dropping it, as plain JSON-LD to RDF would,
 * leaves that claim outside the signature; the issuer refuses instead. Literal `@json` values are not inspected.
 */
internal suspend fun termsWithoutAbsoluteIri(
    processor: JsonLdProcessor,
    credential: JsonObject,
): IdkResult<List<String>, IdkError> {
    val expanded =
        try {
            processor.expand(credential)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    message = "The credential cannot be expanded as JSON-LD for RDF canonicalisation: ${failure.message}",
                ),
            )
        }
    val found = linkedSetOf<String>()
    collectNonAbsolute(expanded, found)
    return Ok(found.toList())
}

/**
 * Whether [contexts], the `@context` of the credential to sign, maps a Data Integrity proof configuration onto the
 * Data Integrity vocabulary.
 *
 * An RDF-canonicalisation suite hashes the proof configuration as its own RDF dataset under the credential's
 * `@context`. The VCDM 2.0 base context defines the proof vocabulary; the VCDM 1.1 base context defines only `proof`,
 * so a 1.1 credential needs the Data Integrity context beside it.
 */
internal suspend fun definesDataIntegrityProofTerms(
    processor: JsonLdProcessor,
    contexts: JsonElement,
    cryptosuite: String,
): IdkResult<Boolean, IdkError> {
    val probe =
        JsonObject(
            mapOf(
                "@context" to contexts,
                "type" to JsonPrimitive("DataIntegrityProof"),
                "cryptosuite" to JsonPrimitive(cryptosuite),
                "created" to JsonPrimitive("2026-01-01T00:00:00Z"),
                "verificationMethod" to JsonPrimitive("https://issuer.example/keys#assertion"),
                "proofPurpose" to JsonPrimitive("assertionMethod"),
            ),
        )
    val expanded =
        try {
            processor.expand(probe)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    message = "The credential @context cannot be processed for a Data Integrity proof: ${failure.message}",
                ),
            )
        }
    val node = expanded.singleOrNull() as? JsonObject ?: return Ok(false)
    val types = (node["@type"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }.orEmpty()
    return Ok(types == listOf("${SECURITY_VOCABULARY}DataIntegrityProof") && PROOF_CONFIGURATION_PROPERTIES.all(node::containsKey))
}

private const val SECURITY_VOCABULARY = "https://w3id.org/security#"

/** The proof configuration members as the Data Integrity vocabulary names them. */
private val PROOF_CONFIGURATION_PROPERTIES =
    listOf(
        "${SECURITY_VOCABULARY}cryptosuite",
        "${SECURITY_VOCABULARY}verificationMethod",
        "${SECURITY_VOCABULARY}proofPurpose",
        "http://purl.org/dc/terms/created",
    )

private val ABSOLUTE_IRI = Regex("^[A-Za-z][A-Za-z0-9+.-]*:")

private fun isAbsoluteIri(value: String): Boolean = ABSOLUTE_IRI.containsMatchIn(value)

private fun isNodeReference(value: String): Boolean = value.startsWith("_:") || isAbsoluteIri(value)

private fun collectNonAbsolute(element: JsonElement, found: MutableSet<String>) {
    when (element) {
        is JsonArray -> element.forEach { collectNonAbsolute(it, found) }
        is JsonObject -> {
            if (element.containsKey("@value")) {
                val datatype = (element["@type"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                if (datatype != null && datatype != "@json" && !isAbsoluteIri(datatype)) found += "datatype '$datatype'"
                return
            }
            for ((key, value) in element) {
                when (key) {
                    "@id" -> (value as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?.takeUnless(::isNodeReference)?.let { found += "id '$it'" }
                    "@type" -> {
                        val types = value as? JsonArray ?: JsonArray(listOf(value))
                        types.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                            .filterNot(::isNodeReference)
                            .forEach { found += "type '$it'" }
                    }
                    "@reverse" -> (value as? JsonObject)?.forEach { (property, values) ->
                        if (!isAbsoluteIri(property)) found += "property '$property'"
                        collectNonAbsolute(values, found)
                    }
                    "@context", "@index", "@language", "@direction" -> Unit
                    else -> {
                        if (!key.startsWith("@") && !isAbsoluteIri(key)) found += "property '$key'"
                        collectNonAbsolute(value, found)
                    }
                }
            }
        }
        is JsonPrimitive -> Unit
    }
}
