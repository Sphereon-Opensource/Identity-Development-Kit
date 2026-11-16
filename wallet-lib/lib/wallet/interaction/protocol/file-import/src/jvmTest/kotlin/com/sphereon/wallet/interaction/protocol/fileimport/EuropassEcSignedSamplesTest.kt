/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.fileimport

import com.sphereon.wallet.credential.SealChainTrust
import kotlinx.coroutines.test.runTest
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The European Commission's own signed Europass samples. They are not copied into this repository;
 * point [SAMPLES_DIR_ENV] at a directory holding the `*-signed.jsonld` files to run this test. With
 * the variable unset the test does nothing.
 *
 * Every sample's seal must verify. A sample that declares the `edc-generic-full` or `edc-accredited`
 * schema must import, with each declared shape named in its profile notes; a sample that declares
 * any other ELM schema must be refused for its schema only, never for its seal.
 * `Sample-JointDegree` and `Sample-MastersDegree` declare `edc-accredited` and must import.
 */
class EuropassEcSignedSamplesTest {
    @Test
    fun everyEcSignedSampleCarriesAValidSeal() = runTest {
        val directory = System.getenv(SAMPLES_DIR_ENV)?.takeIf { it.isNotBlank() }?.let(::File) ?: return@runTest
        val samples = directory.listFiles { file -> file.name.endsWith("-signed.jsonld") }.orEmpty().sortedBy { it.name }
        assertTrue(samples.isNotEmpty(), "$SAMPLES_DIR_ENV points at a directory without *-signed.jsonld files")
        val verifier = productionSealVerifier()
        val importer = JadesSealedCredentialImporter(verifier, InMemoryCredentialStore())

        for (sample in samples) {
            val fileText = sample.readText(Charsets.UTF_8)
            val seal = verifier.verifyJadesSeal(fileText.encodeToByteArray())
            assertTrue(seal.signatureValid, "${sample.name}: seal signature does not verify: ${seal.errors}")
            assertTrue(seal.valid, "${sample.name}: seal headers rejected: ${seal.errors}")

            val inspected = importer.inspect(fileText, RecordingTrustResolver.unresolved())
            if (inspected.isOk) {
                assertTrue(inspected.value.seal.signatureValid, sample.name)
                assertEquals("B-B", inspected.value.seal.level, sample.name)
                assertEquals(SealChainTrust.NOT_EVALUATED, inspected.value.seal.chainTrust, sample.name)
                assertEquals(sha256Hex(fileText), inspected.value.sha256, sample.name)
                val declared = ACCEPTED_SCHEMAS.filter { it in fileText }
                assertTrue(declared.isNotEmpty(), "${sample.name}: imported without an accepted schema")
                for (schema in declared) {
                    assertTrue(
                        "SHACL validation not applied: $schema" in inspected.value.profile.notes,
                        "${sample.name}: profile notes do not name $schema: ${inspected.value.profile.notes}",
                    )
                }
            } else {
                val rule = inspected.error.sealedCredentialRejectionRule
                if (rule != SCHEMA_RULE || ACCEPTED_SCHEMAS.any { it in fileText }) {
                    fail("${sample.name}: refused for $rule: ${inspected.error.message.defaultMessage}")
                }
            }
        }
        for (accredited in ACCREDITED_SAMPLES) {
            val sample = samples.firstOrNull { it.name.startsWith(accredited) } ?: continue
            assertTrue(importer.inspect(sample.readText(Charsets.UTF_8), RecordingTrustResolver.unresolved()).isOk, "${sample.name} must import")
        }
    }

    private companion object {
        const val SAMPLES_DIR_ENV = "EUROPASS_EC_SIGNED_SAMPLES_DIR"
        const val SCHEMA_RULE = "elm.credential_schema"
        val ACCEPTED_SCHEMAS = listOf("http://data.europa.eu/snb/model/ap/edc-generic-full", "http://data.europa.eu/snb/model/ap/edc-accredited")
        val ACCREDITED_SAMPLES = listOf("Sample-JointDegree", "Sample-MastersDegree")
    }
}
