/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.port.FinalClaimsAttestationPermitPort
import com.sphereon.openid.oid4vci.issuer.port.FinalClaimsPermitContext
import com.sphereon.openid.oid4vci.issuer.port.FinalClaimsPermitGrant
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AllFormatsAttestationPermitTest {

    private val holderJwk = buildJsonObject {
        put("kty", "EC")
        put("crv", "P-256")
        put("x", "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
        put("y", "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
    }

    private fun baseContext(
        format: String,
        requiredPaths: Set<String> = setOf("given_name"),
        permitPort: FinalClaimsAttestationPermitPort? = null,
        opId: String? = "op-1",
    ) = IssuanceContext(
        subject = "subj-1",
        clientId = "client-1",
        issuerIdentifier = "https://issuer.example.eu",
        credentialConfigurationId = "cfg-$format",
        credentialConfiguration = CredentialConfigurationSupported(
            format = format,
            verifiedSourceClaimPaths = requiredPaths,
        ),
        holderBindingKey = holderJwk,
        attributes = mapOf("given_name" to JsonPrimitive("Erika")),
        finalClaimsAttestationPermitPort = permitPort,
        attestationOperationId = opId,
        requiredVerifiedClaimPaths = requiredPaths,
        issuanceSessionId = "sess-1",
        tenantId = "t1",
    )

    @Test
    fun `C5 - missing permit port fails closed across all 7 credential formats`() = runTest {
        val allFormats = listOf(
            "dc+sd-jwt",
            "vc+sd-jwt",
            "jwt_vc_json",
            "ldp_vc",
            "mso_mdoc",
            "vc+cose",
            "vc+jwt",
        )
        for (format in allFormats) {
            var signed = false
            val res = withFinalClaimsAttestationPermit(
                context = baseContext(format = format, requiredPaths = setOf("given_name"), permitPort = null),
                format = format,
                finalClaimsByPath = mapOf("given_name" to JsonPrimitive("Erika")),
            ) {
                signed = true
                Ok("signed-$format")
            }
            assertTrue(res.isErr, "Expected fail-closed refusal for format $format when permitPort is null")
            assertFalse(signed, "Signer must never execute for format $format when permitPort is missing")
        }
    }

    @Test
    fun `C5 - missing receipt refuses signing across all 7 credential formats`() = runTest {
        val denyingPort = object : FinalClaimsAttestationPermitPort {
            override suspend fun validateAndReserve(context: FinalClaimsPermitContext): IdkResult<FinalClaimsPermitGrant, IdkError> =
                Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "No AVAILABLE receipt for ${context.requiredVerifiedClaimPaths}"))

            override suspend fun markConsumed(permitId: String, fencingToken: Long, uniqueIssuanceOperationId: String): IdkResult<Unit, IdkError> =
                Ok(Unit)

            override suspend fun markReconciliationRequired(permitId: String, fencingToken: Long): IdkResult<Unit, IdkError> =
                Ok(Unit)
        }
        val allFormats = listOf(
            "dc+sd-jwt",
            "vc+sd-jwt",
            "jwt_vc_json",
            "ldp_vc",
            "mso_mdoc",
            "vc+cose",
            "vc+jwt",
        )
        for (format in allFormats) {
            var signed = false
            val res = withFinalClaimsAttestationPermit(
                context = baseContext(format = format, requiredPaths = setOf("given_name"), permitPort = denyingPort),
                format = format,
                finalClaimsByPath = mapOf("given_name" to JsonPrimitive("Erika")),
            ) {
                signed = true
                Ok("signed-$format")
            }
            assertTrue(res.isErr, "Expected refusal when receipt missing for $format")
            assertFalse(signed, "Signer must never run when receipt is missing for $format")
        }
    }

    @Test
    fun `C5 - signing failure marks permit for reconciliation and extracts VCDM credentialSubject claims`() = runTest {
        var reconciled = false
        var seenClaims: Map<String, Any?> = emptyMap()
        val recordingPort = object : FinalClaimsAttestationPermitPort {
            override suspend fun validateAndReserve(context: FinalClaimsPermitContext): IdkResult<FinalClaimsPermitGrant, IdkError> {
                seenClaims = context.finalTransformedClaimsByPath
                return Ok(FinalClaimsPermitGrant("t1::rcpt-1", 1L))
            }

            override suspend fun markConsumed(permitId: String, fencingToken: Long, uniqueIssuanceOperationId: String): IdkResult<Unit, IdkError> =
                Ok(Unit)

            override suspend fun markReconciliationRequired(permitId: String, fencingToken: Long): IdkResult<Unit, IdkError> {
                reconciled = true
                return Ok(Unit)
            }
        }
        val vcdmDoc: JsonObject = buildJsonObject {
            put("credentialSubject", buildJsonObject {
                put("given_name", "Erika")
                put("address", buildJsonObject { put("country", "DE") })
            })
        }
        val extracted = extractFinalClaimsByPath(vcdmDoc)
        assertEquals(JsonPrimitive("Erika"), extracted["given_name"])
        assertEquals(JsonPrimitive("DE"), extracted["address.country"])

        val res = withFinalClaimsAttestationPermit(
            context = baseContext(format = CredentialFormat.LDP_VC.value, requiredPaths = setOf("given_name", "address.country"), permitPort = recordingPort),
            format = CredentialFormat.LDP_VC.value,
            finalClaimsByPath = extracted,
        ) {
            Err(IdkError.INVALID_STATE(message = "KMS timeout"))
        }
        assertTrue(res.isErr)
        assertTrue(reconciled, "Signing failure after reservation MUST mark permit for reconciliation")
        assertEquals(JsonPrimitive("DE"), seenClaims["address.country"])
    }
}
