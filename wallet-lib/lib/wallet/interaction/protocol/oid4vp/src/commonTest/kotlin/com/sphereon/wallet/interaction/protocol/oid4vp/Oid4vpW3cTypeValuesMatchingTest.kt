/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.w3cVcMeta
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock

/**
 * OpenID4VP 1.0 Final Appendix B.1.1: `meta.type_values` carries fully expanded type IRIs, OR between alternatives and
 * AND within one. The holder expands each held credential's types through its own `@context` before comparing.
 */
class Oid4vpW3cTypeValuesMatchingTest {
    private val vcdm11 = "https://www.w3.org/2018/credentials/v1"
    private val vcdm20 = "https://www.w3.org/ns/credentials/v2"
    private val ob3 = "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
    private val verifiableCredential = "https://www.w3.org/2018/credentials#VerifiableCredential"

    // As the bundled Open Badges 3.0.3 context defines the term.
    private val openBadgeCredential = "https://purl.imsglobal.org/spec/vc/ob/vocab.html#OpenBadgeCredential"

    private val matcher = W3cTypeValuesMatcher(W3cTypeValuesMatcher.bundledContextLoader())

    private fun query(
        meta: JsonObject,
        format: String = "ldp_vc",
    ) = DcqlCredentialQuery(id = "q", format = format, meta = meta)

    private fun document(
        contexts: List<String>,
        vararg types: String,
    ): JsonObject =
        buildJsonObject {
            putJsonArray("@context") { contexts.forEach { add(JsonPrimitive(it)) } }
            putJsonArray("type") { types.forEach { add(JsonPrimitive(it)) } }
            put("issuer", "did:example:issuer")
            put("credentialSubject", buildJsonObject { put("id", "did:example:holder") })
        }

    private fun instance(
        format: CredentialFormat,
        raw: String,
    ): CredentialInstance {
        val now = Clock.System.now()
        return CredentialInstance(
            id = "instance",
            walletUnitId = "wallet",
            credentialRecordId = "record",
            format = format,
            raw = raw,
            bodyStorageRef = BodyStorageRef(BodyStorageKind.WALLET_STORE, "wallet/instance/body"),
            lifecycleState = CredentialLifecycleState.ACTIVE,
            storedAt = now,
            updatedAt = now,
        )
    }

    // Data Integrity: a VCDM 2.0 document is `vc`, a VCDM 1.1 document is `ldp_vc`.
    private fun ldp(document: JsonObject) =
        instance(
            if (document.toString().contains(vcdm20)) CredentialFormat.VC else CredentialFormat.LDP_VC,
            document.toString(),
        )

    private fun jwt(payload: JsonObject): String {
        val header = """{"alg":"ES256","typ":"JWT"}""".encodeToByteArray().encodeToBase64Url()
        return "$header.${payload.toString().encodeToByteArray().encodeToBase64Url()}.signature"
    }

    @Test
    fun matchesTheExpandedTypesOfAnOpenBadge() =
        runTest {
            val held = ldp(document(listOf(vcdm20, ob3), "VerifiableCredential", "OpenBadgeCredential"))
            assertTrue(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential, openBadgeCredential))), held))
        }

    @Test
    fun refusesCompactNamesOfDefinedTypes() =
        runTest {
            val held = ldp(document(listOf(vcdm20, ob3), "VerifiableCredential", "OpenBadgeCredential"))
            assertFalse(matcher.matches(query(w3cVcMeta(listOf("VerifiableCredential", "OpenBadgeCredential"))), held))
        }

    @Test
    fun matchesTheVcClaimOfAVcdm11Jwt() =
        runTest {
            val payload = buildJsonObject { put("vc", document(listOf(vcdm11), "VerifiableCredential", "ExampleCredential")) }
            val held = instance(CredentialFormat.JWT_VC_JSON, jwt(payload))
            // The VCDM 1.1 context declares no @vocab, so a type it does not define expands to itself.
            assertTrue(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential, "ExampleCredential")), "jwt_vc_json"), held))
        }

    @Test
    fun matchesThePayloadRootOfAVcdm20VcPlusJwtAndIgnoresAForeignVcClaim() =
        runTest {
            val root = document(listOf(vcdm20), "VerifiableCredential")
            val held = instance(CredentialFormat.VC_JWT, jwt(root))
            assertTrue(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential)), "vc+jwt"), held))
            assertTrue(held.w3cCredentialDocument()?.containsKey("vc") != true)

            // vc+jwt has no `vc` claim: a payload that wraps its document there is not a VCDM 2.0 credential document
            val wrapped = instance(CredentialFormat.VC_JWT, jwt(buildJsonObject { put("vc", root) }))
            assertFalse(wrapped.w3cCredentialDocument()?.containsKey("type") == true)
        }

    @Test
    fun readsTheVcClaimOfAVcdm11JsonLdJwtAndTheRootOfNoOtherJwtFormat() =
        runTest {
            val inner = document(listOf(vcdm11), "VerifiableCredential", "ExampleCredential")
            val held = instance(CredentialFormat.JWT_VC_JSON_LD, jwt(buildJsonObject { put("vc", inner) }))
            assertTrue(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential, "ExampleCredential")), "jwt_vc_json-ld"), held))
            // A VCDM 1.1 identifier does not read a VCDM 2.0 root document
            val rootDocument = instance(CredentialFormat.JWT_VC_JSON_LD, jwt(document(listOf(vcdm20), "VerifiableCredential", "ExampleCredential")))
            assertFalse(rootDocument.w3cCredentialDocument()?.containsKey("type") == true)
        }

    @Test
    fun dcPlusSdJwtAndVcPlusSdJwtQueriesNeverShareTypeReferences() {
        val ietf = DcqlCredentialQuery(id = "ietf", format = "dc+sd-jwt", meta = buildJsonObject { putJsonArray("vct_values") { add(JsonPrimitive("urn:example:vct")) } })
        val w3c = DcqlCredentialQuery(id = "w3c", format = "vc+sd-jwt", meta = buildJsonObject { putJsonArray("vct_values") { add(JsonPrimitive("urn:example:vct")) } })
        val ietfRefs = ietf.credentialTypeRefs()
        val w3cRefs = w3c.credentialTypeRefs()

        assertTrue(ietfRefs.isNotEmpty() && w3cRefs.isNotEmpty())
        assertTrue(ietfRefs.all { it.format == CredentialFormat.SD_JWT_VC })
        assertTrue(w3cRefs.all { it.format == CredentialFormat.W3C_VC_SD_JWT })
        assertTrue(ietfRefs.intersect(w3cRefs).isEmpty(), "dc+sd-jwt and vc+sd-jwt are different data models")
        assertFalse(CredentialFormat.SD_JWT_VC == CredentialFormat.W3C_VC_SD_JWT)
        assertTrue(CredentialFormat.fromValueLenient("dc+sd-jwt") == CredentialFormat.SD_JWT_VC)
        assertTrue(CredentialFormat.fromValueLenient("vc+sd-jwt") == CredentialFormat.W3C_VC_SD_JWT)
    }

    @Test
    fun doesNotMatchAPartialAlternative() =
        runTest {
            val held = ldp(document(listOf(vcdm20), "VerifiableCredential", "A"))
            assertFalse(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential, "A", "B"))), held))
        }

    @Test
    fun doesNotCombineAlternatives() =
        runTest {
            val q = query(w3cVcMeta(listOf(verifiableCredential, "A", "B"), listOf(verifiableCredential, "C", "D")))
            assertFalse(matcher.matches(q, ldp(document(listOf(vcdm20), "VerifiableCredential", "A", "C"))))
            assertTrue(matcher.matches(q, ldp(document(listOf(vcdm20), "VerifiableCredential", "C", "D"))))
        }

    @Test
    fun failsClosedWhenAContextIsNotAvailableOffline() =
        runTest {
            val held = ldp(document(listOf(vcdm20, "https://contexts.example/unbundled/v1"), "VerifiableCredential", "OpenBadgeCredential"))
            assertFalse(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential))), held))
        }

    @Test
    fun failsClosedWithoutAReadableCredential() =
        runTest {
            assertFalse(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential))), null))
            assertFalse(matcher.matches(query(w3cVcMeta(listOf(verifiableCredential))), instance(CredentialFormat.LDP_VC, "not json")))
        }

    @Test
    fun aQueryWithoutTypeValuesConstrainsNothing() =
        runTest {
            val sdJwt = buildJsonObject { put("vct_values", buildJsonArray { add(JsonPrimitive("urn:example:pid")) }) }
            val q = query(sdJwt, format = "dc+sd-jwt")
            assertFalse(matcher.constrains(q))
            assertTrue(matcher.matches(q, null))
        }

    @Test
    fun typeValuesNeverSelectStoreEntriesByStoredTypeReference() {
        val refs = query(w3cVcMeta(listOf(verifiableCredential, openBadgeCredential))).credentialTypeRefs()
        assertTrue(refs.isEmpty())
    }
}
