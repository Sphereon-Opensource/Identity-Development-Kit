package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.data.store.credential.design.model.ClaimLabel
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.data.store.credential.design.model.ClaimPresentation
import com.sphereon.data.store.credential.design.model.SdPolicy as DesignSdPolicy
import com.sphereon.openid.oid4vci.issuer.format.SdPolicy
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class DesignIssuanceSdPoliciesTest {
    private fun claim(
        vararg path: String,
        sdPolicy: DesignSdPolicy,
    ): ClaimPresentation =
        ClaimPresentation(
            path = path.map { ClaimPathSegment.Property(it) },
            labels = listOf(ClaimLabel(locale = "en", label = path.last())),
            mandatory = true,
            sdPolicy = sdPolicy,
        )

    @Test
    fun designPoliciesFollowSdJwtVcTypeMetadataSemantics() {
        val policies =
            designIssuanceSdPolicies(
                listOf(
                    claim("family_name", sdPolicy = DesignSdPolicy.ALWAYS),
                    claim("birth_date", sdPolicy = DesignSdPolicy.ALLOWED),
                    claim("address", "country", sdPolicy = DesignSdPolicy.NEVER),
                ),
            )

        assertEquals(
            mapOf(
                "family_name" to SdPolicy.SELECTIVELY_DISCLOSABLE,
                "birth_date" to SdPolicy.SELECTIVELY_DISCLOSABLE,
                "address.country" to SdPolicy.ALWAYS_DISCLOSED,
            ),
            policies,
        )
    }

    @Test
    fun typedNestedDisclosureFailsClosedAndClearSubtreesRequireEveryLeafBound() {
        val numeric = claim("object", "0", sdPolicy = DesignSdPolicy.NEVER)
        val indexed = numeric.copy(path = listOf(ClaimPathSegment.Property("items"), ClaimPathSegment.Index(0)))
        val literal = claim("a.b", sdPolicy = DesignSdPolicy.NEVER)
        val subject = mapOf<String, kotlinx.serialization.json.JsonElement>(
            "object" to kotlinx.serialization.json.JsonObject(mapOf("0" to kotlinx.serialization.json.JsonPrimitive("number"))),
            "items" to kotlinx.serialization.json.JsonArray(listOf(kotlinx.serialization.json.JsonPrimitive("index"))),
            "a.b" to kotlinx.serialization.json.JsonPrimitive("literal"),
        )
        val policy = typedSdPolicyProjection(listOf(numeric, indexed, literal), subject)!!
        assertEquals(SdPolicy.ALWAYS_DISCLOSED, policy["object"])
        assertEquals(SdPolicy.ALWAYS_DISCLOSED, policy["items"])
        assertEquals(SdPolicy.ALWAYS_DISCLOSED, policy["a.b"])
        kotlin.test.assertNull(typedSdPolicyProjection(listOf(literal.copy(sdPolicy = DesignSdPolicy.ALWAYS)), subject))
        kotlin.test.assertNull(typedSdPolicyProjection(listOf(numeric.copy(sdPolicy = DesignSdPolicy.ALWAYS)), subject))
        val extra = subject + ("object" to kotlinx.serialization.json.JsonObject(mapOf("0" to kotlinx.serialization.json.JsonPrimitive("number"), "extra" to kotlinx.serialization.json.JsonPrimitive("secret"))))
        kotlin.test.assertNull(typedSdPolicyProjection(listOf(numeric, indexed, literal), extra))
    }

    @Test
    fun indexedVcldLeavesAreExplicitAndCompleteForBothIssuanceCallers() {
        val ld = kotlinx.serialization.json.Json.parseToJsonElement("""{"@context":["https://www.w3.org/ns/credentials/v2"],"credentialSubject":{"fullName":{"nl":"Ada","en":"A"},"contactPoint":[{"emailAddress":[{"id":"ada@example.invalid","label":"home"}]}],"occupation":"nurse"}}""")
        fun leaf(parts: List<ClaimPathSegment>, sd: DesignSdPolicy) = ClaimPresentation(path = parts, labels = emptyList(), mandatory = true, sdPolicy = sd)
        fun p(name: String) = ClaimPathSegment.Property(name)
        fun ix(n: Int) = ClaimPathSegment.Index(n)
        val claims = listOf(
            leaf(listOf(p("ld"), p("@context"), ix(0)), DesignSdPolicy.NEVER),
            leaf(listOf(p("ld"), p("credentialSubject"), p("fullName"), p("nl")), DesignSdPolicy.ALWAYS),
            leaf(listOf(p("ld"), p("credentialSubject"), p("fullName"), p("en")), DesignSdPolicy.ALWAYS),
            leaf(listOf(p("ld"), p("credentialSubject"), p("contactPoint"), ix(0), p("emailAddress"), ix(0), p("id")), DesignSdPolicy.ALWAYS),
            leaf(listOf(p("ld"), p("credentialSubject"), p("contactPoint"), ix(0), p("emailAddress"), ix(0), p("label")), DesignSdPolicy.ALWAYS),
            leaf(listOf(p("ld"), p("credentialSubject"), p("occupation")), DesignSdPolicy.ALWAYS),
        )
        val attributes = mapOf("ld" to ld)
        // The same projection is called by immediate and deferred paths.
        val result = typedSdPolicyProjection(claims, attributes)!!
        assertEquals(SdPolicy.ALWAYS_DISCLOSED, result["ld.@context.0"])
        assertEquals(SdPolicy.SELECTIVELY_DISCLOSABLE, result["ld.credentialSubject.contactPoint.0.emailAddress.0.id"])
        kotlin.test.assertFalse("ld" in result)
        kotlin.test.assertNull(typedSdPolicyProjection(claims.dropLast(1), attributes))
        kotlin.test.assertNull(typedSdPolicyProjection(claims + claims.last(), attributes))
        val wildcard = claims[3].copy(path = claims[3].path.map { if (it is ClaimPathSegment.Index) ClaimPathSegment.AnyArrayElement else it })
        kotlin.test.assertNull(typedSdPolicyProjection(claims.toMutableList().also { it[3] = wildcard }, attributes))
        kotlin.test.assertNull(typedSdPolicyProjection(listOf(claim("other", "leaf", sdPolicy = DesignSdPolicy.ALWAYS)), mapOf("other" to kotlinx.serialization.json.Json.parseToJsonElement("""{"leaf":"x"}"""))))
    }

    @Test
    fun noDesignPolicyDropsTheClaimFromTheCredential() {
        DesignSdPolicy.entries.forEach { policy ->
            assertNotEquals(
                SdPolicy.NEVER_DISCLOSED,
                policy.toIssuanceSdPolicy(),
                "design policy $policy must never omit the claim from the issued credential",
            )
        }
    }
}
