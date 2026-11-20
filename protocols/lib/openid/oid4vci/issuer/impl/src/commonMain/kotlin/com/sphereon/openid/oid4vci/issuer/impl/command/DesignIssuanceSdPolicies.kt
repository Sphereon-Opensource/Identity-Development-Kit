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

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.data.store.credential.design.impl.mapper.Oid4vciDesignMapper
import com.sphereon.data.store.credential.design.model.ClaimPresentation
import com.sphereon.data.store.credential.design.model.SdPolicy as DesignSdPolicy
import com.sphereon.openid.oid4vci.issuer.format.SdPolicy

/**
 * The issuance action for each design claim, keyed by claim path.
 *
 * The design policy follows SD-JWT VC type metadata `sd`: `always` MUST be selectively disclosable,
 * `allowed` MAY be, and `never` MUST stay in the clear. The issuer enum instead names the concrete
 * issuance action, so the similarly named values must not be mapped by name. Immediate and
 * deferred issuance both use this mapping so a design yields the same credential either way.
 */
internal fun designIssuanceSdPolicies(claims: List<ClaimPresentation>): Map<String, SdPolicy> =
    claims.associate { claim -> Oid4vciDesignMapper.claimPathString(claim) to claim.sdPolicy.toIssuanceSdPolicy() }

internal fun DesignSdPolicy.toIssuanceSdPolicy(): SdPolicy =
    when (this) {
        DesignSdPolicy.ALWAYS -> SdPolicy.SELECTIVELY_DISCLOSABLE
        DesignSdPolicy.ALLOWED -> SdPolicy.SELECTIVELY_DISCLOSABLE
        DesignSdPolicy.NEVER -> SdPolicy.ALWAYS_DISCLOSED
    }


/** Typed-path guard for the signer, which currently supports disclosure only at the root. */
internal fun typedSdPolicyProjection(
    claims: List<ClaimPresentation>, attributes: Map<String, kotlinx.serialization.json.JsonElement>,
): Map<String, SdPolicy>? {
    if (!attributes.containsKey("ld")) return genericTypedSdPolicyProjection(claims, attributes)
    val ldClaims = claims.filter {
        (it.path.firstOrNull() as? com.sphereon.data.store.credential.design.model.ClaimPathSegment.Property)?.name == "ld"
    }
    if (ldClaims.isEmpty() || ldClaims.any { it.path.size < 2 || it.path.any { part ->
        part is com.sphereon.data.store.credential.design.model.ClaimPathSegment.AnyArrayElement
    } }) return null
    val ldPaths = ldClaims.map(Oid4vciDesignMapper::claimPathString)
    if (ldPaths.toSet().size != ldPaths.size) return null
    val policy = designIssuanceSdPolicies(ldClaims)
    if (com.sphereon.openid.oid4vci.issuer.impl.format.vcldLeafDisclosurePaths(attributes["ld"], policy).isErr) return null
    val rest = claims - ldClaims.toSet()
    val other = genericTypedSdPolicyProjection(rest, attributes - "ld") ?: return null
    return other + policy
}

/** Existing generic SD-JWT behavior remains unchanged. */
private fun genericTypedSdPolicyProjection(
    claims: List<ClaimPresentation>, attributes: Map<String, kotlinx.serialization.json.JsonElement>,
): Map<String, SdPolicy>? {
    if (claims.map(Oid4vciDesignMapper::claimPathString).toSet().size != claims.size) return null
    if (claims.any { claim -> claim.sdPolicy != DesignSdPolicy.NEVER &&
        claim.path.any { (it as? com.sphereon.data.store.credential.design.model.ClaimPathSegment.Property)?.name?.contains('.') == true } }) return null
    val nested = claims.filter { it.path.size > 1 }
    if (claims.any { it.path.any { part -> part is com.sphereon.data.store.credential.design.model.ClaimPathSegment.AnyArrayElement } }) return null
    if (nested.any { it.sdPolicy != DesignSdPolicy.NEVER || attributes.containsKey(Oid4vciDesignMapper.claimPathString(it)) }) return null
    val roots = nested.mapNotNull { (it.path.firstOrNull() as? com.sphereon.data.store.credential.design.model.ClaimPathSegment.Property)?.name }.toSet()
    if (roots.size != nested.map { it.path.firstOrNull() }.toSet().size) return null
    if (claims.any { it.path.size == 1 && (it.path.firstOrNull() as? com.sphereon.data.store.credential.design.model.ClaimPathSegment.Property)?.name in roots && it.sdPolicy != DesignSdPolicy.NEVER }) return null
    val paths = claims.map { it.path }.toSet()
    fun covered(value: kotlinx.serialization.json.JsonElement, path: com.sphereon.data.store.credential.design.model.DesignClaimPath): Boolean = when (value) {
        is kotlinx.serialization.json.JsonObject -> if (value.isEmpty()) path in paths else value.all { (key, child) -> covered(child, path + com.sphereon.data.store.credential.design.model.ClaimPathSegment.Property(key)) }
        is kotlinx.serialization.json.JsonArray -> if (value.isEmpty()) path in paths else value.withIndex().all { (index, child) -> covered(child, path + com.sphereon.data.store.credential.design.model.ClaimPathSegment.Index(index)) }
        else -> path in paths
    }
    if (roots.any { root -> attributes[root]?.let { !covered(it, listOf(com.sphereon.data.store.credential.design.model.ClaimPathSegment.Property(root))) } == true }) return null
    return designIssuanceSdPolicies(claims) + roots.associateWith { SdPolicy.ALWAYS_DISCLOSED }
}

internal fun unsupportedTypedSdPolicyError(): com.sphereon.core.api.error.IdkError =
    com.sphereon.core.api.error.IdkError.fromString(code = "unsupported_typed_sd_policy",
        message = "Credential design requires unsupported nested selective disclosure or contains unbound subject data")

internal fun deferredFailureError(entry: com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry): com.sphereon.core.api.error.IdkError? =
    when (entry.failureCode) {
        com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.UNSUPPORTED_TYPED_SD_POLICY -> unsupportedTypedSdPolicyError()
        com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.ISSUANCE_DESIGN_REBIND_REQUIRED ->
            com.sphereon.core.api.error.IdkError.fromString(code = "issuance_design_rebind_required", message = "Issuance session has no immutable design selection; create a new offer")
        com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.INVALID_PREPARED_CREDENTIAL ->
            com.sphereon.core.api.error.IdkError.fromString(code = "invalid_prepared_credential", message = "The prepared credential was refused by the issuer")
        com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.CREDENTIAL_REQUEST_DENIED -> credentialRequestDenied()
        null -> null
    }
