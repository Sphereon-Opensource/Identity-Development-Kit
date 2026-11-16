package com.sphereon.data.store.credential.design.model

import kotlinx.serialization.Serializable

/** Presentation-only input: semantic paths, value constraints and source pins are never supplied by the caller. */
@Serializable
data class CredentialDesignClaimAppearance(
    val path: DesignClaimPath,
    val labels: List<ClaimLabel>,
    val order: Int,
    val group: String? = null,
    val svgId: String? = null,
)

@Serializable
data class CredentialDesignAppearancePatch(
    val displays: List<LocalizedCredentialDisplay>? = null,
    val claims: List<CredentialDesignClaimAppearance> = emptyList(),
)

/** Applies a bounded patch to an owner-selected immutable record, rejecting unknown or duplicate paths. */
fun CredentialDesignRecord.withAppearance(patch: CredentialDesignAppearancePatch): CredentialDesignRecord {
    require(patch.claims.map { it.path }.distinct().size == patch.claims.size) { "Duplicate claim appearance path" }
    val byPath = claims.associateBy { it.path }
    require(byPath.size == claims.size) { "Stored design contains duplicate claim paths" }
    require(patch.claims.all { it.path in byPath }) { "Unknown claim appearance path" }
    val changes = patch.claims.associateBy { it.path }
    val nextClaims = claims.map { original ->
        changes[original.path]?.let { original.copy(labels = it.labels, order = it.order, group = it.group, svgId = it.svgId) } ?: original
    }
    val updated = copy(displays = patch.displays ?: displays, claims = nextClaims)
    return if (updated == this) this else updated.copy(contentHash = null)
}
