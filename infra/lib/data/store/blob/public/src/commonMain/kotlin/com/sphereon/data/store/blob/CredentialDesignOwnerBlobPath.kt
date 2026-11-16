package com.sphereon.data.store.blob

/** Direct BlobService is a trusted in-process owner seam; generic commands must protect these namespaces. */
private fun ambiguousSegment(segment: String): Boolean = segment.endsWith('.') || segment.endsWith(' ') ||
    ':' in segment || Regex("~[0-9]+(?:\\.|$)").containsMatchIn(segment)

private val OWNER_ROOTS = listOf("vc-designs/_canonical", "vc-designs/_meta/credentials", "wallet-units")

fun isProtectedOwnerBlobPath(path: String?): Boolean {
    if (path == null) return false
    val normalized = BlobInfo.sanitizePath(path).lowercase()
    if (normalized.split('/').any(::ambiguousSegment)) return true
    return OWNER_ROOTS.any { root -> normalized == root || normalized.startsWith("$root/") }
}

/** Enumeration is safe only when its prefix cannot contain an owner namespace. */
fun isUnsafeOwnerBlobPrefix(prefix: String?): Boolean {
    if (prefix.isNullOrBlank()) return true
    val normalized = BlobInfo.sanitizePath(prefix).lowercase()
    if (normalized.split('/').any(::ambiguousSegment)) return true
    return OWNER_ROOTS.any { root -> root.startsWith(normalized) || normalized == root || normalized.startsWith("$root/") }
}
