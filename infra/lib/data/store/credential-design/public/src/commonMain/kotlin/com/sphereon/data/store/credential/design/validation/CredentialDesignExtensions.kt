package com.sphereon.data.store.credential.design.validation

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * Bounds for a design's opaque extension members. They are kept byte-for-byte in meaning, but a member may not take
 * the name of a field the platform owns (identity, lineage or conformance), and the whole object stays small and
 * shallow so it cannot become a second, unvalidated design document.
 */
object CredentialDesignExtensions {
    const val MAX_MEMBERS: Int = 64
    const val MAX_DEPTH: Int = 8
    const val MAX_ENCODED_CHARACTERS: Int = 64 * 1024

    /** Top-level names a design owns itself; an extension may not shadow them. */
    val RESERVED: Set<String> = setOf(
        "id", "tenantId", "alias", "bindings", "displays", "claims", "credentialType", "credentialTemplateId",
        "issuerDesignId", "renderVariantIds", "sourceSnapshotIds", "contentHash", "semanticAttributeSetRef",
        "attributeProfileId", "attributeProfileVersion", "lineage", "conformance", "recipeSource", "deferral",
        "createdAt", "updatedAt", "vct", "docType", "type", "@context",
    )

    fun validate(extensions: JsonObject?): IdkResult<Unit, IdkError> {
        if (extensions == null) return Ok(Unit)
        fun invalid(message: String) = Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Invalid design extensions: $message"))
        if (extensions.size > MAX_MEMBERS) return invalid("at most $MAX_MEMBERS members")
        val blank = extensions.keys.firstOrNull { it.isBlank() }
        if (blank != null) return invalid("member names must not be blank")
        val reserved = extensions.keys.filter { it in RESERVED }.sorted()
        if (reserved.isNotEmpty()) return invalid("members $reserved are platform-owned design fields")
        // Size first, so the depth walk only ever sees a bounded document.
        if (extensions.toString().length > MAX_ENCODED_CHARACTERS) return invalid("larger than $MAX_ENCODED_CHARACTERS characters")
        if (depth(extensions) > MAX_DEPTH) return invalid("nesting deeper than $MAX_DEPTH levels")
        return Ok(Unit)
    }

    private fun depth(element: JsonElement): Int = when (element) {
        is JsonObject -> 1 + (element.values.maxOfOrNull(::depth) ?: 0)
        is JsonArray -> 1 + (element.maxOfOrNull(::depth) ?: 0)
        else -> 0
    }
}
