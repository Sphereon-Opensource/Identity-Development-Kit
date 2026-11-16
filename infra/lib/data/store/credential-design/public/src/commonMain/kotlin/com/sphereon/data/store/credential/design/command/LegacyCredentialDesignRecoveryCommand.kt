@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class)

package com.sphereon.data.store.credential.design.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import com.sphereon.data.store.credential.design.model.CredentialTypeDescriptor
import com.sphereon.data.store.credential.design.model.DesignBinding
import kotlinx.serialization.Serializable
import kotlin.uuid.Uuid

@Serializable
data class LegacyCredentialDesignSummary(val designId: Uuid, val alias: String? = null, val currentVersion: Int? = null)

@Serializable
data class LegacyCredentialDesignReview(val sourceVersion: Int, val sourceSha256: String, val design: CredentialDesignRecord)

@Serializable
data class ListLegacyCredentialDesignsArgs(val tenantId: String, val after: Uuid? = null, val limit: Int = 50) {
    init { require(tenantId.isNotBlank() && limit in 1..100) }
}

@Serializable
data class ReviewLegacyCredentialDesignArgs(val tenantId: String, val designId: Uuid, val sourceVersion: Int) {
    init { require(tenantId.isNotBlank() && sourceVersion > 0) }
}

@Serializable
data class RecoverLegacyCredentialDesignInput(
    val requestId: Uuid,
    val sourceSha256: String,
    val credentialType: CredentialTypeDescriptor,
    val bindings: List<DesignBinding>,
    val alias: String? = null,
) {
    init { require(Regex("^sha256:[0-9a-f]{64}$").matches(sourceSha256)) { "A reviewed SHA-256 source digest is required" } }
}

@Serializable
data class RecoverLegacyCredentialDesignArgs(val tenantId: String, val designId: Uuid, val sourceVersion: Int, val input: RecoverLegacyCredentialDesignInput) {
    init { require(tenantId.isNotBlank() && sourceVersion > 0) }
}

interface ListLegacyCredentialDesignsServiceCommand : ServiceCommand<ListLegacyCredentialDesignsArgs, List<LegacyCredentialDesignSummary>, IdkError> {
    companion object { const val COMMAND_ID = "credential-design.designs.list-recovery" }
    override val commandId: String get() = COMMAND_ID
}

interface ReviewLegacyCredentialDesignServiceCommand : ServiceCommand<ReviewLegacyCredentialDesignArgs, LegacyCredentialDesignReview, IdkError> {
    companion object { const val COMMAND_ID = "credential-design.designs.review-recovery" }
    override val commandId: String get() = COMMAND_ID
}

interface RecoverLegacyCredentialDesignServiceCommand : ServiceCommand<RecoverLegacyCredentialDesignArgs, CredentialDesignRecord, IdkError> {
    companion object { const val COMMAND_ID = "credential-design.designs.recover-copy-raw" }
    override val commandId: String get() = COMMAND_ID
}
