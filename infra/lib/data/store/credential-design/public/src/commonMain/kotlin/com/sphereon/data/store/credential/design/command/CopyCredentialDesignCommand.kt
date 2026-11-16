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
data class CopyCredentialDesignInput(
    val requestId: Uuid,
    val credentialType: CredentialTypeDescriptor,
    val bindings: List<DesignBinding>,
    val alias: String? = null,
)

/** Copy a pinned source into a new raw design with an explicitly selected destination identity. */
@Serializable
data class CopyCredentialDesignArgs(
    val tenantId: String,
    val requestId: Uuid,
    val sourceDesignId: Uuid,
    val sourceVersion: Int,
    val credentialType: CredentialTypeDescriptor,
    val bindings: List<DesignBinding>,
    val alias: String? = null,
) {
    init {
        require(tenantId.isNotBlank()) { "Tenant is required" }
        require(sourceVersion > 0) { "A positive source version is required" }
    }
}

interface CopyCredentialDesignServiceCommand : ServiceCommand<CopyCredentialDesignArgs, CredentialDesignRecord, IdkError> {
    override val commandId: String get() = COMMAND_ID

    companion object {
        const val COMMAND_ID = "credential-design.designs.copy-raw"
    }
}