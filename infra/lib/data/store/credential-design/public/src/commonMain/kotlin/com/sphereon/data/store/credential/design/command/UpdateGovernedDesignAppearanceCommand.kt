@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class)

package com.sphereon.data.store.credential.design.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.data.store.credential.design.model.CredentialDesignAppearancePatch
import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import kotlinx.serialization.Serializable
import kotlin.uuid.Uuid

/** The expected version pins the exact protected source; the patch carries presentation fields only. */
@Serializable
data class UpdateGovernedDesignAppearanceArgs(
    val tenantId: String,
    val designId: Uuid,
    val expectedVersion: Int,
    val patch: CredentialDesignAppearancePatch,
) {
    init {
        require(tenantId.isNotBlank())
        require(expectedVersion > 0)
    }
}

interface UpdateGovernedDesignAppearanceServiceCommand : ServiceCommand<UpdateGovernedDesignAppearanceArgs, CredentialDesignRecord, IdkError> {
    override val commandId: String get() = COMMAND_ID
    companion object { const val COMMAND_ID = "credential-design.designs.update-governed-appearance" }
}
