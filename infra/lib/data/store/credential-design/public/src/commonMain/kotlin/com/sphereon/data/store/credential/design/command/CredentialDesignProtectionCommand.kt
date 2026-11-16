@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class)

package com.sphereon.data.store.credential.design.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import kotlinx.serialization.Serializable
import kotlin.uuid.Uuid

@Serializable
enum class CredentialDesignProtectionKind { RAW, GOVERNED, REBIND_REQUIRED }

/** Authoritative owner status; absent capability is an error, never an inferred RAW value. */
@Serializable
data class CredentialDesignProtection(
    val kind: CredentialDesignProtectionKind,
    val currentVersion: Int?,
)

@Serializable
data class GetCredentialDesignProtectionArgs(val tenantId: String, val designId: Uuid)

interface GetCredentialDesignProtectionServiceCommand : ServiceCommand<GetCredentialDesignProtectionArgs, CredentialDesignProtection, IdkError> {
    override val commandId: String get() = COMMAND_ID
    companion object { const val COMMAND_ID = "credential-design.designs.get-protection" }
}