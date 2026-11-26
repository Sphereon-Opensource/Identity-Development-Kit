/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.api.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.PublicApiCommand
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ResolvedKeyInfo
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

// ========== Input DTOs ==========

/**
 * Input for the ProviderImportKey service command: the import body together with the provider the
 * route names.
 *
 * @property providerId The provider that receives the key, taken from the path
 * @property keyInfo The key material to import
 * @property certChain X.509 certificate chain as base64-encoded DER certificates
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("ProviderImportKeyInput", exact = true)
@Serializable
data class ProviderImportKeyInput(
    val providerId: String,
    val keyInfo: ResolvedKeyInfo,
    val certChain: List<String>? = null,
) {
    /** The key material never reaches a log line or an audit record through this type. */
    override fun toString(): String = "ProviderImportKeyInput(providerId=$providerId, keyInfo=[REDACTED])"
}

/**
 * Input for the ProviderDeleteKey service command.
 *
 * @property providerId The provider that holds the key, taken from the path
 * @property aliasOrKid Key alias or kid to delete
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("ProviderDeleteKeyInput", exact = true)
@Serializable
data class ProviderDeleteKeyInput(
    val providerId: String,
    val aliasOrKid: String,
)

// ========== Service Command Interfaces ==========

/**
 * Service command for importing externally supplied key material into one provider.
 *
 * POST /providers/{providerId}/keys/import
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("ProviderImportKeyServiceCommand", exact = true)
interface ProviderImportKeyServiceCommand :
    ServiceCommand<ProviderImportKeyInput, ImportKeyResponse, IdkError>,
    PublicApiCommand {
    companion object {
        const val COMMAND_ID = "kms.providers.import-key"
        val ENDPOINT =
            HttpEndpointDescriptor(
                method = HttpMethod.POST,
                pathPattern = "/providers/{providerId}/keys/import",
                consumes = setOf(MediaType.ApplicationJson),
                produces = setOf(MediaType.ApplicationJson),
                commandId = COMMAND_ID,
                handlerCommandId = COMMAND_ID,
                tags = setOf("Providers"),
                summary = "Import externally supplied key material into a provider",
            )
    }

    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.CREATE
    override val httpEndpoint: HttpEndpointDescriptor get() = ENDPOINT
}

/**
 * Service command for deleting a key from one provider.
 *
 * DELETE /providers/{providerId}/keys/{aliasOrKid}
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("ProviderDeleteKeyServiceCommand", exact = true)
interface ProviderDeleteKeyServiceCommand :
    ServiceCommand<ProviderDeleteKeyInput, DeleteKeyOutput, IdkError>,
    PublicApiCommand {
    companion object {
        const val COMMAND_ID = "kms.providers.delete-key"
        val ENDPOINT =
            HttpEndpointDescriptor(
                method = HttpMethod.DELETE,
                pathPattern = "/providers/{providerId}/keys/{aliasOrKid}",
                produces = setOf(MediaType.ApplicationJson),
                commandId = COMMAND_ID,
                handlerCommandId = COMMAND_ID,
                tags = setOf("Providers"),
                summary = "Delete a key from a provider",
            )
    }

    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.DELETE
    override val httpEndpoint: HttpEndpointDescriptor get() = ENDPOINT
}
