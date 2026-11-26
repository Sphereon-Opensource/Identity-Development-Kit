@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class)

/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.credential.design.CredentialDesignService
import com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector
import com.sphereon.data.store.credential.design.model.DesignBindingKey
import com.sphereon.data.store.credential.design.model.ResolveCredentialDesignInput
import com.sphereon.data.store.credential.design.model.ResolvedCredentialDesign

internal const val INVALID_CREDENTIAL_CONFIGURATION = "invalid_credential_configuration"

internal suspend fun prepareGovernedContent(
    service: CredentialDesignService?, selection: com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection,
    tenantId: String, format: String?, factory: com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory?,
): IdkResult<com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedContentValidator?, IdkError> {
    if (selection is com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign) return Ok(null)
    val pin = selection as com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned
    val id = runCatching { kotlin.uuid.Uuid.parse(pin.designId) }.getOrNull()
        ?: return Err(IdkError.fromString(code = INVALID_CREDENTIAL_CONFIGURATION, message = "Invalid pinned design identity"))
    val owner = service ?: return Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Credential design origin owner is unavailable"))
    return when (val origin = owner.readCredentialDesignVersionOrigin(tenantId, id, pin.version).getOrElse { return Err(it) }) {
        com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw -> Ok(null)
        // A known state the operator resolves by recovering the design. The wallet-facing credential endpoint maps it
        // by code; the offer command replaces the message with one that tells the operator what to do.
        com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.ReviewRequired -> Err(IdkError.fromString(
            code = com.sphereon.openid.oid4vci.issuer.command.ISSUANCE_DESIGN_REBIND_REQUIRED,
            message = "Pinned issuance design origin requires review", category = com.sphereon.core.api.error.ErrorCategory.CONFLICT))
        is com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Governed -> {
            if (factory == null || format == null) return Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Governed issuance content verification is unavailable"))
            factory.prepare(origin.sourceJson, origin.sourceSha256, format)
        }
    }
}

/** Prepares the optional credential transformer of a governed design version; Ok(null) when it does not opt in. */
internal suspend fun prepareGovernedTransformer(
    service: CredentialDesignService?, selection: com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection,
    tenantId: String, format: String?, factory: com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformerFactory?,
): IdkResult<com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedCredentialTransformer?, IdkError> {
    if (factory == null || format == null) return Ok(null)
    val pin = selection as? com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned ?: return Ok(null)
    val id = runCatching { kotlin.uuid.Uuid.parse(pin.designId) }.getOrNull()
        ?: return Err(IdkError.fromString(code = INVALID_CREDENTIAL_CONFIGURATION, message = "Invalid pinned design identity"))
    val owner = service ?: return Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Credential design origin owner is unavailable"))
    return when (val origin = owner.readCredentialDesignVersionOrigin(tenantId, id, pin.version).getOrElse { return Err(it) }) {
        is com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Governed ->
            // The format handler decides whether it can apply the transformer; one that cannot refuses it before signing.
            factory.prepare(origin.sourceJson, origin.sourceSha256, format)
        else -> Ok(null)
    }
}

/** A session selection is server-owned and never reselects the current published version. */
internal suspend fun resolveSessionIssuanceDesign(
    service: CredentialDesignService?, session: com.sphereon.openid.oid4vci.issuer.store.IssuanceSession,
    tenantId: String, configId: String, format: String? = null, factory: com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory? = null,
): IdkResult<ResolvedCredentialDesign?, IdkError> {
    val selection = session.designSelections?.get(configId)
        ?: return Err(IdkError.fromString(code = INVALID_CREDENTIAL_CONFIGURATION, message = "Issuance session has no immutable design selection; create a new offer"))
    return resolveSelectedIssuanceDesign(service, selection, tenantId, format, factory)
}

internal suspend fun resolveSelectedIssuanceDesign(
    service: CredentialDesignService?, selection: com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection, tenantId: String,
    format: String? = null, factory: com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory? = null,
): IdkResult<ResolvedCredentialDesign?, IdkError> {
    return when (selection) {
        com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign -> Ok(null)
        is com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned -> {
            val id = runCatching { kotlin.uuid.Uuid.parse(selection.designId) }.getOrNull()
                ?: return Err(IdkError.fromString(code = INVALID_CREDENTIAL_CONFIGURATION, message = "Issuance session has an invalid design selection"))
            if (selection.version <= 0 || service == null) return Err(IdkError.fromString(code = INVALID_CREDENTIAL_CONFIGURATION, message = "Pinned issuance design is unavailable"))
            prepareGovernedContent(service, selection, tenantId, format, factory).getOrElse { return Err(it) }
            val resolved = service.resolveCredentialDesign(tenantId, ResolveCredentialDesignInput(designId = id, designVersion = selection.version))
                .getOrElse { return Err(it) }
            if (resolved.design.id != id || resolved.design.tenantId != tenantId) return Err(IdkError.fromString(
                code = INVALID_CREDENTIAL_CONFIGURATION, message = "Pinned issuance design identity mismatch"))
            Ok(resolved)
        }
    }
}

internal suspend fun selectIssuanceDesign(
    service: CredentialDesignService?, selector: IssuanceDesignVersionSelector?, tenantId: String, configId: String,
    format: String? = null, factory: com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory? = null,
): IdkResult<com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection, IdkError> {
    val selected = selector?.issuanceVersion(tenantId, configId)?.getOrElse { return Err(it) }
    if (selector == null && service != null) {
        val designs = service.findCredentialDesignByBindingKey(tenantId, DesignBindingKey.CREDENTIAL_CONFIGURATION_ID, configId).getOrElse { return Err(it) }
        if (designs.isNotEmpty()) return Err(IdkError.INVALID_STATE(message = "Credential design has no immutable issuance version"))
    }
    if (selected != null && selected.version <= 0) return Err(IdkError.INVALID_STATE(message = "Credential design version is invalid"))
    if (selected != null) {
        val pin = com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(selected.designId.toString(), selected.version)
        prepareGovernedContent(service, pin, tenantId, format, factory).getOrElse { return Err(it) }
    }
    return Ok(selected?.let { com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(it.designId.toString(), it.version) }
        ?: com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign)
}
