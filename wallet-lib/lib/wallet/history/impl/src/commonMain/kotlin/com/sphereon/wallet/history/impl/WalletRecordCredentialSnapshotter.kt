/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.encodeToHex
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.data.store.credential.design.model.DesignClaimPath
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.WalletCredentialStore
import com.sphereon.wallet.credential.store.WalletCredentialBodyProtector
import com.sphereon.wallet.credential.store.WalletCredentialProtectedDocumentRole
import com.sphereon.wallet.history.WalletCardLogoSource
import com.sphereon.wallet.history.WalletRecordCardFace
import com.sphereon.wallet.history.WalletRecordClaim
import com.sphereon.wallet.history.WalletRecordClaimValueSource
import com.sphereon.wallet.history.WalletRecordClaims
import com.sphereon.wallet.history.WalletRecordCredential
import com.sphereon.wallet.history.WalletRecordCredentialInstance
import com.sphereon.wallet.history.WalletRecordValueCapture
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.JsonElement

/** Joins claim path segments the way records key their values. */
/**
 * The key of a claim path in sealed values: segments joined with `/`, with `~` written as `~0`
 * and `/` as `~1` inside a segment (as in a JSON Pointer), so claim names that contain `.` or `/`
 * keep their own path.
 */
fun claimPathKey(path: List<String>): String = path.joinToString("/") { it.replace("~", "~0").replace("/", "~1") }

/** The claim path of a key made by [claimPathKey]. */
fun claimPathOf(key: String): List<String> = key.split("/").map { it.replace("~1", "/").replace("~0", "~") }

/** The key of a typed credential claim path in sealed values: [claimPathKey] of its [recordSegments]. */
fun DesignClaimPath.recordClaimKey(): String = claimPathKey(recordSegments())

/**
 * A typed credential claim path in the record's segment form: a property is its name, an array
 * index its number and any array element `*`, the same form disclosed request paths take.
 */
fun DesignClaimPath.recordSegments(): List<String> =
    map { segment ->
        when (segment) {
            is ClaimPathSegment.Property -> segment.name
            is ClaimPathSegment.Index -> segment.index.toString()
            ClaimPathSegment.AnyArrayElement -> "*"
        }
    }

/**
 * Builds the credential part of a record: the card face and claims at that moment, with the
 * claim values sealed by the wallet's content protection.
 */
class WalletRecordCredentialSnapshotter(
    private val credentialStore: WalletCredentialStore?,
    private val claimValueSource: WalletRecordClaimValueSource = WalletRecordClaimValueSource.none,
    private val protector: WalletCredentialBodyProtector?,
) {
    suspend fun envelope(
        walletUnitId: String,
        credentialRecordId: String,
    ): CredentialRecord? =
        credentialStore?.let { store ->
            try {
                store.getCredentialEnvelope(walletUnitId, credentialRecordId).getOrNull()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                null
            }
        }

    /**
     * @param instances the instances the record is about.
     * @param claimPaths the claims that moved; null keeps every claim the instance carries.
     * @param valueInstanceId the instance whose values are sealed; null skips value capture.
     */
    suspend fun snapshot(
        walletUnitId: String,
        recordId: String,
        credentialRecordId: String,
        envelope: CredentialRecord?,
        instances: List<CredentialInstance>,
        claimPaths: List<List<String>>?,
        valueInstanceId: String?,
        fallbackFace: WalletRecordCardFace? = null,
    ): WalletRecordCredential {
        val labels = envelope?.claimLabels().orEmpty()
        val values =
            if (valueInstanceId == null) {
                null
            } else {
                readValues(walletUnitId, credentialRecordId, valueInstanceId)?.filterKeys { key ->
                    claimPaths == null || claimPaths.any { pathMatches(it, key) }
                }
            }
        val claimKeys = values?.keys?.toList() ?: claimPaths?.map(::claimPathKey) ?: labels.keys.toList()
        val localized = envelope?.claimLabelsByLanguage().orEmpty()
        val claims =
            claimKeys.distinct().map { key ->
                WalletRecordClaim(path = claimPathOf(key), label = labels[key], labels = localized[key].orEmpty())
            }
        val sealed = values?.takeIf { it.isNotEmpty() }?.let { seal(walletUnitId, credentialRecordId, recordId, it) }
        return WalletRecordCredential(
            credentialRecordId = credentialRecordId,
            instances = instances.map { it.toRecordInstance() },
            face = envelope?.face() ?: fallbackFace,
            format = envelope?.format?.value ?: instances.firstOrNull()?.format?.value,
            credentialTypes = envelope?.credentialTypeRefs?.map { it.value }?.sorted().orEmpty(),
            credentialConfigurationId = envelope?.issuanceProvenance?.credentialConfigurationId,
            lineage = envelope?.lineage(),
            claims =
                WalletRecordClaims(
                    claims = claims,
                    capture = if (sealed != null) WalletRecordValueCapture.SEALED else WalletRecordValueCapture.NOT_CAPTURED,
                    sealedValues = sealed,
                ),
        )
    }

    /** Opens the sealed values of one credential of a record. */
    suspend fun open(
        walletUnitId: String,
        recordId: String,
        credential: WalletRecordCredential,
    ): IdkResult<Map<String, JsonElement>, IdkError> {
        val sealed = credential.claims.sealedValues ?: return Err(IdkError.NOT_FOUND_ERROR(message = "wallet_record_values_not_captured"))
        val protector = protector ?: return Err(IdkError.INVALID_STATE(message = "wallet_record_content_protection_unavailable"))
        val plaintext =
            protector
                .open(
                    walletUnitId = walletUnitId,
                    credentialRecordId = credential.credentialRecordId,
                    credentialInstanceId = recordId,
                    protectedBody = sealed.decodeFromBase64Url(),
                    documentRole = WalletCredentialProtectedDocumentRole.INTERACTION_RECORD_CLAIMS,
                ).getOrElse { return Err(it) }
        return try {
            Ok(storeJson.decodeFromString(valuesSerializer, plaintext.decodeToString()))
        } catch (failure: IllegalArgumentException) {
            Err(IdkError.INVALID_STATE(message = "wallet_record_values_unreadable", throwable = failure))
        } finally {
            plaintext.fill(0)
        }
    }

    private suspend fun readValues(
        walletUnitId: String,
        credentialRecordId: String,
        instanceId: String,
    ): Map<String, JsonElement>? =
        try {
            claimValueSource.claimValues(walletUnitId, credentialRecordId, instanceId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null
        }

    private suspend fun seal(
        walletUnitId: String,
        credentialRecordId: String,
        recordId: String,
        values: Map<String, JsonElement>,
    ): String? {
        val protector = protector ?: return null
        val plaintext = storeJson.encodeToString(valuesSerializer, values).encodeToByteArray()
        return try {
            protector
                .protect(
                    walletUnitId = walletUnitId,
                    credentialRecordId = credentialRecordId,
                    credentialInstanceId = recordId,
                    plaintext = plaintext,
                    documentRole = WalletCredentialProtectedDocumentRole.INTERACTION_RECORD_CLAIMS,
                ).getOrNull()
                ?.encodeToBase64Url()
        } finally {
            plaintext.fill(0)
        }
    }

    private companion object {
        val valuesSerializer = MapSerializer(String.serializer(), JsonElement.serializer())
    }
}

/** True when the value key falls under the claim path; `*` matches any one segment. */
internal fun pathMatches(
    path: List<String>,
    key: String,
): Boolean {
    val segments = claimPathOf(key)
    if (segments.size < path.size) return false
    return path.indices.all { index -> path[index] == "*" || path[index] == segments[index] }
}

/**
 * The card line a credential belongs to: issuer, credential configuration and subject binding.
 * Null when one of them is unknown, so unrelated credentials are never linked by a partial match.
 */
internal fun CredentialRecord.lineage(): String? {
    val configuration = issuanceProvenance?.credentialConfigurationId?.takeIf(String::isNotBlank) ?: return null
    val subject =
        subjectRefs.map { "${it.type}:${it.value}" }.sorted().joinToString(",").takeIf(String::isNotBlank)
            ?: return null
    val issuer = issuerRef.value.takeIf(String::isNotBlank) ?: return null
    return hash("$issuer\n$configuration\n$subject".encodeToByteArray(), DigestAlg.SHA256).encodeToHex()
}

internal fun CredentialInstance.toRecordInstance(): WalletRecordCredentialInstance =
    WalletRecordCredentialInstance(
        instanceId = id,
        issuedAtEpochSeconds = issuedAt?.epochSeconds,
        validFromEpochSeconds = validity.validFrom?.epochSeconds,
        validUntilEpochSeconds = validity.validUntil?.epochSeconds,
    )

internal fun CredentialRecord.claimLabels(): Map<String, String> =
    display.claims.associate { claim ->
        val segments = claim.path.recordSegments()
        claimPathKey(segments) to (claim.display.firstOrNull()?.name ?: segments.last())
    }

/** Every claim name the issuer declared with a language tag, by claim path key and then by language tag. */
internal fun CredentialRecord.claimLabelsByLanguage(): Map<String, Map<String, String>> =
    display.claims
        .associate { claim ->
            claimPathKey(claim.path.recordSegments()) to
                claim.display.mapNotNull { entry -> entry.locale?.takeIf(String::isNotBlank)?.let { it to entry.name } }.toMap()
        }.filterValues { it.isNotEmpty() }

/** The card face: credential display first, its logo before the issuer's. */
internal fun CredentialRecord.face(): WalletRecordCardFace? {
    val display = display.credentialDisplay.firstOrNull() ?: return null
    val issuer = this.display.issuerDisplay.firstOrNull()
    val credentialLogo = display.logo?.uri
    val issuerLogo = issuer?.logo?.uri
    return WalletRecordCardFace(
        name = display.name,
        description = display.description,
        issuerName = issuer?.name,
        logoUri = credentialLogo ?: issuerLogo,
        logoAltText = if (credentialLogo != null) display.logo?.altText else issuer?.logo?.altText,
        logoSource =
            when {
                credentialLogo != null -> WalletCardLogoSource.CREDENTIAL_CONFIGURATION
                issuerLogo != null -> WalletCardLogoSource.ISSUER
                else -> null
            },
        backgroundColor = display.backgroundColor,
        backgroundImageUri = display.backgroundImage?.uri,
        textColor = display.textColor,
        locale = display.locale,
    )
}
