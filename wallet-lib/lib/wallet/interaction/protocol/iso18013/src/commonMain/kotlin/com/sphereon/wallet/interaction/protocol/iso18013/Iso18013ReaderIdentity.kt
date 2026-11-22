/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.iso18013

import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.wallet.interaction.WalletAttributeSource
import com.sphereon.wallet.interaction.WalletAttributeSourceKind
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletRelyingPartyCheckStatus
import com.sphereon.wallet.interaction.selfAssertedDisplayNameSource
import kotlinx.coroutines.CancellationException

/**
 * The `client_id_scheme` metadata value the OpenID4VP adapter records for an `x509_hash` client identifier, so a
 * reader identified by its certificate hash carries the same identity form as an OpenID4VP verifier.
 */
internal const val X509_HASH_CLIENT_ID_SCHEME: String = "X509_HASH"

/** The identifier of a reader that did not authenticate its request; it names no party. */
internal const val UNIDENTIFIED_READER_IDENTIFIER: String = "mdoc-reader"

/**
 * The reader as a counterparty once its request was received. An authenticated reader is identified like an
 * OpenID4VP `x509_hash` client: `x509_hash:` and the base64url SHA-256 of its reader authentication certificate, so
 * the same certificate always maps to the same party. Its default name comes from metadata: the organisation of an
 * access certificate whose chain the wallet's trust domains admitted (vouched for), else the reader certificate's own
 * subject organisation or common name (self-declared). A reader without reader authentication stays [placeholder].
 */
internal fun readerCounterparty(
    placeholder: WalletCounterpartySummary,
    review: Iso18013RequestReview,
): WalletCounterpartySummary {
    val certificate = review.readerCertificate ?: return placeholder
    val identifier = certificate.x509HashIdentifier() ?: return placeholder
    val admitted =
        review.trust?.relyingParty?.accessCertificate?.takeIf { it.chainTrust == WalletRelyingPartyCheckStatus.PASSED }
    val vouchedName = admitted?.let { it.name?.takeIf(String::isNotBlank) ?: it.organizationName?.takeIf(String::isNotBlank) }
    val authority = admitted?.admittingDomain?.takeIf(String::isNotBlank)
    val (displayName, source) =
        if (vouchedName != null && authority != null) {
            vouchedName to WalletAttributeSource(kind = WalletAttributeSourceKind.ACCESS_CERTIFICATE, authority = authority)
        } else {
            val ownName =
                (vouchedName ?: certificate.organizationName ?: certificate.commonName)
                    ?.takeIf { it.isNotBlank() && it != identifier }
            ownName to selfAssertedDisplayNameSource(ownName)
        }
    return placeholder.copy(
        identifier = identifier,
        displayName = displayName,
        displayNameSource = source,
        metadata =
            placeholder.metadata +
                mapOf(
                    "client_id_scheme" to X509_HASH_CLIENT_ID_SCHEME,
                    "protocol" to WalletProtocol.ISO18013.name,
                ),
    )
}

private fun Iso18013ReaderCertificate.x509HashIdentifier(): String? =
    try {
        "x509_hash:" + hash(chain.first().decodeFromBase64(), DigestAlg.SHA256).encodeToBase64Url().trimEnd('=')
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        null
    }
