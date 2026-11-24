/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.holder.Oid4vciHolderService
import com.sphereon.openid.oid4vci.holder.ResolvedCredentialOffer
import com.sphereon.wallet.interaction.WalletInteractionContext
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.Json

/**
 * One interaction reads its offer once. The preview, the acceptance and the issuance each run as a
 * separate step, and each needs the offer (fetched from its `credential_offer_uri`) and the issuer's
 * metadata. The first step that resolves them keeps the result in the interaction's own private
 * session data; later steps of the same interaction, for the same offer, use it instead of fetching
 * both again. Nothing is shared between interactions, and a failed fetch is never kept.
 */
internal const val OID4VCI_OFFER_RESOLUTION_NAMESPACE: String = "oid4vci.offer-resolution"
private const val RAW_OFFER_KEY = "raw_offer"
private const val RESOLVED_KEY = "resolved"

private val memoJson = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }

private suspend fun WalletInteractionContext.rememberedResolution(rawOffer: String): ResolvedCredentialOffer? {
    val values = privateSessionStore.get(sessionId, OID4VCI_OFFER_RESOLUTION_NAMESPACE)?.values ?: return null
    if (values[RAW_OFFER_KEY] != rawOffer) return null
    val encoded = values[RESOLVED_KEY] ?: return null
    return runCatching { memoJson.decodeFromString(ResolvedCredentialOffer.serializer(), encoded) }.getOrNull()
}

/** The offer of [rawOffer]: the one this interaction already resolved, or [Oid4vciHolderService.parseCredentialOffer]. */
internal suspend fun WalletInteractionContext.parseOfferOnce(
    holder: Oid4vciHolderService,
    rawOffer: String,
): IdkResult<CredentialOffer, IdkError> =
    rememberedResolution(rawOffer)?.let { Ok(it.offer) } ?: holder.parseCredentialOffer(rawOffer)

/** The resolved offer of [rawOffer]: the one this interaction already resolved, or a fresh resolution it then keeps. */
internal suspend fun WalletInteractionContext.resolveOfferOnce(
    holder: Oid4vciHolderService,
    rawOffer: String,
    offer: CredentialOffer,
): IdkResult<ResolvedCredentialOffer, IdkError> {
    rememberedResolution(rawOffer)?.takeIf { it.offer == offer }?.let { return Ok(it) }
    val resolved = holder.resolveCredentialOffer(offer)
    if (resolved.isOk) {
        // Keeping the result is an optimisation: a store that cannot keep it only means the next step fetches again.
        try {
            privateSessionStore.put(
                sessionId,
                WalletInteractionPrivateSessionData(
                    namespace = OID4VCI_OFFER_RESOLUTION_NAMESPACE,
                    values =
                        mapOf(
                            RAW_OFFER_KEY to rawOffer,
                            RESOLVED_KEY to memoJson.encodeToString(ResolvedCredentialOffer.serializer(), resolved.value),
                        ),
                ),
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Not kept; nothing else depends on it.
        }
    }
    return resolved
}
