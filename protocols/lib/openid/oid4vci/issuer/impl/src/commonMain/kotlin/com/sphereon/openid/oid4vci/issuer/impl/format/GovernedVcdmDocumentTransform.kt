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

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformContext
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedCredentialTransformer
import com.sphereon.openid.oid4vci.issuer.impl.command.INVALID_CREDENTIAL_CONFIGURATION
import com.sphereon.openid.oid4vci.issuer.store.IssuanceFailureCause
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

/**
 * JWT registered claim names a VCDM 2.0 `vc+jwt` payload carries at the document root next to the credential. A governed
 * transform of such a document must not introduce or change any of them: the handler derives them from authoritative values.
 */
internal val JWT_REGISTERED_CLAIM_KEYS: Set<String> = setOf("iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf")

/**
 * A governed design may carry a transformer, but only formats that secure an unsigned VCDM document can apply it. Every
 * other handler calls this before signing, so a transformer is refused instead of being silently ignored.
 */
internal fun refuseGovernedCredentialTransformer(
    context: IssuanceContext,
    format: String,
): IdkError? =
    if (context.governedCredentialTransformer == null) {
        null
    } else {
        IdkError.fromString(
            code = INVALID_CREDENTIAL_CONFIGURATION,
            message = "a governed credential transformer applies to VCDM documents (ldp_vc, vc, jwt_vc_json, jwt_vc_json-ld, vc+jwt, vc+sd-jwt) and is not supported for $format",
        )
    }

/** A governed transform rewrites the issuer-built document, so it cannot be combined with a prepared credential source. */
internal fun refuseGovernedTransformWithPrepared(
    transformer: PreparedGovernedCredentialTransformer?,
    prepared: JsonObject?,
    errorCode: String,
): IdkError? =
    if (transformer != null && prepared != null) {
        IdkError.fromString(code = errorCode, message = "a governed profile transform cannot be combined with a prepared credential source")
    } else {
        null
    }

/**
 * Applies a governed design's transformer to the complete unsigned VCDM document, independent of how it is later secured
 * (Data Integrity proof under `ldp_vc` or `vc`, VC-JOSE-COSE `vc+jwt`, or the VCDM 1.1 JWT `vc` claim of `jwt_vc_json` and `jwt_vc_json-ld`).
 *
 * The transformer may rewrite content. It must not change issuer authority, identifiers, validity dates or status/proof,
 * nor any key in [extraProtectedKeys] (for example the JWT registered claims the handler derives itself). The result is
 * re-validated with the handler's own [validate] before it is returned, so a transformed document is held to the same
 * profile as an untransformed one.
 *
 * With no [transformer] the [unsigned] document is returned unchanged.
 *
 * @param errorCode error code used for refusals, so each handler keeps its own error family.
 * @param extraCheck an additional handler-specific comparison of the document before and after; return an error to refuse.
 */
internal suspend fun applyGovernedVcdmTransform(
    transformer: PreparedGovernedCredentialTransformer?,
    unsigned: JsonObject,
    context: IssuanceContext,
    issuer: String,
    now: Instant,
    errorCode: String,
    extraProtectedKeys: Set<String> = emptySet(),
    extraCheck: ((before: JsonObject, after: JsonObject) -> IdkError?)? = null,
    validate: suspend (JsonObject) -> IdkResult<Unit, IdkError>,
): IdkResult<JsonObject, IdkError> {
    if (transformer == null) return Ok(unsigned)
    refuseGovernedTransformWithPrepared(transformer, context.preparedCredential, errorCode)?.let { return Err(it) }
    val holderDid = context.holderDid
        ?: holderDidFromProofOrNull(context.verifiedHolderDid, context.holderKeyId, context.holderBindingKey)
    val transformed = transformer.transform(
        unsigned,
        GovernedCredentialTransformContext(
            tenantId = context.tenantId,
            issuer = issuer,
            credentialId = context.credentialId,
            issuedAt = now,
            holderDid = holderDid,
        ),
    ).getOrElse { return Err(if (it.category in FINAL_TRANSFORM_REFUSALS) it.endingOffer() else it) }
    checkTransformKeepsProtectedFields(unsigned, transformed, errorCode, extraProtectedKeys).getOrElse { return Err(it) }
    extraCheck?.invoke(unsigned, transformed)?.let { return Err(it) }
    validate(transformed).getOrElse { return Err(it) }
    return Ok(transformed)
}

/**
 * The categories of a transformer refusal that say the document itself cannot be produced. The offer's data does not change
 * between credential requests, so such a refusal ends the offer. Any other category, an unavailable dependency for example,
 * leaves the offer open for another request.
 */
private val FINAL_TRANSFORM_REFUSALS = setOf(ErrorCategory.VALIDATION, ErrorCategory.UNPROCESSABLE_ENTITY)

/**
 * Meta key on a credential request refusal that no repeat of the request can overcome, because it follows from the offer's own
 * data or from the issuer's own configuration.
 */
internal const val ENDS_OFFER_META: String = "oid4vci.issuance.ends_offer"

/** Meta key with the [IssuanceFailureCause] of a refusal that ends the offer; see [ENDS_OFFER_META]. */
internal const val ENDS_OFFER_CAUSE_META: String = "oid4vci.issuance.ends_offer.cause"

/** Whether this refusal ends the offer it was made for; see [ENDS_OFFER_META]. */
internal val IdkError.endsOffer: Boolean
    get() = meta[ENDS_OFFER_META] == true

/** Why this refusal ends the offer, or null when it does not end it. A refusal marked without a cause is the offer's content. */
internal val IdkError.offerEndingCause: IssuanceFailureCause?
    get() = if (!endsOffer) null else IssuanceFailureCause.entries.firstOrNull { it.name == meta[ENDS_OFFER_CAUSE_META] } ?: IssuanceFailureCause.OFFER_CONTENT

internal fun IdkError.endingOffer(cause: IssuanceFailureCause = IssuanceFailureCause.OFFER_CONTENT): IdkError =
    IdkError(
        code = code,
        message = message,
        severity = severity,
        category = category,
        causes = causes,
        meta = meta + (ENDS_OFFER_META to true) + (ENDS_OFFER_CAUSE_META to cause.name),
        exception = exception,
        source = source,
    )

private fun checkTransformKeepsProtectedFields(
    before: JsonObject,
    after: JsonObject,
    errorCode: String,
    extraProtectedKeys: Set<String>,
): IdkResult<Unit, IdkError> {
    fun issuerId(document: JsonObject): JsonElement? =
        when (val issuer = document["issuer"]) {
            is JsonObject -> issuer["id"]
            else -> issuer
        }
    fun refuse(message: String): IdkResult<Unit, IdkError> = Err(IdkError.fromString(code = errorCode, message = message))
    for (key in listOf("id", "validFrom", "validUntil", "issuanceDate", "expirationDate")) {
        if (before[key] != after[key]) return refuse("a governed profile transform must not change '$key'")
    }
    if (issuerId(before) != issuerId(after)) return refuse("a governed profile transform must not change the issuer")
    for (key in listOf("credentialStatus", "proof")) {
        if (before[key] != after[key]) return refuse("a governed profile transform must not set '$key'")
    }
    for (key in extraProtectedKeys) {
        if (before[key] != after[key]) return refuse("a governed profile transform must not change '$key'")
    }
    return Ok(Unit)
}
