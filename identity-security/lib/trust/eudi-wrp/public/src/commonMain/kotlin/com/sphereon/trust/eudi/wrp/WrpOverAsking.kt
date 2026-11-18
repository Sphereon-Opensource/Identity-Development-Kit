/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp

import kotlinx.serialization.json.JsonElement

/**
 * A credential requested by a relying party, from a DCQL credential query or an mdoc `ItemsRequest`.
 *
 * @property claimPaths DCQL claim path pointers; for mdoc `[namespace, element]`. Empty means the whole credential
 *   is requested (a DCQL query without `claims`).
 * @property id the DCQL credential query id or the mdoc docType, used to correlate results.
 */
data class WrpRequestedCredential(
    val format: String,
    val vctValues: List<String> = emptyList(),
    val doctype: String? = null,
    val claimPaths: List<List<JsonElement>> = emptyList(),
    val id: String? = null,
)

/**
 * A credential the relying party registered (`credentials[]` of a WRPRC or TS5 `IntendedUse.credentials`).
 * Empty [claimPaths] means the registration declares no specific attributes.
 */
data class WrpRegisteredCredential(
    val format: String,
    val vctValues: List<String> = emptyList(),
    val doctype: String? = null,
    val claimPaths: List<List<JsonElement>> = emptyList(),
) {
    companion object {
        fun from(credential: WrpCredential): WrpRegisteredCredential =
            WrpRegisteredCredential(
                format = credential.format,
                vctValues = credential.meta?.vctValues.orEmpty(),
                doctype = credential.meta?.doctypeValue,
                claimPaths = credential.claim.orEmpty().map { it.path },
            )

        fun fromAll(credentials: List<WrpCredential>?): List<WrpRegisteredCredential> = credentials.orEmpty().map(::from)
    }
}

/**
 * Over-asking outcome for one requested credential.
 *
 * @property covered every requested claim is registered (and the credential type is registered).
 * @property excessClaimPaths requested claim paths no matching registration covers. A whole-credential request that no
 *   registration covers without claims is reported as an empty path list with [covered] false.
 * @property unmatchedCredential no registered credential has the same format and type.
 */
data class WrpOverAskingResult(
    val requested: WrpRequestedCredential,
    val covered: Boolean,
    val excessClaimPaths: List<List<JsonElement>>,
    val unmatchedCredential: Boolean,
    /** The registrations of the same format and type that were compared. */
    val matchedRegistrations: List<WrpRegisteredCredential> = emptyList(),
)

/** Aggregate of [WrpOverAskingEvaluator.evaluate]. */
data class WrpOverAskingEvaluation(
    val results: List<WrpOverAskingResult>,
) {
    /** True when every requested credential is covered: the request stays within the registration. */
    val withinRegistration: Boolean get() = results.all { it.covered }
}

/**
 * Compares a request with the registered credentials (ARF RPRC_21, TS 119 475 Table 9: the wallet uses `credentials`
 * to perform an over-asking validation).
 *
 * Matching: formats compare after aliasing (`vc+sd-jwt` = `dc+sd-jwt`); SD-JWT VC registrations match when the
 * requested `vct_values` are all registered (a registration without `vct_values` matches any); mdoc registrations
 * match on `doctype_value`. A requested path is covered when a matched registration has a path of the same length
 * whose elements are equal, where a `null` element in the registered path matches any requested element. A request
 * without claims (whole credential) is covered only by a matched registration without claims; such a registration
 * registers the whole credential and therefore also covers any specific claim of it.
 */
interface WrpOverAskingEvaluator {
    fun evaluate(
        requested: List<WrpRequestedCredential>,
        registered: List<WrpRegisteredCredential>,
    ): WrpOverAskingEvaluation
}
