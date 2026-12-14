/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * A row of the standard [AcrTable], named independently of the authorization server's base URI: the authentication
 * rows from weakest to strongest, then the eIDAS identity levels. An external IdP's outgoing mapping is keyed by these.
 */
@Serializable
enum class AcrRow(val meaning: AcrMeaning) {
    @SerialName("aal1")
    AAL1(AcrTable.ownMeaning(AuthAssuranceLevel.AAL1)),

    @SerialName("aal2")
    AAL2(AcrTable.ownMeaning(AuthAssuranceLevel.AAL2)),

    @SerialName("phr")
    PHR(AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true)),

    @SerialName("phrh")
    PHRH(AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true)),

    @SerialName("aal3")
    AAL3(AcrTable.ownMeaning(AuthAssuranceLevel.AAL3)),

    @SerialName("eidas_low")
    EIDAS_LOW(AcrMeaning(identity = EidasAssuranceLevel.LOW)),

    @SerialName("eidas_substantial")
    EIDAS_SUBSTANTIAL(AcrMeaning(identity = EidasAssuranceLevel.SUBSTANTIAL)),

    @SerialName("eidas_high")
    EIDAS_HIGH(AcrMeaning(identity = EidasAssuranceLevel.HIGH)),
    ;

    companion object {
        private val AUTHENTICATION = listOf(AAL1, AAL2, PHR, PHRH, AAL3)

        /**
         * The single row a [demand] comes down to: its eIDAS level when it names one, else the weakest authentication
         * row that covers it, the same choice as [AcrTable.authenticationAcr]. Null when no row covers it.
         */
        fun forDemand(demand: AcrMeaning): AcrRow? {
            demand.identity?.let { level -> return entries.first { it.meaning.identity == level } }
            return AUTHENTICATION.firstOrNull { it.meaning.covers(demand.aal, demand.phishingResistant, demand.hardwareBound) }
        }
    }
}

/**
 * What an authorization server asks an external IdP for when a sign-in demands [row]: the IdP's own `acr` values,
 * sent as `acr_values` in place of the client's. The request is not proof: the IdP's returned `acr` is read through its
 * incoming mapping.
 */
@Serializable
data class OutgoingAcrMapping(
    val row: AcrRow,
    val acrValues: List<String>,
) {
    init {
        require(acrValues.isNotEmpty()) { "An outgoing mapping requests at least one acr value" }
        require(acrValues.none { it.isBlank() || it.any(Char::isWhitespace) }) { "Outgoing acr values must be non-blank and contain no whitespace" }
        require(acrValues.distinct().size == acrValues.size) { "Each outgoing acr value is listed once" }
    }
}

/** Why no `acr_values` can be sent to an external IdP for a sign-in. */
enum class OutgoingAcrRefusal {
    /** No requested value is one the authorization server knows. */
    UNKNOWN_DEMAND,

    /** The IdP has no outgoing mapping for any requested row. */
    UNMAPPED_DEMAND,
}

/** The `acr_values` to send to an external IdP, or why there are none. */
sealed interface OutgoingAcrValues {
    /** Send [values]; an empty list means the sign-in carries no demand, so no `acr_values` is sent. */
    data class Send(val values: List<String>, val row: AcrRow? = null) : OutgoingAcrValues

    /** The IdP cannot be asked for the demand; the sign-in must not go ahead with a weaker request. */
    data class Unreachable(val reason: OutgoingAcrRefusal) : OutgoingAcrValues

    companion object {
        /**
         * Translates the client's [requested] `acr_values` (alternatives in priority order, in the authorization
         * server's own vocabulary) into the IdP's values through [mappings]. The first requested alternative whose
         * row is mapped wins; an unknown or unmapped demand is [Unreachable]. The client's values are never forwarded
         * as they are. A [requiredIdentity] level adds the IdP's values for its eIDAS row when mapped and is skipped
         * when not; what the IdP actually reached is read from its returned `acr`, never from this request.
         */
        fun resolve(
            requested: List<String>,
            mappings: List<OutgoingAcrMapping>,
            meaningOf: (String) -> AcrMeaning?,
            requiredIdentity: EidasAssuranceLevel? = null,
        ): OutgoingAcrValues {
            val authentication = resolveRequested(requested, mappings, meaningOf)
            if (authentication !is Send) return authentication
            // A required identity level is asked for only when the IdP maps its row. Unmapped, it is not a refusal:
            // the authorization server reaches it itself with identity verification after the sign-in.
            val identity = requiredIdentity
                ?.let { level -> AcrRow.entries.first { it.meaning.identity == level } }
                ?.let { row -> mappings.firstOrNull { it.row == row } }
                ?: return authentication
            return Send((authentication.values + identity.acrValues).distinct(), authentication.row ?: identity.row)
        }

        private fun resolveRequested(
            requested: List<String>,
            mappings: List<OutgoingAcrMapping>,
            meaningOf: (String) -> AcrMeaning?,
        ): OutgoingAcrValues {
            val demands = requested.map(String::trim).filter(String::isNotEmpty)
            if (demands.isEmpty()) return Send(emptyList())
            val rows = demands.mapNotNull { meaningOf(it)?.let(AcrRow::forDemand) }.distinct()
            if (rows.isEmpty()) return Unreachable(OutgoingAcrRefusal.UNKNOWN_DEMAND)
            for (row in rows) {
                mappings.firstOrNull { it.row == row }?.let { return Send(it.acrValues, row) }
            }
            return Unreachable(OutgoingAcrRefusal.UNMAPPED_DEMAND)
        }

        /**
         * The eIDAS level a `required_identity_assurance` value names: `low`, `substantial` or `high`, or the eIDAS
         * LoA URI. Null for anything else; such a value is left to the authorization server's own verification.
         */
        fun identityLevelOf(requiredIdentityAssurance: String?): EidasAssuranceLevel? {
            val value = requiredIdentityAssurance?.trim()?.takeIf(String::isNotEmpty) ?: return null
            return EidasAssuranceLevel.entries.firstOrNull { it.serializedValue.equals(value, ignoreCase = true) }
                ?: AcrTable.REGISTERED.identityLevelOf(value)
        }

        /** Problems with an IdP's [mappings]: each row may be mapped once. */
        fun problems(mappings: List<OutgoingAcrMapping>): List<String> =
            mappings.groupBy { it.row }.filterValues { it.size > 1 }.keys.map { "Row '${it.name.lowercase()}' is mapped more than once" }
    }
}
