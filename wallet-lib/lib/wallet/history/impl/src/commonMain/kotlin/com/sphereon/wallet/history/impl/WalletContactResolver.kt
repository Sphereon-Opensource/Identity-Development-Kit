/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.wallet.history.WalletPartyContactProfile
import com.sphereon.wallet.history.WalletPartyField
import com.sphereon.wallet.history.WalletPartyLogo
import com.sphereon.wallet.history.WalletPartySource
import com.sphereon.wallet.history.WalletPartySourceKind
import com.sphereon.wallet.history.WalletPartySourceRecord
import com.sphereon.wallet.history.WalletSourcedAlternative
import com.sphereon.wallet.history.WalletSourcedValue

/**
 * Resolves the contact view from its sources. Vouched-for sources always win over self-declared
 * ones; within each group the source precedence decides. Every other value a source gave stays
 * as an alternative, so disagreeing sources (also two vouched-for ones) are both kept and the view
 * marks the value as differing.
 */
object WalletContactResolver {
    /** Logo order: federation entity, federation-published issuer metadata, client metadata, self-declared issuer metadata. */
    val LOGO_PRECEDENCE: List<WalletPartySourceKind> =
        listOf(
            WalletPartySourceKind.FEDERATION_ENTITY_METADATA,
            WalletPartySourceKind.FEDERATION_CREDENTIAL_ISSUER_METADATA,
            WalletPartySourceKind.TRUST_FRAMEWORK,
            WalletPartySourceKind.CLIENT_METADATA,
            WalletPartySourceKind.CREDENTIAL_ISSUER_METADATA,
        )

    fun resolve(record: WalletPartySourceRecord): WalletPartyContactProfile {
        val ordered = record.sources.sortedWith(compareBy<WalletPartySource>({ !it.kind.vouched }, { it.kind.precedence }))
        return WalletPartyContactProfile(
            walletUnitId = record.walletUnitId,
            partyId = record.partyId,
            displayName = single(ordered, WalletPartyField.ORGANIZATION_NAME, WalletPartyField.DISPLAY_NAME, WalletPartyField.LEGAL_NAME),
            legalName = single(ordered, WalletPartyField.LEGAL_NAME),
            website = single(ordered, WalletPartyField.WEBSITE),
            privacyPolicy = single(ordered, WalletPartyField.PRIVACY_POLICY),
            termsOfService = single(ordered, WalletPartyField.TERMS_OF_SERVICE),
            information = single(ordered, WalletPartyField.INFORMATION),
            contacts = every(ordered, WalletPartyField.CONTACT),
            locations = locations(ordered),
            trustMarks = every(ordered, WalletPartyField.TRUST_MARK),
            logo = logo(record.sources),
            roles = record.roles,
            identifiers = record.identifiers,
            sources = ordered,
            firstSeenAtEpochSeconds = record.firstSeenAtEpochSeconds,
            updatedAtEpochSeconds = record.updatedAtEpochSeconds,
        )
    }

    /**
     * The value of the first field that any source gives, from the best source. [fields] are tried in
     * order across all sources, so an organisation name from a vouched source beats a display name.
     */
    private fun single(
        ordered: List<WalletPartySource>,
        vararg fields: WalletPartyField,
    ): WalletSourcedValue? {
        val candidates =
            ordered.flatMap { source ->
                source.values.filter { it.field in fields }.map { value -> Triple(source, value, fields.indexOf(value.field)) }
            }
        if (candidates.isEmpty()) return null
        // Vouched before self-declared, then source precedence, then the field order asked for.
        val best =
            candidates.minWith(
                compareBy<Triple<WalletPartySource, com.sphereon.wallet.history.WalletPartySourceValue, Int>>(
                    { !it.first.kind.vouched },
                    { it.third },
                    { it.first.kind.precedence },
                ),
            )
        val primaryField = best.second.field
        val alternatives =
            candidates
                .filter { it.second.field == primaryField && !it.second.value.equals(best.second.value, ignoreCase = true) }
                .map { WalletSourcedAlternative(it.second.value, it.first.kind, it.second.parameter) }
                .distinctBy { it.value to it.source }
        return WalletSourcedValue(best.second.value, best.first.kind, best.second.parameter, best.first.kind.vouched, alternatives)
    }

    /** Every distinct value of a multi-valued field, best source first. */
    private fun every(
        ordered: List<WalletPartySource>,
        field: WalletPartyField,
    ): List<WalletSourcedValue> =
        ordered
            .flatMap { source -> source.values.filter { it.field == field }.map { source to it } }
            .distinctBy { it.second.value.lowercase() }
            .map { (source, value) -> WalletSourcedValue(value.value, source.kind, value.parameter, source.kind.vouched) }

    /**
     * Every location a source gave, as its own sourced value. A certificate gives locality, state and
     * country; a future federation location field fits the same list.
     */
    private fun locations(ordered: List<WalletPartySource>): List<WalletSourcedValue> {
        val locations =
            ordered.mapNotNull { source ->
                val locality = source.values.firstOrNull { it.field == WalletPartyField.LOCALITY }?.value
                val state = source.values.firstOrNull { it.field == WalletPartyField.STATE_OR_PROVINCE }?.value
                val country = source.values.firstOrNull { it.field == WalletPartyField.COUNTRY }?.value
                val parts = listOfNotNull(locality, state, country)
                if (parts.isEmpty()) {
                    null
                } else {
                    val parameter =
                        listOfNotNull(
                            source.values.firstOrNull { it.field == WalletPartyField.LOCALITY }?.parameter,
                            source.values.firstOrNull { it.field == WalletPartyField.STATE_OR_PROVINCE }?.parameter,
                            source.values.firstOrNull { it.field == WalletPartyField.COUNTRY }?.parameter,
                        ).joinToString(", ")
                    WalletSourcedValue(parts.joinToString(", "), source.kind, parameter, source.kind.vouched)
                }
            }
        val primary = locations.firstOrNull() ?: return emptyList()
        val others = locations.drop(1).filterNot { it.value.equals(primary.value, ignoreCase = true) }
        return listOf(primary.copy(alternatives = others.map { WalletSourcedAlternative(it.value, it.source, it.parameter) })) + others
    }

    private fun logo(sources: List<WalletPartySource>): WalletPartyLogo {
        val candidates =
            LOGO_PRECEDENCE.flatMap { kind ->
                sources.filter { it.kind == kind }.flatMap { source ->
                    source.values.filter { it.field == WalletPartyField.LOGO }.map { WalletSourcedAlternative(it.value, kind, it.parameter) }
                }
            }
        val winner = candidates.firstOrNull() ?: return WalletPartyLogo()
        return WalletPartyLogo(
            uri = winner.value,
            source = winner.source,
            vouched = winner.source.vouched,
            candidates = candidates.drop(1),
        )
    }
}
