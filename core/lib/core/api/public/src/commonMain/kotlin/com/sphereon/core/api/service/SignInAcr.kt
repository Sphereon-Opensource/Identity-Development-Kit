/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

/**
 * The `acr` a sign-in records for the facts it proved, and how to read one back.
 *
 * A path is one combination of sign-in methods (a password, a password and an authenticator app code, a synced
 * passkey, a hardware-bound passkey, a federated sign-in with a mapped acr). What it proved is an [AcrMeaning]: the
 * authentication level, and on their own whether it was phishing resistant and whether its key was hardware-bound.
 * The session keeps that meaning as one string, the strongest value whose meaning the facts fully cover:
 * - the authorization server's own value for a level, recorded as the level's [AuthAssuranceLevel.acr] name, which the
 *   token boundary turns into the server's own row of its [AcrTable]. It means [AcrTable.ownMeaning]: AAL3 states
 *   phishing resistance and hardware binding, so it is recorded only when both were proven;
 * - a registered value of [AcrTable.REGISTERED] (`phr`, `phrh`), which every table carries under the same name.
 *
 * So the issued token's `acr` is always a row of the authorization server's acr table, and the path never claims more
 * than it proved: hardware binding is read only from a value whose row states it, never from a level alone.
 */
object SignInAcr {
    /** The value a sign-in records for the proven [facts]; null when they name no authentication level. */
    fun of(facts: AcrMeaning): String? {
        if (facts.aal == null) return null
        // The own AAL1 value is always covered, so a level always records at least that.
        return candidates()
            .filter { (_, row) -> facts.covers(row) }
            .maxWithOrNull(
                compareBy<Pair<String, AcrMeaning>> { it.second.aal?.ordinal ?: -1 }
                    .thenBy { if (it.second.phishingResistant) 1 else 0 }
                    .thenBy { if (it.second.hardwareBound) 1 else 0 },
            )
            ?.first
    }

    /** The value a sign-in records for a plain [level] that proved nothing more. */
    fun of(level: AuthAssuranceLevel): String = of(AcrMeaning(aal = level)) ?: AuthAssuranceLevel.AAL1.acr

    /**
     * What a recorded value stands for: a level name or its short form (`aal2`) means the authorization server's own
     * value for that level ([AcrTable.ownMeaning]); a registered value means its row. Null for any other value, which
     * a reader must treat as the lowest level.
     */
    fun meaningOf(acr: String?): AcrMeaning? {
        val value = acr?.trim()?.takeIf(String::isNotEmpty) ?: return null
        AuthAssuranceLevel.entries.firstOrNull { it.acr == value || it.serializedValue == value.lowercase() }
            ?.let { return AcrTable.ownMeaning(it) }
        return AcrTable.REGISTERED.meaningOf(value)?.takeIf { it.identity == null }
    }

    /** The authentication level of a recorded value; null when it names none. */
    fun levelOf(acr: String?): AuthAssuranceLevel? = meaningOf(acr)?.aal

    /** Every value a sign-in may record, with its meaning: the own level values, then the registered values. */
    private fun candidates(): List<Pair<String, AcrMeaning>> =
        AuthAssuranceLevel.entries.map { it.acr to AcrTable.ownMeaning(it) } +
            AcrTable.REGISTERED.entries.filter { it.meaning.identity == null && it.meaning.aal != null }.map { it.value to it.meaning }

    /** True when facts proved everything [row] states. */
    private fun AcrMeaning.covers(row: AcrMeaning): Boolean =
        covers(row.aal, row.phishingResistant, row.hardwareBound)
}
