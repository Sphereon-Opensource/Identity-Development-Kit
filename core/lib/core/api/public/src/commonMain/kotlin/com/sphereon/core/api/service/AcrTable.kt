/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

/**
 * What one `acr` value stands for.
 *
 * [hardwareBound] means the authentication keys are held in a hardware-protected device or component and are not
 * synced. [identity] is the eIDAS level of the identity behind the login; a value that names it says nothing about
 * the authentication, and the other way around.
 */
data class AcrMeaning(
    val aal: AuthAssuranceLevel? = null,
    val phishingResistant: Boolean = false,
    val hardwareBound: Boolean = false,
    val identity: EidasAssuranceLevel? = null,
) {
    /** True when a login with this meaning meets [aal], [phishingResistant] and [hardwareBound]. */
    fun covers(aal: AuthAssuranceLevel?, phishingResistant: Boolean, hardwareBound: Boolean): Boolean =
        identity == null &&
            (aal == null || (this.aal != null && this.aal.ordinal >= aal.ordinal)) &&
            (!phishingResistant || this.phishingResistant) &&
            (!hardwareBound || this.hardwareBound)
}

/** One row of an [AcrTable]: the value written out, the other forms accepted on input, and its meaning. */
data class AcrEntry(
    val value: String,
    val meaning: AcrMeaning,
    val aliases: List<String> = emptyList(),
)

/**
 * The single mapping between assurance and `acr` values. Requests, discovery metadata, issued tokens, step-up
 * challenges and per-IdP mappings all read it.
 *
 * Authentication rows run from weakest to strongest, so the first row that covers a demand is the weakest value that
 * meets it. Registered values come first where they fit: `phr` and `phrh` from OpenID Connect EAP ACR Values 1.0 and
 * the eIDAS levels of assurance. Everything else uses the authorization server's own values under its base URI.
 * A session and its token carry one value, so every row states a level: `phr` and `phrh` have AAL2 as their floor,
 * and the authorization server's aal3 value also states phishing resistance and hardware binding, as NIST SP
 * 800-63B-4 requires of AAL3.
 */
class AcrTable(val entries: List<AcrEntry>) {
    private val byValue: Map<String, AcrEntry> = buildMap {
        for (entry in this@AcrTable.entries) {
            for (name in listOf(entry.value) + entry.aliases) {
                if (name !in this) put(name, entry)
            }
        }
    }

    /** The meaning of an incoming value, in its short or long form. Null for a value the table does not know. */
    fun meaningOf(acr: String): AcrMeaning? = byValue[acr]?.meaning

    /**
     * The weakest single value that meets the whole demand, or null when no row does. A demand is never split over
     * several values: `acr_values` lists alternatives, so any one of them would pass on its own.
     */
    fun authenticationAcr(aal: AuthAssuranceLevel?, phishingResistant: Boolean = false, hardwareBound: Boolean = false): String? =
        entries.firstOrNull { it.meaning.covers(aal, phishingResistant, hardwareBound) }?.value

    /** The value for an eIDAS identity level. */
    fun identityAcr(level: EidasAssuranceLevel): String? =
        entries.firstOrNull { it.meaning.identity == level }?.value

    /** The eIDAS identity level an incoming value names, or null. */
    fun identityLevelOf(acr: String): EidasAssuranceLevel? = meaningOf(acr)?.identity

    companion object {
        const val PHR = "phr"
        const val PHR_URI = "http://schemas.openid.net/pape/policies/2007/06/phishing-resistant"
        const val PHRH = "phrh"
        const val PHRH_URI = "http://schemas.openid.net/acr/2016/07/phishing-resistant-hardware"
        const val EIDAS_LOW = "http://eidas.europa.eu/LoA/low"
        const val EIDAS_SUBSTANTIAL = "http://eidas.europa.eu/LoA/substantial"
        const val EIDAS_HIGH = "http://eidas.europa.eu/LoA/high"

        private val PHR_ENTRY = AcrEntry(PHR, AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true), listOf(PHR_URI))
        /** Phishing resistant with hardware-protected keys, at AAL2 or above. */
        private val PHRH_ENTRY = AcrEntry(
            PHRH,
            AcrMeaning(aal = AuthAssuranceLevel.AAL2, phishingResistant = true, hardwareBound = true),
            listOf(PHRH_URI),
        )
        private val EIDAS_ENTRIES = listOf(
            AcrEntry(EIDAS_LOW, AcrMeaning(identity = EidasAssuranceLevel.LOW)),
            AcrEntry(EIDAS_SUBSTANTIAL, AcrMeaning(identity = EidasAssuranceLevel.SUBSTANTIAL)),
            AcrEntry(EIDAS_HIGH, AcrMeaning(identity = EidasAssuranceLevel.HIGH)),
        )

        /**
         * What the authorization server's own value for [level] means, whatever its base URI. AAL3 requires a
         * phishing-resistant authenticator with a non-exportable key (NIST SP 800-63B-4), so it states both. This is
         * only the server's own value: an external IdP's aal3 means only what its mapping says.
         */
        fun ownMeaning(level: AuthAssuranceLevel): AcrMeaning =
            if (level == AuthAssuranceLevel.AAL3) AcrMeaning(level, phishingResistant = true, hardwareBound = true) else AcrMeaning(aal = level)

        /** Only the registered values, for readers without their own values. */
        val REGISTERED: AcrTable = AcrTable(listOf(PHR_ENTRY, PHRH_ENTRY) + EIDAS_ENTRIES)

        /** The standard table, with the authorization server's own values under [ownBase]. */
        fun standard(ownBase: String): AcrTable {
            val base = ownBase.trimEnd('/')
            fun own(level: AuthAssuranceLevel) = AcrEntry("$base/aal/${level.ordinal + 1}", ownMeaning(level))
            return AcrTable(
                listOf(
                    own(AuthAssuranceLevel.AAL1),
                    own(AuthAssuranceLevel.AAL2),
                    PHR_ENTRY,
                    PHRH_ENTRY,
                    own(AuthAssuranceLevel.AAL3),
                ) + EIDAS_ENTRIES,
            )
        }
    }
}
