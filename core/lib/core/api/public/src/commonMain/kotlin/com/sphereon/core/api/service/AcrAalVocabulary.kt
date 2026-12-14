/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import com.sphereon.core.api.conf.PropertyResolver

/** The AAL names an authorization server advertises, accepts in acr_values and issues in tokens. */
interface AcrAalVocabulary {
    fun requestedLevel(acr: String): AuthAssuranceLevel?
    fun acrFor(level: AuthAssuranceLevel): String

    /**
     * What an incoming `acr` value stands for. By default this vocabulary's own level, else the registered values of
     * [AcrTable.REGISTERED].
     */
    fun meaningOf(acr: String): AcrMeaning? =
        requestedLevel(acr)?.let { AcrMeaning(aal = it) } ?: AcrTable.REGISTERED.meaningOf(acr)

    /** The table a step-up challenge reads. By default this vocabulary's own level names, then the registered values. */
    val table: AcrTable
        get() = AcrTable(
            AuthAssuranceLevel.entries.map { AcrEntry(acrFor(it), AcrMeaning(aal = it)) } + AcrTable.REGISTERED.entries,
        )
}

/**
 * The level an incoming `acr` value names: one of this vocabulary's names, or one of the NIST SP 800-63
 * names in [AuthAssuranceLevel.acr], which readers keep accepting on input. Returns null for any other value.
 */
fun AcrAalVocabulary.assuranceLevelOf(acr: String): AuthAssuranceLevel? =
    AuthAssuranceLevel.entries.firstOrNull { it.acr == acr } ?: requestedLevel(acr)

/**
 * The vocabulary of an authorization server whose own values live under an HTTPS base URI. It reads the standard
 * [AcrTable] for that base, so `phr`, `phrh` and their long forms are accepted on input too.
 */
class HttpsAcrAalVocabulary(baseUri: String = DEFAULT_BASE) : AcrAalVocabulary {
    private val base = baseUri.trimEnd('/')

    init {
        val match = HTTPS_BASE.matchEntire(base)
        val port = match?.groups?.get(1)?.value?.toIntOrNull()
        val segments = base.removePrefix("https://").substringAfter('/', "").split('/')
        require(match != null && (port == null || port in 1..65535) && segments.none { it == "." || it == ".." }) {
            "acr-aal-base-uri must be an absolute HTTPS base URI"
        }
    }

    /** The table this vocabulary reads. */
    override val table: AcrTable = AcrTable.standard(base)

    override fun acrFor(level: AuthAssuranceLevel): String = checkNotNull(table.authenticationAcr(level))

    override fun requestedLevel(acr: String): AuthAssuranceLevel? = table.meaningOf(acr)?.aal

    override fun meaningOf(acr: String): AcrMeaning? = table.meaningOf(acr)

    companion object {
        const val TENANT_CONFIG_KEY = "oauth2.servers.acr-aal-base-uri"
        const val DEFAULT_BASE = "https://sphereon.com/assurance"
        // Host: dot-separated labels that start and end with a letter or digit. Group 1 is the port.
        private val HTTPS_BASE =
            Regex("""https://[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*(?::([0-9]{1,5}))?(?:/[a-zA-Z0-9._~-]+)*""")

        /**
         * The vocabulary an authorization server reading [config] issues and advertises. It reads the same
         * [TENANT_CONFIG_KEY] the authorization server reads, so a tenant's own base applies here too.
         * Without configuration, or with a blank value, it is the [DEFAULT_BASE] vocabulary.
         */
        fun configured(config: PropertyResolver?): HttpsAcrAalVocabulary =
            HttpsAcrAalVocabulary(
                config?.getPropertyAsString(TENANT_CONFIG_KEY, null)?.trim()?.takeIf(String::isNotEmpty) ?: DEFAULT_BASE,
            )
    }
}
