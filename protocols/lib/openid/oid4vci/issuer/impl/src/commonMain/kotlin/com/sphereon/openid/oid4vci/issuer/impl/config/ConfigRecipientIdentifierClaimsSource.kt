/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.config

import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.log.Log
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaim
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaimsSource
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.concurrent.Volatile

/**
 * [RecipientIdentifierClaimsSource] read from the principal config key `oid4vci.issuer.recipient-identifier-claims`: a
 * comma-separated list of `claim` or `claim=identifierType`. A `claim` alone names an identifier type of the same name. The
 * default, when the key is absent or blank, is `email`. Neither the claim nor the identifier type may be `sub` or `oidc_subject` (a subject travels as the subject
 * and the upstream issuer and subject pair, never as a bare claim value), and an entry with a second `=` is invalid. Claim names
 * are compared exactly, as the authorization server spells them; the reserved identifier types are compared ignoring case. Invalid
 * and repeated entries are skipped with one warning naming the key and the count; when no entry remains (every entry invalid, or a
 * value of only commas) the result is empty, which turns matching by designated claims off, and that is warned about too.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<RecipientIdentifierClaimsSource>())
class ConfigRecipientIdentifierClaimsSource(
    private val execution: SessionExecution,
) : RecipientIdentifierClaimsSource {
    override suspend fun designated(): List<RecipientIdentifierClaim> {
        val configService = execution.conf.conf(ConfigLevel.PRINCIPAL) as PrincipalConfigService
        val configured = configService.getPropertyAsString(KEY)?.takeIf { value -> value.isNotBlank() } ?: return DEFAULT
        val parsed = parse(configured)
        if (parsed.warns && claimWarning(configured)) {
            log.warn("OID4VCI_RECIPIENT_IDENTIFIER_CLAIMS_SKIPPED key=$KEY skipped=${parsed.skipped} designated=${parsed.designated.size}")
        }
        return parsed.designated
    }

    /** The claims a configured value designates, and how many entries were skipped. */
    internal class ParsedClaims(val designated: List<RecipientIdentifierClaim>, val skipped: Int) {
        /** True when an entry was skipped, or when nothing remains and matching by designated claims is therefore off. */
        val warns: Boolean get() = skipped > 0 || designated.isEmpty()
    }

    internal companion object {
        /** Parses a non-blank configured value. A blank entry between commas is ignored, not counted as skipped. */
        internal fun parse(configured: String): ParsedClaims {
            val designated = LinkedHashMap<String, RecipientIdentifierClaim>()
            var skipped = 0
            for (entry in configured.split(',')) {
                if (entry.isBlank()) continue
                val parsed = parseEntry(entry)
                if (parsed == null || parsed.claim in designated) {
                    skipped++
                    continue
                }
                designated[parsed.claim] = parsed
            }
            return ParsedClaims(designated.values.toList(), skipped)
        }

        /** The entry as a claim, or null when it is invalid: no claim name, a second `=`, or a subject claim or identifier type. */
        private fun parseEntry(entry: String): RecipientIdentifierClaim? {
            val parts = entry.split('=')
            if (parts.size > 2) return null
            val claim = parts[0].trim()
            val identifierType = parts.getOrNull(1)?.trim().orEmpty().ifEmpty { claim }
            if (claim.isEmpty() || claim in SUBJECT_NAMES || identifierType.lowercase() in SUBJECT_NAMES) return null
            return RecipientIdentifierClaim(claim, identifierType)
        }

        /** The raw configured value last warned about; shared by every session instance. A race only repeats a warning. */
        @Volatile
        private var lastWarned: String? = null

        /** True once per distinct [raw] value in a row: the first caller to see it may warn, later ones may not. */
        internal fun claimWarning(raw: String): Boolean {
            if (lastWarned == raw) return false
            lastWarned = raw
            return true
        }

        private val log = Log.app().withTag("ConfigRecipientIdentifierClaimsSource")
        private const val KEY = "oid4vci.issuer.recipient-identifier-claims"
        /** Names reserved for the issuer-qualified subject, which travels as the subject and the upstream pair. */
        private val SUBJECT_NAMES = setOf("sub", "oidc_subject")
        private val DEFAULT = listOf(RecipientIdentifierClaim("email", "email"))
    }
}
