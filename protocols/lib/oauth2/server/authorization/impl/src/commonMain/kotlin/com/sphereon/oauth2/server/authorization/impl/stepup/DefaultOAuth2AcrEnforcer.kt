/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.impl.stepup

import com.sphereon.core.api.service.AcrAalVocabulary
import com.sphereon.core.api.service.AuthAssuranceLevel
import com.sphereon.core.api.service.SignInAcr
import com.sphereon.oauth2.server.authorization.stepup.OAuth2AcrEnforcementResult
import com.sphereon.oauth2.server.authorization.stepup.OAuth2AcrEnforcer
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * IDK default [OAuth2AcrEnforcer]. Uses the tenant HTTPS AAL vocabulary at the token boundary and preserves a directly matched SAML 2.0
 * PasswordProtectedTransport / MobileTwoFactorContract / SmartcardPKI vocabulary used by older
 * EDK step-up deployments. Deployments that speak a different ACR vocabulary (eIDAS LoA URIs,
 * custom enterprise URIs, OIDC trust-profile URLs) override the binding via DI.
 *
 * Pure / stateless / AppScope. Caller supplies `nowEpochSeconds` for testability.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<OAuth2AcrEnforcer>())
class DefaultOAuth2AcrEnforcer : OAuth2AcrEnforcer {
    override fun enforce(
        requestedAcrValues: List<String>?,
        currentAcr: String?,
        currentAal: AuthAssuranceLevel,
        currentAmr: Set<String>,
        authTimeEpochSeconds: Long?,
        maxAge: Long?,
        nowEpochSeconds: Long,
        vocabulary: AcrAalVocabulary,
    ): OAuth2AcrEnforcementResult {
        val nonEmpty = requestedAcrValues?.filter { it.isNotBlank() }.orEmpty()
        // What the sign-in path proved. A session records only values [SignInAcr] writes (a level name, meaning the
        // server's own value for it, or a registered value), so only those are read: any other string, the server's own
        // token URIs included, proves nothing beyond [currentAal] and cannot be planted by an upstream provider.
        val currentMeaning = SignInAcr.meaningOf(currentAcr)

        // Stale-auth check first (independent of ACR comparison): an over-strong achieved
        // authentication can still be too old. Missing authTime + non-null maxAge fails
        // because we cannot prove freshness.
        if (maxAge != null) {
            if (authTimeEpochSeconds == null || nowEpochSeconds - authTimeEpochSeconds > maxAge) {
                val targetAal = nonEmpty.mapNotNull { requestedLevel(it, vocabulary) }.maxByOrNull { it.ordinal } ?: currentAal
                return OAuth2AcrEnforcementResult.Insufficient(
                    requiredAal = targetAal,
                    currentAal = currentAal,
                    acrValues = nonEmpty.firstOrNull() ?: vocabulary.acrFor(targetAal),
                    maxAge = maxAge,
                    reason = OAuth2AcrEnforcementResult.Insufficient.Reason.STALE_AUTH,
                )
            }
        }

        // No ACR demand: grant the acr of the path actually used, as the row of the tenant's acr table that means
        // what it proved (`phr`, `phrh` or the tenant's own level value). An unknown value gets the plain level.
        if (nonEmpty.isEmpty()) {
            return OAuth2AcrEnforcementResult.Sufficient(
                grantedAcr = currentAcr?.let {
                    currentMeaning?.let { proved ->
                        proved.aal?.let { aal -> vocabulary.table.authenticationAcr(aal, proved.phishingResistant, proved.hardwareBound) }
                    } ?: vocabulary.acrFor(currentAal)
                },
            )
        }

        // OIDC Core §3.1.2.1 — acr_values is voluntary; OP SHOULD echo a requested ACR when
        // satisfied. First requested ACR whose AAL is ≤ currentAal wins (priority order).
        val matched =
            nonEmpty.firstOrNull { acr ->
                val meaning = vocabulary.meaningOf(acr) ?: return@firstOrNull acr == currentAcr && samlLevel(acr) != null
                val requiredAal = meaning.aal ?: return@firstOrNull false
                currentAal.ordinal >= requiredAal.ordinal &&
                    (!meaning.phishingResistant || currentMeaning?.phishingResistant == true) &&
                    (!meaning.hardwareBound || currentMeaning?.hardwareBound == true)
            }
        if (matched != null) {
            return OAuth2AcrEnforcementResult.Sufficient(grantedAcr = matched)
        }

        // Nothing matched. Demand the strongest requested AAL; surface the first requested
        // ACR as the canonical challenge URI (priority order). Unmappable ACRs fall back to
        // AAL1 so the caller still gets a deterministic challenge.
        val targetAal = nonEmpty.mapNotNull { requestedLevel(it, vocabulary) }.maxByOrNull { it.ordinal } ?: AuthAssuranceLevel.AAL1
        return OAuth2AcrEnforcementResult.Insufficient(
            requiredAal = targetAal,
            currentAal = currentAal,
            acrValues = nonEmpty.first(),
            maxAge = maxAge,
            reason = OAuth2AcrEnforcementResult.Insufficient.Reason.INSUFFICIENT_ACR,
        )
    }

    private fun requestedLevel(acr: String, vocabulary: AcrAalVocabulary): AuthAssuranceLevel? =
        vocabulary.meaningOf(acr)?.aal ?: samlLevel(acr)

    private fun samlLevel(acr: String): AuthAssuranceLevel? = when (acr) {
        SAML_PASSWORD_PROTECTED_TRANSPORT -> AuthAssuranceLevel.AAL1
        SAML_MOBILE_TWO_FACTOR_CONTRACT -> AuthAssuranceLevel.AAL2
        SAML_SMARTCARD_PKI -> AuthAssuranceLevel.AAL3
        else -> null
    }

    companion object {
        const val SAML_PASSWORD_PROTECTED_TRANSPORT: String =
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        const val SAML_MOBILE_TWO_FACTOR_CONTRACT: String =
            "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"
        const val SAML_SMARTCARD_PKI: String =
            "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI"
    }
}
