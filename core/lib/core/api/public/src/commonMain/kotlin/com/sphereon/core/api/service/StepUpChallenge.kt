/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError

/**
 * An RFC 9470 step-up challenge: the caller has to sign in again, more strongly or more recently.
 *
 * The `WWW-Authenticate` header carries only registered parameters: `error="insufficient_user_authentication"`,
 * `acr_values`, `max_age` and the RFC 9728 `resource_metadata` URL. [identityAssurance] and [idvPurpose] say what
 * identity verification is needed; they go in the JSON error body only.
 *
 * Every value is checked when the challenge is built. A value that could break the header is left out.
 */
class StepUpChallenge private constructor(
    val acrValues: List<String>,
    val maxAgeSeconds: Long?,
    val resourceMetadata: String?,
    val identityAssurance: String?,
    val idvPurpose: String?,
    val requiredAal: AuthAssuranceLevel?,
    val message: String,
) {
    /** The `WWW-Authenticate` header value. */
    val wwwAuthenticate: String = buildString {
        append("Bearer error=\"$ERROR\"")
        if (acrValues.isNotEmpty()) append(", acr_values=\"${acrValues.joinToString(" ")}\"")
        if (maxAgeSeconds != null) append(", max_age=$maxAgeSeconds")
        if (resourceMetadata != null) append(", resource_metadata=\"$resourceMetadata\"")
    }

    /** The error to return: 401, with the header and the body details in its meta. */
    fun toError(): IdkError = IdkError(
        code = "UNAUTHORIZED",
        category = ErrorCategory.UNAUTHORIZED,
        message = IdkError.Message(i18nKey = I18N_KEY, defaultMessage = message),
        meta = buildMap {
            put(WWW_AUTHENTICATE, wwwAuthenticate)
            put(STEP_UP, true)
            if (acrValues.isNotEmpty()) put(ACR_VALUES, acrValues.joinToString(" "))
            if (maxAgeSeconds != null) put(MAX_AGE, maxAgeSeconds)
            if (identityAssurance != null) put(IDENTITY_ASSURANCE, identityAssurance)
            if (idvPurpose != null) put(IDV_PURPOSE, idvPurpose)
            if (requiredAal != null) put(REQUIRED_AAL, requiredAal.acr)
        },
    )

    companion object {
        const val ERROR = "insufficient_user_authentication"
        const val I18N_KEY = "com.sphereon.transport.error.step-up-required"
        const val WWW_AUTHENTICATE = "WWW-Authenticate"
        const val STEP_UP = "step_up"
        const val ACR_VALUES = "acr_values"
        const val MAX_AGE = "max_age"
        const val IDENTITY_ASSURANCE = "identity_assurance"
        const val IDV_PURPOSE = "idv_purpose"
        const val REQUIRED_AAL = "required_aal"
        const val DEFAULT_MESSAGE = "Step-up authentication required"

        private val ACR_TOKEN = Regex("^[A-Za-z0-9._:/+-]{1,256}$")
        private val CHALLENGE_TOKEN = Regex("^[A-Za-z0-9._:-]{1,128}$")
        private val SAFE_URL = Regex("^https://[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]{1,2048}$")

        /**
         * A challenge for an authentication shortfall, with `acr_values` read from [table]. [aal], [phishingResistant]
         * and [hardwareBound] are what the resource needs; [maxAgeSeconds] is how recent the sign-in must be.
         */
        fun forAuthentication(
            table: AcrTable,
            aal: AuthAssuranceLevel?,
            phishingResistant: Boolean = false,
            hardwareBound: Boolean = false,
            maxAgeSeconds: Long? = null,
            resourceMetadata: String? = null,
            identityAssurance: String? = null,
            idvPurpose: String? = null,
            message: String? = null,
        ): StepUpChallenge {
            val acr = if (aal == null && !phishingResistant && !hardwareBound) null
            else table.authenticationAcr(aal, phishingResistant, hardwareBound)
            return of(listOfNotNull(acr), maxAgeSeconds, resourceMetadata, identityAssurance, idvPurpose, aal, message)
        }

        /**
         * A challenge from values a policy decision supplied. [acrValues] is a space-separated list. Unsafe values
         * are dropped.
         */
        fun of(
            acrValues: String?,
            maxAgeSeconds: Long? = null,
            resourceMetadata: String? = null,
            identityAssurance: String? = null,
            idvPurpose: String? = null,
            requiredAal: AuthAssuranceLevel? = null,
            message: String? = null,
        ): StepUpChallenge = of(
            safeAcrValues(acrValues).orEmpty(), maxAgeSeconds, resourceMetadata, identityAssurance, idvPurpose, requiredAal, message,
        )

        fun of(
            acrValues: List<String>,
            maxAgeSeconds: Long?,
            resourceMetadata: String?,
            identityAssurance: String?,
            idvPurpose: String?,
            requiredAal: AuthAssuranceLevel?,
            message: String?,
        ): StepUpChallenge {
            val acr = acrValues.map(String::trim).filter(String::isNotEmpty)
            return StepUpChallenge(
                acrValues = if (acr.all(ACR_TOKEN::matches)) acr else emptyList(),
                maxAgeSeconds = maxAgeSeconds?.takeIf { it >= 0L },
                resourceMetadata = resourceMetadata?.trim()?.takeIf(SAFE_URL::matches)?.takeIf { '"' !in it && '\\' !in it },
                identityAssurance = safeToken(identityAssurance),
                idvPurpose = safeToken(idvPurpose),
                requiredAal = requiredAal,
                message = message?.takeIf(String::isNotBlank) ?: DEFAULT_MESSAGE,
            )
        }

        /** A space-separated `acr_values` list with only safe tokens, or null. */
        fun safeAcrValues(raw: String?): List<String>? {
            val tokens = raw?.trim()?.split(Regex("\\s+"))?.filter(String::isNotEmpty).orEmpty()
            return tokens.takeIf { it.isNotEmpty() && it.all(ACR_TOKEN::matches) }
        }

        /** A non-negative `max_age`, or null. */
        fun safeMaxAge(raw: String?): Long? = raw?.trim()?.takeIf { it != "none" }?.toLongOrNull()?.takeIf { it >= 0L }

        /** A short token for a body detail, or null. */
        fun safeToken(raw: String?): String? = raw?.trim()?.takeIf(CHALLENGE_TOKEN::matches)

        /** The RFC 9728 metadata URL of the protected resource at [resource]. */
        fun resourceMetadataUrl(resource: String): String? {
            val trimmed = resource.trim().trimEnd('/')
            if (!trimmed.startsWith("https://")) return null
            val rest = trimmed.removePrefix("https://")
            val host = rest.substringBefore('/')
            val path = rest.substringAfter('/', "")
            if (host.isEmpty()) return null
            return "https://$host/.well-known/oauth-protected-resource" + if (path.isEmpty()) "" else "/$path"
        }
    }
}
