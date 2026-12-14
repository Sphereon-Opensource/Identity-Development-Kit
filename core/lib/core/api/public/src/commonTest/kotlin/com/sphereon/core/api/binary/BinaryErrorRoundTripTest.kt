/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.core.api.binary

import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.Retryability
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * C20 regression coverage — BinaryError ⇄ IdkError round-trip used to collapse typed
 * codes (e.g. AUTH_INVALID_CREDENTIALS, AUTH_RATE_LIMITED, VAULT_*) into
 * UNKNOWN_ERROR with category INTERNAL, breaking transport status mapping for
 * domains that ship their own ErrorDefinitionType catalog.
 */
class BinaryErrorRoundTripTest {
    @Test
    fun typedCodeOutsideCanonicalTablePreservesCodeAndCategory() {
        val original =
            IdkError(
                code = "AUTH_INVALID_CREDENTIALS",
                message =
                    IdkError.Message(
                        i18nKey = "auth.error.credentials.invalid",
                        defaultMessage = "Invalid username or password",
                ),
                category = ErrorCategory.UNAUTHORIZED,
                meta =
                    mapOf(
                        "clientAction" to "UNWRAP_AND_RETRY",
                        "wrappedPayloadRef" to "wrapped-payload-123",
                    ),
            )

        val wire = BinaryError.fromIdkError(original)
        val roundTripped = wire.toIdkError()

        assertEquals("AUTH_INVALID_CREDENTIALS", roundTripped.code)
        assertEquals(ErrorCategory.UNAUTHORIZED, roundTripped.category)
        assertEquals("Invalid username or password", roundTripped.message.defaultMessage)
        assertEquals("UNWRAP_AND_RETRY", roundTripped.meta["clientAction"])
        assertEquals("wrapped-payload-123", roundTripped.meta["wrappedPayloadRef"])
    }

    @Test
    fun typedRateLimitedCodePreservesRateLimitedCategory() {
        val original =
            IdkError(
                code = "AUTH_RATE_LIMITED",
                message =
                    IdkError.Message(
                        i18nKey = "auth.error.rate-limited",
                        defaultMessage = "Too many attempts",
                    ),
                category = ErrorCategory.RATE_LIMITED,
            )

        val roundTripped = BinaryError.fromIdkError(original).toIdkError()

        assertEquals("AUTH_RATE_LIMITED", roundTripped.code)
        assertEquals(ErrorCategory.RATE_LIMITED, roundTripped.category)
    }

    @Test
    fun canonicalCodesStillMapToTheirDedicatedFactories() {
        // Codes in the canonical when-table (UNAUTHORIZED, FORBIDDEN, NOT_FOUND, etc.)
        // must continue routing through their typed IdkError factories rather than
        // the new category-preserving generic branch — otherwise any caller that
        // did `when (err) { is IdkError.UNAUTHORIZED_ERROR -> … }` would stop matching.
        val wire = BinaryError(code = "UNAUTHORIZED", message = "nope", category = "UNAUTHORIZED")
        val roundTripped = wire.toIdkError()

        assertEquals("UNAUTHORIZED", roundTripped.code)
        assertEquals(ErrorCategory.UNAUTHORIZED, roundTripped.category)
    }

    @Test
    fun serviceUnavailablePreservesRetrySemantics() {
        val original =
            IdkError.SERVICE_UNAVAILABLE_ERROR(
                message = "Service is temporarily overloaded; slow down and retry later",
                retryAfter = 3.seconds,
            )

        val roundTripped = BinaryError.fromIdkError(original).toIdkError()

        assertEquals("SERVICE_UNAVAILABLE", roundTripped.code)
        assertEquals(ErrorCategory.UNAVAILABLE, roundTripped.category)
        assertEquals(Retryability.TRANSIENT, roundTripped.retryability)
        assertEquals(3.seconds, roundTripped.retryAfter)
    }

    @Test
    fun quotaExceededPreservesRetrySemantics() {
        val original =
            IdkError.QUOTA_EXCEEDED_ERROR(
                message = "gRPC command receiver is temporarily overloaded; slow down and retry later",
                retryAfter = 4.seconds,
            )

        val roundTripped = BinaryError.fromIdkError(original).toIdkError()

        assertEquals("QUOTA_EXCEEDED_ERROR", roundTripped.code)
        assertEquals(ErrorCategory.RATE_LIMITED, roundTripped.category)
        assertEquals(Retryability.TRANSIENT, roundTripped.retryability)
        assertEquals(4.seconds, roundTripped.retryAfter)
    }

    @Test
    fun legacyPayloadWithoutCategoryDefaultsToInternal() {
        // Pre-fix wire payloads don't carry `category`. Reconstructed IdkError
        // falls back to INTERNAL — matching the prior UNKNOWN_ERROR behaviour for
        // transport status mapping purposes.
        val wire = BinaryError(code = "CUSTOM_DOMAIN_ERROR", message = "something", category = null)
        val roundTripped = wire.toIdkError()

        assertEquals("CUSTOM_DOMAIN_ERROR", roundTripped.code)
        assertEquals(ErrorCategory.INTERNAL, roundTripped.category)
    }

    @Test
    fun unknownCategoryStringFallsBackToInternal() {
        // Future category values from newer senders must not crash older receivers.
        val wire = BinaryError(code = "FOO_BAR", message = "x", category = "NOT_A_REAL_CATEGORY")
        val roundTripped = wire.toIdkError()

        assertEquals("FOO_BAR", roundTripped.code)
        assertEquals(ErrorCategory.INTERNAL, roundTripped.category)
    }

    @Test
    fun invalidStateKeepsAnExplicitUnprocessableEntityCategory() {
        // VDX-142: the workflow-definition store raises INVALID_STATE as 422. The canonical
        // `INVALID_STATE` branch used to force CONFLICT, so the far side of the binary
        // transport rendered 409 and dropped the meta the client needs.
        val original =
            IdkError(
                code = "INVALID_STATE",
                message =
                    IdkError.Message(
                        i18nKey = "workflow.definition.error.invalid_state",
                        defaultMessage = "Invalid state for workflow definition 'onboarding' v2",
                    ),
                category = ErrorCategory.UNPROCESSABLE_ENTITY,
                meta = mapOf("definitionKey" to "onboarding", "version" to 2),
            )

        val roundTripped = BinaryError.fromIdkError(original).toIdkError()

        assertEquals("INVALID_STATE", roundTripped.code)
        assertEquals(ErrorCategory.UNPROCESSABLE_ENTITY, roundTripped.category)
        assertEquals("onboarding", roundTripped.meta["definitionKey"])
        assertEquals("2", roundTripped.meta["version"], "meta crosses the wire as strings")
    }

    @Test
    fun invalidStateWithoutAnExplicitCategoryStaysConflict() {
        // Legacy senders emit no category; the historical 409 must not move.
        val wire = BinaryError(code = "INVALID_STATE", message = "stale", category = null)
        val roundTripped = wire.toIdkError()

        assertEquals("INVALID_STATE", roundTripped.code)
        assertEquals(ErrorCategory.CONFLICT, roundTripped.category)
    }

    @Test
    fun unprocessableEntityCategoryMapsTo422() {
        // Was absent from the table, so every 422 crossing the transport lost its status.
        assertEquals(422, BinaryError.categoryToHttpStatus("UNPROCESSABLE_ENTITY"))
        assertEquals(409, BinaryError.categoryToHttpStatus("CONFLICT"))
    }

    @Test
    fun canonicalStepUpErrorsRoundTripWwwAuthenticateAndAssuranceMeta() {
        val stepUpMeta =
            mapOf<String, Any>(
                "WWW-Authenticate" to
                    "Bearer error=\"insufficient_user_authentication\", acr_values=\"urn:sphereon:assurance:high\", max_age=300",
                "step_up" to true,
                "acr_values" to "urn:sphereon:assurance:high",
                "max_age" to 300L,
                "required_identity_assurance" to "HIGH",
                "idv_purpose" to "entitlement-admin",
            )

        val canonicalErrors =
            listOf(
                IdkError.UNAUTHORIZED_ERROR(message = "Step-up authentication required").withMeta(stepUpMeta),
                IdkError.FORBIDDEN_ERROR(message = "Identity assurance required").withMeta(stepUpMeta),
                IdkError.INVALID_STATE(message = "Assurance state conflict").withMeta(stepUpMeta),
            )

        for (original in canonicalErrors) {
            val roundTripped = BinaryError.fromIdkError(original).toIdkError()
            assertEquals(original.code, roundTripped.code)
            assertEquals(original.category, roundTripped.category)
            assertEquals(stepUpMeta["WWW-Authenticate"], roundTripped.meta["WWW-Authenticate"])
            assertEquals(true, roundTripped.meta["step_up"])
            assertEquals("urn:sphereon:assurance:high", roundTripped.meta["acr_values"])
            assertEquals(300L, roundTripped.meta["max_age"])
            assertEquals("HIGH", roundTripped.meta["required_identity_assurance"])
            assertEquals("entitlement-admin", roundTripped.meta["idv_purpose"])
        }
    }

    @Test
    fun wireMetaRejectsNegativeMaxAgeAsTypedLongWhileAllowingZero() {
        val zeroWire = BinaryError(
            code = "UNAUTHORIZED",
            message = "Re-authenticate immediately",
            category = "UNAUTHORIZED",
            details = mapOf("max_age" to "0"),
        )
        assertEquals(0L, zeroWire.toIdkError().meta["max_age"])

        val negativeWire = BinaryError(
            code = "UNAUTHORIZED",
            message = "Malformed max_age",
            category = "UNAUTHORIZED",
            details = mapOf("max_age" to "-5"),
        )
        assertEquals("-5", negativeWire.toIdkError().meta["max_age"])
    }
}
