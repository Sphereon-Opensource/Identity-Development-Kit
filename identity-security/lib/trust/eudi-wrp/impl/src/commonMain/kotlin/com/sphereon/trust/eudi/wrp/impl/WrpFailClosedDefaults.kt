/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpEvaluationStatus
import com.sphereon.trust.eudi.wrp.WrpSignerTrustEvaluator
import com.sphereon.trust.eudi.wrp.WrpSignerTrustResult
import com.sphereon.trust.eudi.wrp.WrpStatusListReference
import com.sphereon.trust.eudi.wrp.WrpStatusResolver
import com.sphereon.trust.eudi.wrp.WrpStatusResult
import com.sphereon.trust.eudi.wrp.WrpVerificationContext
import com.sphereon.trust.eudi.wrp.registry.WrpRegistryKeyResolver
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonObject

/**
 * Default signer trust evaluator: reports [WrpEvaluationStatus.NOT_EVALUATED], so a registration certificate is never
 * accepted without a trust-domain backed evaluator. Replace with `@ContributesBinding(replaces = [...])`.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpSignerTrustEvaluator>())
class NotEvaluatedWrpSignerTrustEvaluator : WrpSignerTrustEvaluator {
    override suspend fun evaluate(
        chain: List<Certificate>,
        context: WrpVerificationContext,
    ): WrpSignerTrustResult = WrpSignerTrustResult(WrpEvaluationStatus.NOT_EVALUATED, "No registration certificate trust evaluator is configured")
}

/** Default status resolver: reports [WrpEvaluationStatus.NOT_EVALUATED] (fail closed). */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpStatusResolver>())
class NotEvaluatedWrpStatusResolver : WrpStatusResolver {
    override suspend fun resolve(
        status: WrpStatusListReference,
        context: WrpVerificationContext,
    ): WrpStatusResult = WrpStatusResult(WrpEvaluationStatus.NOT_EVALUATED, detail = "No registration certificate status resolver is configured")
}

/** Default registry key resolver: refuses, so no registry response is accepted without configured keys. */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpRegistryKeyResolver>())
class FailClosedWrpRegistryKeyResolver : WrpRegistryKeyResolver {
    override suspend fun resolveKeys(
        registryUri: String,
        protectedHeader: JsonObject,
        jkuUrl: String?,
    ): IdkResult<List<Jwk>, IdkError> =
        Err(
            IdkError.fromString(
                code = "wrp_registry_keys_unavailable",
                message = "No registrar signing keys are configured for $registryUri",
                category = ErrorCategory.PRECONDITION_FAILED,
            ),
        )
}
