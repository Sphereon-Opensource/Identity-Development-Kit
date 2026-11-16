/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vp.verifier.hook

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vp.verifier.VerifiedPresentation

/** One credential of a presentation that passed every verification check. */
data class AcceptedCredential(
    val credentialQueryId: String,
    val credentialFormat: String,
    val credentialType: String? = null,
    /** The issuer as the verifier authenticated it. */
    val issuer: String? = null,
    val verifiedPresentation: VerifiedPresentation,
)

/** A verified presentation, before the verifier records it as accepted. */
data class PresentationAcceptanceRequest(
    val tenantId: String,
    val verifierClientId: String,
    /** The verifier instance the request was created for, when the request names one. */
    val verifierId: String? = null,
    val authorizationSessionId: String?,
    val queryId: String?,
    val credentials: List<AcceptedCredential>,
)

/** The gate's decision. A refusal names a stable code and a message without claim values. */
sealed interface PresentationAcceptance {
    data object Accept : PresentationAcceptance

    data class Refuse(val code: String, val message: String) : PresentationAcceptance
}

/**
 * Decides, after every verification check passed, whether the verifier accepts a presentation. Unlike a
 * post-presentation hook, a refusal fails the presentation: the session does not become verified and the Wallet gets
 * an error. A gate consumes a business effect atomically with its decision, such as redeeming a gift card exactly
 * once, so a refused presentation has consumed nothing and an accepted one has consumed exactly once.
 *
 * Without a gate every verified presentation is accepted, as before.
 */
fun interface PresentationAcceptanceGate {
    suspend fun decide(request: PresentationAcceptanceRequest): IdkResult<PresentationAcceptance, IdkError>
}
