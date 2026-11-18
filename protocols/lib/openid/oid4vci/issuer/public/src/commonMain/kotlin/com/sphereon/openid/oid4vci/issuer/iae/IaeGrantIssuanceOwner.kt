/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.iae

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonElement

/**
 * What the Credential Issuer knows about one completed Interactive Authorization when the Wallet asks for its
 * credential. Every value comes from the server: the tenant and issuer from the request's routing, the configuration
 * from the token's authorization details, the grant and digest from the hosted authorization server's introspection.
 */
data class IaeGrantIssuanceRequest(
    val tenantId: String,
    val issuerInstanceId: String,
    val credentialConfigurationId: String,
    /** The completed Interactive Authorization; one grant yields at most one credential's values. */
    val grantId: String,
    /** SHA-256 of the credential the End-User presented in that Interactive Authorization. */
    val credentialDigest: String,
)

/** The claims the issuer owns for a grant. A Wallet or an earlier issuance step can never set or replace them. */
data class IaeGrantIssuance(
    val claims: Map<String, JsonElement>,
)

/**
 * Owns the claims of a credential that is issued after an Interactive Authorization, such as the amount and the
 * redemption identifier of a gift card.
 *
 * The owner keeps one durable record per tenant, issuer, configuration and grant. A repeated request for the same
 * grant returns the same claims, so a retried credential request can never mint a second redemption identifier. A
 * request for the same grant with another configuration or credential digest is refused. The owner may also limit how
 * many grants one presented credential can complete, for instance one gift card per employee badge.
 *
 * There is no default: without an owner, a configuration that requires Interactive Authorization is never issued.
 */
interface IaeGrantIssuanceOwner {
    /**
     * Whether this owner governs [credentialConfigurationId] of the issuer. A governed configuration is issued only
     * after an Interactive Authorization, with the owner's claims: the issuer refuses it for any other token, such as
     * a pre-authorized code. A configuration the owner does not govern is issued as before.
     */
    suspend fun governs(tenantId: String, issuerInstanceId: String, credentialConfigurationId: String): IdkResult<Boolean, IdkError>

    /**
     * The claims of the grant. A refusal with category [com.sphereon.core.api.error.ErrorCategory.FORBIDDEN] is final
     * for the grant, such as a credential that already completed its allowed grants: the issuer then stores the
     * offer-bound issuance session as failed.
     */
    suspend fun resolveOrCreate(request: IaeGrantIssuanceRequest): IdkResult<IaeGrantIssuance, IdkError>
}
