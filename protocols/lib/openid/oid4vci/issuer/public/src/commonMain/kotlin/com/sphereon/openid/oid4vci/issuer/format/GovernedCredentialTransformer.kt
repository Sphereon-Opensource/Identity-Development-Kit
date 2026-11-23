package com.sphereon.openid.oid4vci.issuer.format

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

/**
 * Server-derived facts a [PreparedGovernedCredentialTransformer] may read while rewriting the unsigned credential.
 *
 * @property tenantId tenant the credential is issued for, when known.
 * @property issuer the issuer identifier the credential will carry.
 * @property credentialId semantic credential identifier of the issuance, when one was contributed.
 * @property issuedAt the instant the issuer uses for the credential and its proof.
 * @property holderDid the DID proven by the holder's credential-request proof; null when the request proves no DID
 *   (and for a deferred re-execution that stored none). It is never taken from the access token or request claims.
 */
data class GovernedCredentialTransformContext(
    val tenantId: String?,
    val issuer: String,
    val credentialId: String?,
    val issuedAt: Instant,
    val holderDid: String?,
)

/**
 * Rewrites the complete unsigned credential of a governed design just before it is validated again and signed.
 *
 * A transformer may change content (for example the credential subject or additional properties). It must not set
 * issuer authority, identifiers, dates, status or proofs: the issuer refuses a result whose `issuer`, `id`, validity
 * dates (`validFrom`, `validUntil`, `issuanceDate`, `expirationDate`) differ from the input, or that adds
 * `credentialStatus` or `proof`. The transformed document must still be a valid credential of the configured profile.
 *
 * A refusal with the category [com.sphereon.core.api.error.ErrorCategory.VALIDATION] or
 * [com.sphereon.core.api.error.ErrorCategory.UNPROCESSABLE_ENTITY] says the offer's data can never produce the document.
 * The issuer then ends the offer: its issuance session fails, so whoever follows the offer's status learns of the refusal at
 * once. Any other category leaves the offer open for another credential request.
 */
interface PreparedGovernedCredentialTransformer {
    suspend fun transform(unsigned: JsonObject, context: GovernedCredentialTransformContext): IdkResult<JsonObject, IdkError>
}

/**
 * Optional role-specific factory, resolved per governed design version; raw issuance never requires it.
 *
 * The transformer operates on the unsigned VCDM document, independent of how it is secured, so it applies to the VCDM
 * format handlers: `ldp_vc` (VCDM 1.1) and `vc` (VCDM 2.0), both Data Integrity; `vc+jwt` (VCDM 2.0, W3C VC-JOSE-COSE
 * section 3.1.1, the document is the JWS payload); and `jwt_vc_json` and `jwt_vc_json-ld` (VCDM 1.1, the document inside the
 * `vc` claim); and `vc+sd-jwt` (VCDM 2.0, W3C VC-JOSE-COSE section 3.2.1, the document is the claims set of an SD-JWT).
 * and `vc+cose` (VCDM 2.0, W3C VC-JOSE-COSE section 3.3, the document is the COSE_Sign1 payload). The JWT registered claims are derived by the issuer after
 * the transform and are never taken from it. Handlers that do not secure a VCDM document (`dc+sd-jwt`, which is IETF SD-JWT VC and not VCDM, and `mso_mdoc`)
 * refuse a transformer with an invalid-configuration error before signing instead of ignoring it, so a factory that must
 * not apply to a format should return `Ok(null)` for the `format` it is given.
 *
 * - `Ok(null)`: this governed source does not opt in (or not for this format); issuance is unchanged.
 * - `Ok(transformer)`: the transformer is applied to every credential issued from this design version.
 * - `Err`: the source opted in but cannot be used; issuance fails closed.
 */
fun interface GovernedCredentialTransformerFactory {
    suspend fun prepare(sourceJson: String, sourceSha256: String, format: String): IdkResult<PreparedGovernedCredentialTransformer?, IdkError>
}
