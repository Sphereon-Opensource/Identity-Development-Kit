/* © 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vci.issuer.impl.bridge

import com.sphereon.oauth2.server.authorization.command.IAE_GRANT_ID
import com.sphereon.oauth2.server.authorization.command.IAE_VERIFIED_CREDENTIAL_DIGEST
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/** An Interactive Authorization grant id is the challenge's session id: opaque, URL-safe, bounded. */
private val IAE_GRANT_ID_FORMAT = Regex("[A-Za-z0-9_-]{16,128}")

/** An unpadded base64url SHA-256 digest. */
private val SHA256_BASE64URL = Regex("[A-Za-z0-9_-]{43}")

/**
 * The Interactive Authorization grant facts of an introspected token: the grant id and the digest of the credential
 * the End-User presented. The authorization server returns them only to the Credential Issuer it admits, as stored
 * token metadata. Each bridge reads them the same way, whether the authorization server runs in-process or remotely;
 * a malformed value counts as absent.
 */
data class IaeTokenGrantFacts(
    val grantId: String?,
    val credentialDigest: String?,
) {
    companion object {
        fun from(claims: Map<String, JsonElement>): IaeTokenGrantFacts =
            IaeTokenGrantFacts(
                grantId = claims.string(IAE_GRANT_ID)?.takeIf(IAE_GRANT_ID_FORMAT::matches),
                credentialDigest = claims.string(IAE_VERIFIED_CREDENTIAL_DIGEST)?.takeIf(SHA256_BASE64URL::matches),
            )

        private fun Map<String, JsonElement>.string(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
    }
}
