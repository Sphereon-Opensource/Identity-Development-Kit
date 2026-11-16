package com.sphereon.oauth2.common.model

/**
 * The client and subject an authorization server names in an access token minted for the OpenID4VCI pre-authorized code
 * grant (OID4VCI 1.0 section 6.1).
 *
 * RFC 9068 section 2.2 makes `sub` and `client_id` REQUIRED in every JWT access token, while OID4VCI lets a wallet redeem a
 * pre-authorized code anonymously, without identifying or authenticating itself. Such a token names the anonymous client
 * with [CLIENT_ID], and, when the offer binds no subject, names the issuance as its subject with [SUBJECT_PREFIX].
 */
object PreAuthorizedAnonymousAccess {
    /**
     * `client_id` of a pre-authorized access token obtained through anonymous access to the token endpoint. A credential
     * issuer treats it as "no client": the proof of possession of such a token carries no `iss` (OID4VCI 1.0 appendix F.1).
     */
    const val CLIENT_ID = "anonymous-pre-authorized-client"

    /** Prefix of the `sub` of a pre-authorized access token whose offer binds no subject: `pre-authorized:<issuance session>`. */
    const val SUBJECT_PREFIX = "pre-authorized:"

    /**
     * Internal token claim holding the `client_id` an anonymous pre-authorized token request carried without
     * authenticating it (OID4VCI 1.0 section 6.1). It is never the token's `client_id` and never identifies anyone: a
     * credential issuer only compares it with the `iss` of a proof of possession (appendix F.1), so a wallet that names
     * the identifier it sent keeps working. Like every `oid4vci.internal.` claim it stays out of the access-token JWT and
     * reaches the issuer through token introspection.
     */
    const val CLAIMED_CLIENT_ID_CLAIM = "oid4vci.internal.claimed_client_id"

    /**
     * True for the reserved [CLIENT_ID]. RFC 9068 section 5: the authorization server keeps clients from registering a
     * `client_id` that would let them impersonate another party, so no registration, import or configuration may claim it.
     */
    fun isReservedClientId(clientId: String?): Boolean = clientId?.trim() == CLIENT_ID

    /** True when [clientId] names a client the authorization server identified, not the anonymous pre-authorized client. */
    fun isIdentifiedClient(clientId: String?): Boolean = !clientId.isNullOrBlank() && clientId != CLIENT_ID
}
