/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.openid.oid4vp.verifier.iae

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.openid.oid4vp.verifier.VerifiedPresentation
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

/**
 * The wallet's answer to an Interactive Authorization presentation request, for the verifier session the request created.
 *
 * Only the authorization server's in-process requester workload runs this command, after it found the auth_session; the
 * verifier session is the one the challenge pinned and [nonce] the nonce it associated with that auth_session.
 */
@Serializable
data class VerifyIaePresentationArgs(
    val verifierSessionId: String,
    val nonce: String,
    /** The `openid4vp_response` object: `vp_token`, or `response` (an encrypted `ia_post.jwt` response). */
    val response: JsonObject,
)

/** One verified credential of an Interactive Authorization presentation. */
@Serializable
data class IaeVerifiedCredential(
    val credentialQueryId: String,
    val credentialFormat: String,
    val credentialType: String? = null,
    /** The credential's issuer as the verifier authenticated it. */
    val issuer: String? = null,
    val verifiedPresentation: VerifiedPresentation,
    /**
     * The issuer-signed part of a credential whose holder chooses what it discloses: the issuer-signed JWT of an SD-JWT
     * credential, without disclosures and key binding. Unlike [verifiedPresentation], which holds the disclosed claims,
     * it is the same for every presentation of one credential. Null for credentials that are presented whole.
     */
    val issuerSignedCredential: String? = null,
)

/** The verified credentials of a valid Interactive Authorization presentation. */
@Serializable
data class VerifiedIaePresentation(
    val credentials: List<IaeVerifiedCredential>,
)

/**
 * Verifies an Interactive Authorization presentation exactly as the verifier verifies a `direct_post` response: against
 * its own persisted request and DCQL query, with its trust-domain holder and credential-issuer authentication, its
 * response-decryption key for `ia_post.jwt`, and the challenge-endpoint binding of every format. Every credential query
 * must require cryptographic holder binding. An invalid presentation is an error; there is no partial result.
 */
interface VerifyIaePresentationCommand : ServiceCommand<VerifyIaePresentationArgs, VerifiedIaePresentation, IdkError> {
    override val commandId: String get() = COMMAND_ID
    companion object {
        const val COMMAND_ID = "oid4vp.iae.verify"
    }
}
