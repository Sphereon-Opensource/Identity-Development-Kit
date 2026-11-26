package com.sphereon.openid.oid4vp.verifier.model

import kotlinx.serialization.Serializable

/** Server-supplied invitation metadata persisted with a new authorization session. */
@Serializable
data class AuthorizationSessionInvitationBinding(
    val token: String,
    val postPresentationHookAllowList: List<String>?,
) {
    override fun toString(): String = "AuthorizationSessionInvitationBinding"
}
