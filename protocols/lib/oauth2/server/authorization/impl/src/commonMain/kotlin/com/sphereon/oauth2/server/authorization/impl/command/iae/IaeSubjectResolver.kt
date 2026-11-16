/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.oauth2.server.authorization.impl.command.iae

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprintUri
import com.sphereon.di.session.SessionScope
import com.sphereon.oauth2.server.authorization.model.IaeSession
import com.sphereon.openid.oid4vp.verifier.iae.IaeVerifiedCredential
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.OptionalBinding
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The End-User an Interactive Authorization presentation identifies.
 *
 * @property subject The End-User identifier as the credential states it. It is only unique per [issuer]; the
 *   authorization code subject is derived from both.
 * @property issuer The authenticated issuer of the credential the subject was taken from.
 * @property credentialType The type of that credential (SD-JWT VC `vct`, mdoc docType or VCDM `type`).
 */
data class IaeSubject(
    val subject: String,
    val issuer: String,
    val credentialType: String?,
)

/**
 * Derives the End-User from the verified presentations of an Interactive Authorization.
 *
 * OID4VCI 1.1 lets the Authorization Server request a presentation "as a means to authenticate or identify
 * the End-User" and leaves how the presentation identifies them to the Authorization Server, so the answer
 * depends on the credentials received. A resolver sees each whole verified presentation
 * ([IaeVerifiedCredential.verifiedPresentation]), not only the claims the query asked for. It returns null when
 * the presentations identify no End-User, and the Authorization Server then issues no code.
 */
fun interface IaeSubjectResolver {
    suspend fun resolve(
        session: IaeSession,
        presentations: List<IaeVerifiedCredential>,
    ): IdkResult<IaeSubject?, IdkError>
}

/** Lets a deployment bind its own [IaeSubjectResolver]; without one, [CredentialIaeSubjectResolver] applies. */
@ContributesTo(SessionScope::class)
interface IaeSubjectResolverOptionalProvider {
    @OptionalBinding
    val optionalIaeSubjectResolver: IaeSubjectResolver?
        get() = null
}

/**
 * The default subject per credential format:
 * - SD-JWT VC: the credential's `sub`; without one, the RFC 7638 thumbprint URI of the holder key in `cnf.jwk`.
 * - W3C VCDM: the holder DID the presentation proof authenticated, which the verifier checked the credential
 *   is bound to ([com.sphereon.openid.oid4vp.verifier.VerifiedPresentation.holder]).
 * - mdoc: none, since an mdoc carries no subject identifier. A deployment that admits mdocs for Interactive
 *   Authorization binds its own resolver.
 *
 * Only verified values count: an issuer-signed claim or a holder the presentation proof authenticated. A credential without an authenticated issuer identifies no one, and every presentation
 * that identifies someone must name the same issuer and subject; otherwise none is returned.
 */
object CredentialIaeSubjectResolver : IaeSubjectResolver {
    override suspend fun resolve(
        session: IaeSession,
        presentations: List<IaeVerifiedCredential>,
    ): IdkResult<IaeSubject?, IdkError> {
        val subjects = presentations.mapNotNull(::subjectOf)
        if (subjects.isEmpty() || subjects.map { it.issuer to it.subject }.distinct().size != 1) return Ok(null)
        return Ok(subjects.first())
    }

    internal fun subjectOf(matched: IaeVerifiedCredential): IaeSubject? {
        val verified = matched.verifiedPresentation
        val issuer = matched.issuer?.takeIf(String::isNotBlank) ?: return null
        val subject =
            when {
                matched.credentialFormat == SD_JWT_VC ->
                    verified.credential.string("sub") ?: holderKeyThumbprint(verified.credential)
                matched.credentialFormat == MSO_MDOC -> null
                else -> verified.holder
            } ?: return null
        return IaeSubject(subject = subject, issuer = issuer, credentialType = matched.credentialType)
    }

    private fun holderKeyThumbprint(credential: JsonObject): String? {
        val jwk = (credential["cnf"] as? JsonObject)?.get("jwk") as? JsonObject ?: return null
        return runCatching { generateJwkThumbprintUri(Jwk.fromJsonObject(jwk)) }.getOrNull()
    }

    private fun JsonObject.string(name: String): String? = this[name].stringValue()

    private const val SD_JWT_VC = "dc+sd-jwt"
    private const val MSO_MDOC = "mso_mdoc"

    private fun JsonElement?.stringValue(): String? = (this as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf(String::isNotBlank)
}
