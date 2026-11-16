/* Copyright 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.jose.tryGenerateJwkThumbprint
import com.sphereon.crypto.resolution.managed.ManagedOptsKeyInfo
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vp.common.ResponseMode
import com.sphereon.openid.oid4vp.common.clientMetadata
import com.sphereon.openid.oid4vp.verifier.ParseAuthorizationResponseArgs
import com.sphereon.openid.oid4vp.verifier.ParseAuthorizationResponseCommand
import com.sphereon.openid.oid4vp.verifier.TrustedAuthenticationPurpose
import com.sphereon.openid.oid4vp.verifier.ValidateAuthorizationResponseArgs
import com.sphereon.openid.oid4vp.verifier.ValidateAuthorizationResponseCommand
import com.sphereon.openid.oid4vp.verifier.config.MutableOid4vpVerifierInstanceIdProvider
import com.sphereon.openid.oid4vp.verifier.config.ResponseEncryptionKeyConfig
import com.sphereon.openid.oid4vp.verifier.iae.IaeVerifiedCredential
import com.sphereon.openid.oid4vp.verifier.iae.InteractiveAuthorizationRequesterAdmission
import com.sphereon.openid.oid4vp.verifier.iae.VerifiedIaePresentation
import com.sphereon.openid.oid4vp.verifier.iae.VerifyIaePresentationArgs
import com.sphereon.openid.oid4vp.verifier.iae.VerifyIaePresentationCommand
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.spi.VerifierTrustedAuthenticationRequest
import com.sphereon.openid.oid4vp.verifier.spi.VerifierTrustedAuthenticationResolver
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Verifies an OID4VCI 1.1 Interactive Authorization presentation for the authorization server's requester workload.
 *
 * It prepares the response exactly as the verifier's `direct_post` endpoint does: the pinned session, the verifier
 * instance's response-decryption key and its thumbprint for `ia_post.jwt`, and the trust-domain holder and
 * credential-issuer authentication of the verifier instance. Validation then checks the request, nonce, DCQL query,
 * status, trust and the challenge-endpoint binding of every format. Every credential query must require cryptographic
 * holder binding, because the authorization server derives the End-User from the holder-bound presentation.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<VerifyIaePresentationCommand>())
@ContributesBinding(SessionScope::class, binding = binding<VerifyIaePresentationCommand?>())
class VerifyIaePresentationCommandImpl(
    execution: SessionExecution,
    private val requesterAdmission: InteractiveAuthorizationRequesterAdmission,
    private val sessions: AuthorizationSessionStore,
    private val parseResponse: ParseAuthorizationResponseCommand,
    private val validateResponse: ValidateAuthorizationResponseCommand,
    private val responseEncryptionKeyConfig: ResponseEncryptionKeyConfig,
    private val verifierInstance: MutableOid4vpVerifierInstanceIdProvider,
    private val trustedAuthenticationResolver: Provider<VerifierTrustedAuthenticationResolver>? = null,
) : TypedServiceCommandAdapter<VerifyIaePresentationArgs, VerifiedIaePresentation, IdkError>(
    VerifyIaePresentationCommand.COMMAND_ID, execution, typeToken(), typeToken(),
), VerifyIaePresentationCommand {
    override val commandId: String get() = VerifyIaePresentationCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is VerifyIaePresentationArgs

    override suspend fun doExecute(
        args: VerifyIaePresentationArgs,
        applyDuring: (VerifyIaePresentationArgs) -> VerifyIaePresentationArgs,
    ): IdkResult<VerifiedIaePresentation, IdkError> {
        val input = applyDuring(args)
        requesterAdmission.violation()?.let { return Err(it) }
        val session =
            sessions.getByCorrelationId(input.verifierSessionId).getOrElse { return Err(it) }
                ?: return Err(IdkError.NOT_FOUND_ERROR(message = "IA verifier session not found"))
        val request = session.authorizationRequest
        val encrypted = request.responseMode == ResponseMode.IAE_POST_JWT.value
        if ((request.responseMode != ResponseMode.IAE_POST.value && !encrypted) || session.iaeChallengeEndpoint.isNullOrBlank() ||
            request.nonce.isNullOrBlank() || request.nonce != input.nonce
        ) return Err(IdkError.INVALID_STATE(message = "The verifier session is not this Interactive Authorization challenge"))
        input.response["error"]?.let { error ->
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Wallet declined the presentation: ${(error as? JsonPrimitive)?.contentOrNull ?: "error"}"))
        }

        val previous = verifierInstance.currentInstanceId()
        if (previous != null && previous != session.instanceId) {
            return Err(IdkError.INVALID_STATE(message = "IA verifier session does not match the routed verifier instance"))
        }
        verifierInstance.setCurrentInstanceId(session.instanceId)
        return try {
            verify(input, session, encrypted)
        } finally {
            if (previous == null) verifierInstance.clearCurrentInstanceId() else verifierInstance.setCurrentInstanceId(previous)
        }
    }

    private suspend fun verify(
        input: VerifyIaePresentationArgs,
        session: AuthorizationSession,
        encrypted: Boolean,
    ): IdkResult<VerifiedIaePresentation, IdkError> {
        val request = session.authorizationRequest
        // ia_post.jwt decrypts under the key the server holds for the verifier instance, as direct_post.jwt does; the
        // session names the instance, never a key.
        val decryptionKey =
            if (encrypted) {
                val keyName = responseEncryptionKeyConfig.resolveEncryptionKeyName(session.instanceId)
                    ?: return Err(IdkError.UNKNOWN_ERROR(message = ResponseEncryptionKeyConfig.RESPONSE_ENCRYPTION_KEY_UNAVAILABLE))
                ManagedOptsKeyInfo(identifier = KeyInfo<Nothing>(alias = keyName, keyVisibility = KeyVisibility.PRIVATE))
            } else {
                null
            }
        // The mdoc handover of ia_post.jwt carries the thumbprint of the encryption key published in client_metadata.
        val encryptionThumbprint =
            if (encrypted) {
                val keys = request.clientMetadata?.jwks?.keys?.toList().orEmpty()
                (keys.firstOrNull { it.kid == session.correlationId } ?: keys.firstOrNull())
                    ?.let { tryGenerateJwkThumbprint(it).getOrNull()?.decodeFrom(Encoding.BASE64URL) }
                    ?: return Err(IdkError.INVALID_STATE(message = "The encrypted IA request publishes no encryption key"))
            } else {
                null
            }

        val trustRequest =
            VerifierTrustedAuthenticationRequest(
                tenantId = execution.tenantId,
                verifierInstanceId = session.instanceId,
                verifierId = session.verifierId,
                dcqlQueryId = session.dcqlQueryId,
                templateId = session.templateId,
                originalRequest = request,
                dcqlQuery = session.dcqlQuery,
            )
        val resolver = trustedAuthenticationResolver?.invoke()
        val holder =
            if (requiresHolderAuthentication(session)) {
                resolver?.resolveTrustedAuthentications(trustRequest)?.getOrElse { return Err(it) }.orEmpty()
            } else {
                emptyList()
            }
        if (holder.any { it.purpose != TrustedAuthenticationPurpose.HOLDER }) {
            return Err(IdkError.fromString("holder authentication resolver returned credential-issuer material", code = "TRUST_AUTHENTICATION_PURPOSE_MISMATCH"))
        }
        val issuer = resolver?.resolveTrustedCredentialIssuerAuthentications(trustRequest)?.getOrElse { return Err(it) }.orEmpty()
        if (issuer.any { it.purpose != TrustedAuthenticationPurpose.CREDENTIAL_ISSUER }) {
            return Err(IdkError.fromString("credential issuer authentication resolver returned holder material", code = "TRUST_AUTHENTICATION_PURPOSE_MISMATCH"))
        }

        val responseParams =
            input.response.entries.mapNotNull { (key, value) ->
                val text = (value as? JsonPrimitive)?.let { if (it.isString) it.content else it.contentOrNull } ?: value.toString()
                key to text
            }.toMap()
        val parsed =
            parseResponse.execute(
                ParseAuthorizationResponseArgs(responseParams = responseParams, originalRequest = request, jarmDecryptionKey = decryptionKey),
            ).getOrElse { return Err(it) }
        // As for direct_post, the session records the received response before it is validated: a claimed session
        // only becomes verified over a stored response, and the stored response cannot be replaced afterwards.
        sessions.storeResponse(session.correlationId, parsed).getOrElse { return Err(it) }
        val validation =
            validateResponse.execute(
                ValidateAuthorizationResponseArgs(
                    parsedResponse = parsed,
                    originalRequest = request,
                    // The challenge pinned this session; an Interactive Authorization request carries no state to correlate by.
                    sessionCorrelationId = session.correlationId,
                    dcqlQuery = session.dcqlQuery,
                    expectedNonce = input.nonce,
                    verifierEncryptionJwkThumbprint = encryptionThumbprint,
                    verifierId = session.verifierId,
                    dcqlQueryId = session.dcqlQueryId,
                    templateId = session.templateId,
                    trustedAuthentications = holder + issuer,
                    credentialIssuerAuthenticationLookup = resolver?.credentialIssuerAuthenticationLookup(trustRequest),
                ),
            ).getOrElse { return Err(it) }
        if (!validation.valid || validation.matchedCredentials.isEmpty()) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "The presentation did not verify: ${validation.errors.joinToString()}"))
        }
        // The End-User is derived from the presentation, so every credential it rests on must be holder-bound.
        val unbound =
            validation.matchedCredentials.map { it.credentialQueryId }.distinct()
                .filter { id -> session.dcqlQuery.credentials.firstOrNull { it.id == id }?.require_cryptographic_holder_binding != true }
        if (unbound.isNotEmpty()) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Credential queries ${unbound.joinToString()} do not require holder binding"))
        }
        val credentials =
            validation.matchedCredentials.map { matched ->
                IaeVerifiedCredential(
                    credentialQueryId = matched.credentialQueryId,
                    credentialFormat = matched.credentialFormat.value,
                    credentialType = matched.credentialType,
                    issuer = matched.issuer?.issuer,
                    verifiedPresentation =
                        matched.verifiedPresentation
                            ?: return Err(IdkError.INVALID_STATE(message = "The verifier reported a credential without its verified presentation")),
                    issuerSignedCredential =
                        issuerSignedSdJwt(matched.credentialFormat, matched.presentationFormat == null, matched.presentation),
                )
            }
        return Ok(VerifiedIaePresentation(credentials))
    }

    /** As for direct_post: holder trust material is needed only for compact JWS presentations bound to a holder. */
    private fun requiresHolderAuthentication(session: AuthorizationSession): Boolean {
        val credentials = session.dcqlQuery.credentials.takeIf { it.isNotEmpty() } ?: return true
        return credentials.any { credential ->
            if (!credential.require_cryptographic_holder_binding) return@any false
            val format = CredentialFormat.fromValue(credential.format) ?: return@any true
            format.usesTrustedHolderAuthentication
        }
    }
}

/**
 * The issuer-signed JWT of a directly presented SD-JWT credential: the part before the first `~`, which carries the
 * disclosure digests but no disclosure and no key binding.
 */
internal fun issuerSignedSdJwt(format: CredentialFormat, direct: Boolean, presentation: String): String? {
    if (!direct || (format != CredentialFormat.SD_JWT_VC && format != CredentialFormat.W3C_VC_SD_JWT)) return null
    val issuerSigned = presentation.substringBefore('~', missingDelimiterValue = "")
    return issuerSigned.takeIf { it.split('.').let { parts -> parts.size == 3 && parts.all(String::isNotEmpty) } }
}
