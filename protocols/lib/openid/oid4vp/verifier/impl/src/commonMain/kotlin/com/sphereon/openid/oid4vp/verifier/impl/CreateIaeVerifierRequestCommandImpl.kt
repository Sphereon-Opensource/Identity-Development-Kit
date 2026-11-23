/* Copyright 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.ResponseMode
import com.sphereon.openid.oid4vp.dcql.store.DcqlQueryResolver
import com.sphereon.openid.oid4vp.verifier.CreateAuthorizationRequestArgs
import com.sphereon.openid.oid4vp.verifier.CreateAuthorizationRequestCommand
import com.sphereon.openid.oid4vp.verifier.iae.CreateIaeVerifierRequestArgs
import com.sphereon.openid.oid4vp.verifier.iae.CreatedIaeVerifierRequest
import com.sphereon.openid.oid4vp.verifier.iae.CreateIaeVerifierRequestCommand
import com.sphereon.openid.oid4vp.verifier.iae.InteractiveAuthorizationRequesterAdmission
import com.sphereon.openid.oid4vp.verifier.config.MutableOid4vpVerifierInstanceIdProvider
import com.sphereon.openid.oid4vp.verifier.config.ResponseEncryptionKeyConfig
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.openid.oid4vp.verifier.federation.VerifierFederationMetadata
import com.sphereon.openid.oid4vp.verifier.requesturi.RequestObjectSigningConfig
import com.sphereon.openid.oid4vp.verifier.store.AuthorizationSessionStore
import com.sphereon.openid.oid4vp.verifier.requesturi.VerifierSignerBinding
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

@Inject @SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CreateIaeVerifierRequestCommand>())
@ContributesBinding(SessionScope::class, binding = binding<CreateIaeVerifierRequestCommand?>())
class CreateIaeVerifierRequestCommandImpl(
    execution: SessionExecution,
    private val requesterAdmission: InteractiveAuthorizationRequesterAdmission,
    private val queries: DcqlQueryResolver,
    private val createRequest: CreateAuthorizationRequestCommand,
    private val signing: RequestObjectSigningConfig,
    private val iaeSigner: IaePinnedRequestSigner,
    private val verifierInstance: MutableOid4vpVerifierInstanceIdProvider,
    private val responseEncryptionKeyConfig: ResponseEncryptionKeyConfig,
    private val kms: KeyManagerService,
) : TypedServiceCommandAdapter<CreateIaeVerifierRequestArgs, CreatedIaeVerifierRequest, IdkError>(
    CreateIaeVerifierRequestCommand.COMMAND_ID, execution, typeToken(), typeToken(),
), CreateIaeVerifierRequestCommand {
    override val commandId: String get() = CreateIaeVerifierRequestCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is CreateIaeVerifierRequestArgs

    /** The encrypted request's client_metadata for [verifierId], or null when its instance has no response-encryption key. */
    private suspend fun encryptedClientMetadata(
        verifierId: String,
        dcqlQuery: com.sphereon.openid.oid4vp.dcql.DcqlQuery,
    ): IdkResult<com.sphereon.openid.oid4vp.common.ClientMetadata?, IdkError> {
        val keyName = responseEncryptionKeyConfig.resolveEncryptionKeyName(verifierId) ?: return Ok(null)
        return iaeEncryptedClientMetadata(keyName, kms, dcqlQuery)
    }

    override suspend fun doExecute(args: CreateIaeVerifierRequestArgs, applyDuring: (CreateIaeVerifierRequestArgs) -> CreateIaeVerifierRequestArgs): IdkResult<CreatedIaeVerifierRequest, IdkError> {
        val input = applyDuring(args)
        // Only the authorization server's requester workload may ask for this request: it resolved the verifier, query
        // and challenge endpoint from the tenant's own configuration. A wallet, user or other workload is refused here
        // even if a deployed policy were to admit the command.
        requesterAdmission.violation()?.let { return Err(it) }
        if (execution.tenantId.isBlank() || input.authorizationServerInstanceId.isBlank() || input.credentialConfigurationId.isBlank() ||
            input.verifierId.isBlank() || input.queryId.isBlank() || input.operationId.isBlank() || input.nonce.length < 8)
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Incomplete IAE verifier request"))
        val challengeOrigin = iaeChallengeOrigin(input.challengeEndpoint)
            ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "IAE challenge endpoint is not an https URL with an unambiguous origin"))
        // The request is the named verifier's: its query binding, its signing key and its federation identity.
        val previous = verifierInstance.currentInstanceId()
        if (previous != null && previous != input.verifierId)
            return Err(IdkError.INVALID_STATE(message = "IAE verifier does not match the routed verifier instance"))
        verifierInstance.setCurrentInstanceId(input.verifierId)
        return try {
            createFor(input, challengeOrigin)
        } finally {
            if (previous == null) verifierInstance.clearCurrentInstanceId() else verifierInstance.setCurrentInstanceId(previous)
        }
    }

    private suspend fun createFor(input: CreateIaeVerifierRequestArgs, challengeOrigin: String): IdkResult<CreatedIaeVerifierRequest, IdkError> {
        val target = input.verifierId
        val resolved = queries.resolveForCreate(input.queryId, target).getOrElse { return Err(it) }
        val version = resolved.version ?: return Err(IdkError.INVALID_STATE(message = "IAE requires a pinned query version"))
        if (resolved.dcqlQueryId != input.queryId || version <= 0) return Err(IdkError.INVALID_STATE(message = "IAE query mismatch"))
        if (!signing.enabled) return Err(IdkError.INVALID_STATE(message = "IAE request signing is disabled"))
        val binding = signing.resolveSignerBinding(ClientIdScheme.OPENID_FEDERATION) as? VerifierSignerBinding.Federation
            ?: return Err(IdkError.INVALID_STATE(message = "IAE requires the verifier to sign as its OpenID Federation entity"))
        val fingerprintInput = buildJsonObject {
            put("tenant", execution.tenantId); put("authorizationServerInstanceId", input.authorizationServerInstanceId)
            put("credentialConfigurationId", input.credentialConfigurationId); put("queryId", input.queryId)
            put("version", version); put("verifierId", target); put("nonce", input.nonce)
            put("challengeEndpoint", input.challengeEndpoint); put("operationId", input.operationId)
        }
        val fingerprint = hash(Json.encodeToString(kotlinx.serialization.json.JsonObject.serializer(), fingerprintInput).encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url()
        val correlationKey = AuthorizationSessionStore.CLAIMED_CORRELATION_PREFIX +
            hash(input.operationId.encodeToByteArray(), DigestAlg.SHA256).encodeToBase64Url()
        // A verifier instance with a response-encryption key gets an encrypted response (ia_post.jwt): the wallet
        // encrypts to the key's public half, published as the verifier publishes it for direct_post.jwt.
        val encryption = encryptedClientMetadata(target, resolved.dcqlQuery).getOrElse { return Err(it) }
        val responseMode = if (encryption != null) ResponseMode.IAE_POST_JWT else ResponseMode.IAE_POST
        val created = createRequest.execute(CreateAuthorizationRequestArgs(
            instanceId = target, verifierId = target, dcqlQuery = resolved.dcqlQuery,
            dcqlQueryId = resolved.dcqlQueryId, dcqlQueryVersion = version,
            clientId = binding.clientId, clientIdScheme = ClientIdScheme.OPENID_FEDERATION,
            responseMode = responseMode, nonce = input.nonce, correlationId = correlationKey,clientMetadata = encryption,
            operationFingerprint = fingerprint, iaeChallengeEndpoint = input.challengeEndpoint,
            expectedOrigins = listOf(challengeOrigin),
        )).getOrElse { return Err(it) }
        val correlation = created.sessionId?.takeIf { it.isNotBlank() }
            ?: return Err(IdkError.INVALID_STATE(message = "IAE verifier session was not persisted"))
        if (correlation != correlationKey || created.request.clientId != binding.clientId ||
            created.request.responseMode != responseMode.value || created.request.nonce != input.nonce ||
            created.request.redirectUri != null || created.request.additionalParameters.containsKey("response_uri"))
            return Err(IdkError.INVALID_STATE(message = "IAE persisted request does not match the challenge"))

        // Sign without consuming request_uri retrieval state.
        val jar = iaeSigner.sign(correlation, target, resolved.dcqlQueryId, version, input.nonce, binding.entityIdentifier, input.challengeEndpoint).getOrElse { return Err(it) }
        if (jar.split('.').let { it.size != 3 || it.any(String::isBlank) })
            return Err(IdkError.INVALID_STATE(message = "IAE signer did not return a signed request"))
        return Ok(CreatedIaeVerifierRequest(target, correlation, resolved.dcqlQueryId, version,
            input.nonce, buildJsonObject { put("request", jar) }, input.challengeEndpoint))
    }
}

/**
 * The `client_metadata` of an encrypted Interactive Authorization request, or null when the verifier instance has no
 * response-encryption key. Only the public half of the KMS key leaves the KMS; under the OpenID Federation client id
 * its `kid` is the key's federation thumbprint, as for direct_post.jwt, and the advertised content encryption follows
 * what the key's provider can decrypt.
 */
internal suspend fun iaeEncryptedClientMetadata(
    keyName: String,
    kms: KeyManagerService,
    dcqlQuery: com.sphereon.openid.oid4vp.dcql.DcqlQuery,
): IdkResult<com.sphereon.openid.oid4vp.common.ClientMetadata, IdkError> {
    val unavailable = IdkError.UNKNOWN_ERROR(message = ResponseEncryptionKeyConfig.RESPONSE_ENCRYPTION_KEY_UNAVAILABLE)
    val publicKey = kms.getKeyResult(KeyInfo<Nothing>(alias = keyName, keyVisibility = KeyVisibility.PUBLIC))
    if (publicKey.isErr) return Err(unavailable)
    val info = publicKey.value.key ?: return Err(unavailable)
    val capabilities = kms.getAllCapabilities().let { if (it.isErr) null else it.value.capabilities[info.providerId] } ?: return Err(unavailable)
    val jwk = CoseJoseKeyMappingService.toJoseJwk(info.key).toPublicKey()
    return Ok(
        com.sphereon.openid.oid4vp.common.ClientMetadata(
            jwks =
                com.sphereon.crypto.core.jose.JwkSet(
                    arrayOf(
                        jwk.copy(
                            kid = VerifierFederationMetadata.kid(jwk),
                            d = null,
                            use = "enc",
                            alg = com.sphereon.crypto.core.jose.JwaAlgorithm.ECDH_ES,
                        ),
                    ),
                ),
            vpFormatsSupported = VerifierFederationMetadata.vpFormatsFor(dcqlQuery.credentials.map { it.format }),
            encryptedResponseEncValuesSupported = capabilities.contentEncryptionAlgorithms.map { it.identifier }.takeIf { it.isNotEmpty() },
        ),
    )
}

/**
 * The holder-binding audience a presentation for [format] must carry in an Interactive Authorization (OID4VCI 1.1,
 * "Interactive Authorization Binding" per Credential Format): `ia:` plus the Authorization Challenge Endpoint as the
 * `domain` (`ldp_vc`) or `aud` (`jwt_vc_json`, `jwt_vc_json-ld`), and `ia:` plus its derived Origin as the Key Binding
 * JWT `aud` (`dc+sd-jwt`). An `mso_mdoc` binds through its `OpenID4VCIIAEHandover` SessionTranscript; it gets the
 * `ia:`-prefixed endpoint, from which mdoc device authentication builds that transcript. Any other format has no
 * binding, so its presentation is refused.
 */
internal fun iaeHolderBindingAudience(format: String, challengeEndpoint: String): String? =
    com.sphereon.openid.oid4vp.common.InteractiveAuthorizationBinding.holderBindingAudience(format, challengeEndpoint)

/** Strict subset of HTTPS URLs with an unambiguous browser origin; reject unsupported forms. */
internal fun iaeChallengeOrigin(endpoint: String): String? =
    com.sphereon.openid.oid4vp.common.InteractiveAuthorizationBinding.challengeOrigin(endpoint)
