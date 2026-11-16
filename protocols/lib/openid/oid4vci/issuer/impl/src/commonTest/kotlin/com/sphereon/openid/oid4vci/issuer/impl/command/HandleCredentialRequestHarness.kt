/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */
@file:OptIn(ExperimentalUuidApi::class)

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.ConfigService
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.conf.AppConfigService
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.conf.TenantConfigService
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.jose.jwe.CreateJweCompactArgs
import com.sphereon.crypto.jose.jwe.CreateJweJsonArgs
import com.sphereon.crypto.jose.jwe.CreateJweJsonGeneralArgs
import com.sphereon.crypto.jose.jwe.DecryptJweArgs
import com.sphereon.crypto.jose.jwe.JweCompact
import com.sphereon.crypto.jose.jwe.JweDecryptionResult
import com.sphereon.crypto.jose.jwe.JweJsonFlattened
import com.sphereon.crypto.jose.jwe.JweJsonGeneral
import com.sphereon.crypto.jose.jwe.JweService
import com.sphereon.crypto.jose.jwe.PrepareJweArgs
import com.sphereon.crypto.jose.jwe.PreparedJwe
import com.sphereon.openid.oid4vc.common.DisplayProperties
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.common.model.CredentialRequestProofs
import com.sphereon.openid.oid4vci.common.model.CredentialResponse
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationSelectionRequest
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationServerSelection
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciIssuerAuthorizationPolicy
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciIssuerAuthorizationPolicyProvider
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution
import com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor
import com.sphereon.openid.oid4vci.issuer.bridge.ValidateAccessTokenArgs
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.command.HandleCredentialRequestArgs
import com.sphereon.openid.oid4vci.issuer.config.CredentialSigningConfig
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerInstanceIdProvider
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerSpecProfile
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.impl.encryption.CredentialResponseEncryptor
import com.sphereon.openid.oid4vci.issuer.impl.nonce.NonceManager
import com.sphereon.openid.oid4vci.issuer.impl.proof.ProofVerifier
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleResult
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleResult
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedProof
import com.sphereon.openid.oid4vci.issuer.store.CredentialNonceStore
import com.sphereon.openid.oid4vci.issuer.store.CredentialRequestIdentity
import com.sphereon.openid.oid4vci.issuer.store.CredentialRequestIdentityStore
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus
import com.sphereon.openid.oid4vci.issuer.store.NonceEntry
import com.sphereon.openid.oid4vci.issuer.store.NotificationReceipt
import com.sphereon.openid.oid4vci.issuer.store.NotificationSessionIdentity
import com.sphereon.openid.oid4vci.issuer.store.NotificationStateStore
import dev.zacsweers.metro.Provider
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.time.Clock
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/** Records every call the format handler (the signer) receives, and answers from a script. */
internal class RecordingCredentialFormatHandler : CredentialFormatHandler {
    override val supportedFormat: String = "dc+sd-jwt"
    var issueCalls: Int = 0
        private set

    /** Answers for the n-th call (0-based); the last answer repeats. */
    var answers: List<() -> IdkResult<CredentialEnvelope, IdkError>> = listOf { Ok(CredentialEnvelope(credential = JsonPrimitive("signed"), format = "dc+sd-jwt")) }

    override suspend fun canHandle(request: CredentialRequest, configuration: CredentialConfigurationSupported): Boolean = true

    override suspend fun issueCredential(request: CredentialRequest, context: IssuanceContext): IdkResult<CredentialEnvelope, IdkError> {
        val answer = answers[minOf(issueCalls, answers.lastIndex)]
        issueCalls++
        return answer()
    }
}

/**
 * A reservation that behaves like the invitation's: one session identity may hold the claim at a time, a release frees it,
 * and a flag turns every reservation into a refusal.
 */
internal class ScriptedPreSigningReservation : PreSigningReservation {
    var refuseEverything: Boolean = false
    val reserveCalls = mutableListOf<Pair<String, String>>()
    val releaseCalls = mutableListOf<Pair<String, String>>()
    private var held: String? = null

    override suspend fun reserve(boundUsageToken: String, sessionId: String): IdkResult<Unit, IdkError> {
        reserveCalls += boundUsageToken to sessionId
        if (refuseEverything || (held != null && held != sessionId)) return Err(IdkError.ALREADY_EXISTS_ERROR(message = "invitation already redeemed"))
        held = sessionId
        return Ok(Unit)
    }

    override suspend fun release(boundUsageToken: String, sessionId: String): IdkResult<Unit, IdkError> {
        releaseCalls += boundUsageToken to sessionId
        if (held == sessionId) held = null
        return Ok(Unit)
    }
}

/** Lifecycle hook scripted per phase. */
internal class ScriptedLifecycleHook(
    var completeness: Oid4vciCompletenessLifecycleResult = Oid4vciCompletenessLifecycleResult(),
    var failPhase: Oid4vciIssuancePhase? = null,
) : Oid4vciIssuanceLifecycleHook {
    override suspend fun evaluateCompleteness(args: Oid4vciCompletenessLifecycleArgs): IdkResult<Oid4vciCompletenessLifecycleResult, IdkError> = Ok(completeness)

    override suspend fun recordPhase(args: Oid4vciPhaseLifecycleArgs): IdkResult<Oid4vciPhaseLifecycleResult, IdkError> =
        if (args.phase == failPhase) Err(IdkError.INVALID_STATE(message = "scripted ${args.phase} failure")) else Ok(Oid4vciPhaseLifecycleResult())
}

internal class HandleCredentialRequestHarness(
    val reservation: ScriptedPreSigningReservation = ScriptedPreSigningReservation(),
    val handler: RecordingCredentialFormatHandler = RecordingCredentialFormatHandler(),
    val lifecycleHook: Oid4vciIssuanceLifecycleHook? = null,
    bound: Boolean = true,
    sessionStatus: IssuanceSessionStatus = IssuanceSessionStatus.TOKEN_REQUESTED,
) {
    val sessions = RecordingSessionStore()
    val deferred = RecordingDeferredStore()

    val sessionId: String = "00000000-0000-4000-8000-0000000000a1"
    private val instanceId = "00000000-0000-4000-8000-000000000001"
    private val identifier = "urn:vdx:oid4vci:credential:$sessionId:3aa839e4-03fd-40d0-880f-59b523f46051"
    val boundToken = "secret-invitation-token-value"

    private val snapshot =
        Oid4vciAuthorizationPolicySnapshot(
            issuerId = Uuid.parse(instanceId),
            authorizationServerId = Uuid.parse("00000000-0000-4000-8000-000000000002"),
            authorizationServerIssuer = "https://as.example",
            applicableGrants = setOf(Oid4vciAuthorizationGrant.AUTHORIZATION_CODE),
            profile = Oid4vciIssuerSpecProfile.OID4VCI_1_0_FINAL,
            profileRevision = 3,
            bindingRevision = 4,
        )

    val session =
        IssuanceSession(
            sessionId = sessionId,
            instanceId = instanceId,
            issuerId = "https://issuer.example",
            credentialConfigurationIds = listOf(CONFIG_ID),
            issuerState = sessionId,
            status = sessionStatus,
            boundUsageToken = if (bound) boundToken else null,
            authorizationPolicySnapshot = snapshot,
            lifecycleCorrelationId = if (lifecycleHook != null) "correlation-1" else null,
            designSelections = mapOf(CONFIG_ID to com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign),
            createdAt = 1,
            expiresAt = Long.MAX_VALUE / 4,
        )

    private val config =
        object : Oid4vciIssuerConfigProvider {
            override val issuerIdentifier = "https://issuer.example"
            override val credentialConfigurations = mapOf(CONFIG_ID to CredentialConfigurationSupported(format = "dc+sd-jwt"))
            override val authorizationServers: List<String>? = null
            override val display: List<DisplayProperties>? = null

            override suspend fun credentialSigningConfigs() = mapOf(CONFIG_ID to CredentialSigningConfig(signingKeyAlias = "signing-key"))
        }

    private val execution: SessionExecution =
        object : SessionExecution by TestSessionExecution(appConfig = TestAppConfigService(mapOf("oid4vci.business-authorization.mode" to "ordinary"))) {
            override val conf: ContextConfig =
                object : ContextConfig {
                    private val properties = TestAppConfigService(mapOf("oid4vci.business-authorization.mode" to "ordinary"))
                    override val app: AppConfigService get() = properties
                    override val tenant: TenantConfigService get() = throw NotImplementedError()
                    override val principal: PrincipalConfigService get() = throw NotImplementedError()

                    override fun conf(level: ConfigLevel): ConfigService = properties
                }
        }

    private val proofVerifier =
        object : ProofVerifier {
            override val supportedProofType = "jwt"

            override suspend fun verify(
                proofValue: JsonElement,
                expectedAudience: String,
                expectedClientId: String?,
                credentialConfigId: String,
                walletProviderTrustArgs: com.sphereon.openid.oid4vci.issuer.config.ResolveWalletProviderTrustArgs?,
                proofTypeSupported: com.sphereon.openid.oid4vci.common.model.ProofTypeSupported?,
                expectedNonce: String?,
                consumeNonce: Boolean,
            ): IdkResult<VerifiedProof, IdkError> = Ok(VerifiedProof(holderBindingKey = holderKey((proofValue as JsonPrimitive).content)))
        }

    private val bridge =
        object : com.sphereon.openid.oid4vci.issuer.bridge.Oid4vciAuthorizationServerBridge {
            override suspend fun registerPreAuthorizedCode(args: com.sphereon.openid.oid4vci.issuer.bridge.RegisterPreAuthCodeArgs) = throw UnsupportedOperationException()

            override suspend fun createAuthorizationContext(args: com.sphereon.openid.oid4vci.issuer.bridge.CreateAuthContextArgs) = throw UnsupportedOperationException()

            override suspend fun consumePreAuthorizedCode(args: com.sphereon.openid.oid4vci.issuer.bridge.ConsumePreAuthCodeArgs) = throw UnsupportedOperationException()

            override suspend fun validateAccessToken(args: ValidateAccessTokenArgs): IdkResult<ValidatedTokenContext, IdkError> =
                Ok(
                    ValidatedTokenContext(
                        subject = "holder-subject",
                        clientId = "wallet",
                        scope = "credential",
                        credentialConfigurationIds = listOf(CONFIG_ID),
                        authorizationServerId = snapshot.authorizationServerId.toString(),
                        authorizationServerIssuer = "https://as.example",
                        credentialIdentifiers = listOf(identifier),
                        credentialIdentifierMappings = mapOf(identifier to CONFIG_ID),
                        issuerState = sessionId,
                    ),
                )

            override suspend fun augmentAsMetadata(args: com.sphereon.openid.oid4vci.issuer.bridge.AugmentAsMetadataArgs) = throw UnsupportedOperationException()
        }

    private val nonceManager =
        NonceManager(
            object : CredentialNonceStore {
                override suspend fun create(nonce: String, ttlSeconds: Long): IdkResult<NonceEntry, IdkError> = Ok(NonceEntry(nonce, 0, ttlSeconds))

                override suspend fun consume(nonce: String): IdkResult<NonceEntry?, IdkError> = Ok(NonceEntry(nonce, 0, 1))
            },
        )

    private val encryptor = CredentialResponseEncryptor(jweService = UnusedJweService(), configProvider = config)

    private val noContribution =
        object : CredentialAttributeContributor {
            override suspend fun contribute(session: IssuanceSession, tokenContext: ValidatedTokenContext, credentialConfigurationId: String) =
                Ok(CredentialAttributeContribution(attributes = emptyMap()))
        }

    private val identities =
        object : CredentialRequestIdentityStore {
            override suspend fun resolveOrCreate(
                protocolSessionId: String,
                instanceId: String,
                authorizationPolicySnapshot: Oid4vciAuthorizationPolicySnapshot,
                ttlSeconds: Long,
            ) = throw UnsupportedOperationException("offer-linked requests only")

            override suspend fun get(protocolSessionId: String): IdkResult<CredentialRequestIdentity?, IdkError> = Ok(null)
        }

    private val notifications =
        object : NotificationStateStore {
            override suspend fun registerNotification(notificationId: String, protocolSessionId: String, instanceId: String, ttlSeconds: Long) = Ok(Unit)

            override suspend fun getNotificationIdentity(notificationId: String): IdkResult<NotificationSessionIdentity?, IdkError> = Ok(null)

            override suspend fun recordNotification(notificationId: String, event: CredentialNotificationEvent): IdkResult<NotificationReceipt?, IdkError> = Ok(null)
        }

    private val noPolicy =
        object : Oid4vciIssuerAuthorizationPolicyProvider {
            override suspend fun resolve(tenantId: String, issuerInstanceId: String): Oid4vciIssuerAuthorizationPolicy = throw UnsupportedOperationException("offer-linked requests only")
        }

    private val noSelection =
        object : Oid4vciAuthorizationServerSelection {
            override fun select(policy: Oid4vciIssuerAuthorizationPolicy, request: Oid4vciAuthorizationSelectionRequest): Oid4vciAuthorizationPolicySnapshot = throw UnsupportedOperationException("offer-linked requests only")
        }

    val command: HandleCredentialRequestCommandImpl by lazy {
        HandleCredentialRequestCommandImpl(
            execution = execution,
            asBridge = bridge,
            proofVerifiers = setOf(proofVerifier),
            nonceManager = nonceManager,
            formatHandlers = setOf(handler),
            attributeContributor = noContribution,
            sessionStore = sessions,
            credentialRequestIdentityStore = identities,
            deferredStore = deferred,
            notificationStore = notifications,
            encryptor = encryptor,
            issuerConfigProvider = config,
            instanceIdProvider = object : Oid4vciIssuerInstanceIdProvider {
                override fun currentInstanceId(): String? = null
            },
            authorizationPolicyProvider = noPolicy,
            authorizationServerSelection = noSelection,
            lifecycleHook = lifecycleHook,
            issuerControllerDocumentUrlResolver =
                object : com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver {
                    override suspend fun resolve(): IdkResult<String, IdkError> =
                        Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "The issuer has no canonical HTTPS controller URL"))
                },
            clock = Clock.System,
            preSigningReservation = Provider<PreSigningReservation> { reservation },
        )
    }

    suspend fun start() {
        sessions.create(session)
    }

    /** A credential request naming [holderKeys] as the keys the proofs are made with. */
    suspend fun request(vararg holderKeys: String): IdkResult<CredentialResponse, IdkError> =
        command.execute(
            HandleCredentialRequestArgs(
                accessToken = "opaque-access-token",
                credentialRequest =
                    CredentialRequest(
                        credentialIdentifier = identifier,
                        proofs = CredentialRequestProofs(proofType = "jwt", proofValues = holderKeys.map { JsonPrimitive(it) }),
                    ),
            ),
        )

    private fun holderKey(name: String): JsonElement =
        JsonObject(mapOf("kty" to JsonPrimitive("EC"), "crv" to JsonPrimitive("P-256"), "x" to JsonPrimitive(name), "y" to JsonPrimitive("y-coordinate")))

    companion object {
        const val CONFIG_ID = "EmployeeCredential"
    }
}

/** A JWE service for requests that ask for no response encryption: nothing here may be called. */
private class UnusedJweService : JweService {
    override val commands: JweService.Commands get() = throw UnsupportedOperationException()

    override suspend fun prepareJwe(args: PrepareJweArgs): IdkResult<PreparedJwe, IdkError> = throw UnsupportedOperationException()

    override suspend fun createJweCompact(args: CreateJweCompactArgs): IdkResult<JweCompact, IdkError> = throw UnsupportedOperationException()

    override suspend fun createJweJsonFlattened(args: CreateJweJsonArgs): IdkResult<JweJsonFlattened, IdkError> = throw UnsupportedOperationException()

    override suspend fun createJweJsonGeneral(args: CreateJweJsonGeneralArgs): IdkResult<JweJsonGeneral, IdkError> = throw UnsupportedOperationException()

    override suspend fun decryptJwe(args: DecryptJweArgs): IdkResult<JweDecryptionResult, IdkError> = throw UnsupportedOperationException()
}
