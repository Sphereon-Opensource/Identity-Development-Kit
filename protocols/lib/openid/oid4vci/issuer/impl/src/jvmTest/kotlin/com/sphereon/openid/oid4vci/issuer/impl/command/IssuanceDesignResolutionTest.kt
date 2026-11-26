@file:OptIn(ExperimentalUuidApi::class)

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.credential.design.CredentialDesignService
import com.sphereon.data.store.credential.design.IssuanceDesignVersion
import com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector
import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import com.sphereon.data.store.credential.design.model.DesignBinding
import com.sphereon.data.store.credential.design.model.DesignBindingKey
import com.sphereon.data.store.credential.design.model.DesignHostingMode
import com.sphereon.data.store.credential.design.model.LocalizedCredentialDisplay
import com.sphereon.data.store.credential.design.model.ResolveCredentialDesignInput
import com.sphereon.data.store.credential.design.model.ResolvedCredentialDesign
import kotlinx.coroutines.test.runTest
import java.lang.reflect.Proxy
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaim
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaimsSource

class IssuanceDesignResolutionTest {
    private val tenant = "tenant-a"
    private val config = "Pid"
    private val designId = Uuid.random()
    private val record = CredentialDesignRecord(
        id = designId,
        tenantId = tenant,
        hostingMode = DesignHostingMode.LOCAL,
        bindings = listOf(DesignBinding(credentialConfigurationId = config)),
        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "PID")),
        createdAt = Clock.System.now(),
        updatedAt = Clock.System.now(),
    )

    /** A design store that records how it was asked to resolve; every other operation is unused here. */
    private class RecordingDesigns(private val visible: List<CredentialDesignRecord>,
        var origin: com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw) {
        val resolved = mutableListOf<ResolveCredentialDesignInput>()
        var found = 0

        val service: CredentialDesignService =
            Proxy.newProxyInstance(CredentialDesignService::class.java.classLoader, arrayOf(CredentialDesignService::class.java)) { _, method, args ->
                when (method.name) {
                    "readCredentialDesignVersionOrigin" -> Ok(origin)
                    "findCredentialDesignByBindingKey" -> {
                        found++
                        assertEquals(DesignBindingKey.CREDENTIAL_CONFIGURATION_ID, args[1])
                        Ok(visible)
                    }
                    "resolveCredentialDesign" -> {
                        val input = args[1] as ResolveCredentialDesignInput
                        resolved += input
                        Ok(ResolvedCredentialDesign(design = visible.firstOrNull() ?: error("nothing to resolve"), renderVariants = emptyList(), appliedLayers = emptyList(), lockedFields = emptyMap(), resolvedAt = Clock.System.now()))
                    }
                    else -> throw UnsupportedOperationException(method.name)
                }
            } as CredentialDesignService
    }

    private fun selector(result: IdkResult<IssuanceDesignVersion?, IdkError>) = IssuanceDesignVersionSelector { _, _ -> result }

    @Test
    fun selectionPinsPublishedVersionAndRefusesUnversionedDesign() = runTest {
        val designs = RecordingDesigns(listOf(record))
        val selected = selectIssuanceDesign(designs.service, selector(Ok(IssuanceDesignVersion(designId, 3))), tenant, config).value
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(designId.toString(), 3), selected)
        assertTrue(resolveSelectedIssuanceDesign(designs.service, selected, tenant).isOk)
        assertEquals(listOf(ResolveCredentialDesignInput(designId = designId, designVersion = 3)), designs.resolved)
        assertTrue(selectIssuanceDesign(designs.service, null, tenant, config).isErr)
        assertTrue(selectIssuanceDesign(designs.service, selector(Err(IdkError.INVALID_STATE(message = "no published version"))), tenant, config).isErr)
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign,
            selectIssuanceDesign(null, null, tenant, config).value)
    }

    @Test
    fun offerPersistsOwnerVerifiedSelectionAcrossPublicationChange() = runTest {
        val store = RecordingSessionStore()
        val designs = RecordingDesigns(listOf(record))
        var publishedVersion = 3
        val selected = IssuanceDesignVersionSelector { _, _ -> Ok(IssuanceDesignVersion(designId, publishedVersion)) }
        val instance = "00000000-0000-4000-8000-000000000011"
        val command = CreateCredentialOfferCommandImpl(execution = TestSessionExecution(), asBridge = NoOpAsBridge(),
            offerStore = NoOpOfferStore(), sessionStore = store,
            issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider(config),
            lifecycleInitializer = com.sphereon.openid.oid4vci.issuer.impl.lifecycle.OfferLifecycleInitializer(),
            issuanceDesignVersionSelector = selected, credentialDesignService = designs.service)
        val args = com.sphereon.openid.oid4vci.issuer.command.CreateCredentialOfferArgs(
            instanceId = instance, issuerId = "https://issuer.example.com/oid4vci", credentialConfigurationIds = listOf(config),
            preAuthorizedCodeGrant = true, authorizationCodeGrant = false,
            authorizationPolicySnapshot = com.sphereon.openid.oid4vci.issuer.impl.testAuthorizationSnapshot(instance))
        assertTrue(command.execute(args).isOk)
        publishedVersion = 4
        val pin = store.created.single().designSelections?.get(config)
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(designId.toString(), 3), pin)
        val restored = kotlinx.serialization.json.Json.decodeFromString(com.sphereon.openid.oid4vci.issuer.store.IssuanceSession.serializer(),
            kotlinx.serialization.json.Json.encodeToString(com.sphereon.openid.oid4vci.issuer.store.IssuanceSession.serializer(), store.created.single()))
        assertEquals(pin, restored.designSelections?.get(config))
    }

    @Test
    fun reviewRequiredFailsBeforePinnedSelectionAndOnLaterResolution() = runTest {
        val designs = RecordingDesigns(listOf(record))
        val selected = selectIssuanceDesign(designs.service, selector(Ok(IssuanceDesignVersion(designId, 3))), tenant, config).value
        designs.origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.ReviewRequired
        assertTrue(selectIssuanceDesign(designs.service, selector(Ok(IssuanceDesignVersion(designId, 3))), tenant, config).isErr)
        assertTrue(resolveSelectedIssuanceDesign(designs.service, selected, tenant).isErr)
        assertTrue(designs.resolved.isEmpty())
        designs.origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Governed("{}", "sha256:test")
        assertTrue(selectIssuanceDesign(designs.service, selector(Ok(IssuanceDesignVersion(designId, 3))), tenant, config).isErr)
        assertTrue(resolveSelectedIssuanceDesign(designs.service, selected, tenant).isErr)
        assertTrue(selectIssuanceDesign(null, selector(Ok(IssuanceDesignVersion(designId, 3))), tenant, config).isErr)
    }

    @Test
    fun offerForDesignAwaitingReviewIsAConflictThatTellsTheOperatorWhatToDo() = runTest {
        val sessions = RecordingSessionStore()
        val designs = RecordingDesigns(listOf(record),
            com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.ReviewRequired)
        val instance = "00000000-0000-4000-8000-000000000011"
        val command = CreateCredentialOfferCommandImpl(execution = TestSessionExecution(), asBridge = NoOpAsBridge(),
            offerStore = NoOpOfferStore(), sessionStore = sessions, issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider(config),
            lifecycleInitializer = com.sphereon.openid.oid4vci.issuer.impl.lifecycle.OfferLifecycleInitializer(),
            issuanceDesignVersionSelector = selector(Ok(IssuanceDesignVersion(designId, 3))), credentialDesignService = designs.service)
        val args = com.sphereon.openid.oid4vci.issuer.command.CreateCredentialOfferArgs(
            instanceId = instance, issuerId = "https://issuer.example.com/oid4vci", credentialConfigurationIds = listOf(config),
            preAuthorizedCodeGrant = true, authorizationCodeGrant = false,
            authorizationPolicySnapshot = com.sphereon.openid.oid4vci.issuer.impl.testAuthorizationSnapshot(instance))

        val result = command.execute(args)

        assertTrue(result.isErr)
        assertEquals(com.sphereon.openid.oid4vci.issuer.command.ISSUANCE_DESIGN_REBIND_REQUIRED, result.error.code)
        assertEquals(com.sphereon.core.api.error.ErrorCategory.CONFLICT, result.error.category)
        assertTrue(result.error.message.defaultMessage.contains("reviewed and recovered"), result.error.message.defaultMessage)
        assertEquals(true, result.error.meta[com.sphereon.openid.oid4vci.issuer.command.OID4VCI_OFFER_NOTHING_WRITTEN_META])
        assertTrue(sessions.created.isEmpty())

        // The shared selection keeps its own message, which the wallet-facing credential endpoint reports unchanged.
        val selection = selectIssuanceDesign(designs.service, selector(Ok(IssuanceDesignVersion(designId, 3))), tenant, config)
        assertEquals(com.sphereon.openid.oid4vci.issuer.command.ISSUANCE_DESIGN_REBIND_REQUIRED, selection.error.code)
        assertEquals(com.sphereon.core.api.error.ErrorCategory.CONFLICT, selection.error.category)
        assertEquals("Pinned issuance design origin requires review", selection.error.message.defaultMessage)
    }

    @Test
    fun governedOfferWithoutValidatorFailsBeforeSessionOrOfferWrites() = runTest {
        val sessions = RecordingSessionStore()
        val designs = RecordingDesigns(listOf(record),
            com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Governed("{}", "sha256:test"))
        var offers = 0
        val offerStore = object : com.sphereon.openid.oid4vci.issuer.store.CredentialOfferStore by NoOpOfferStore() {
            override suspend fun store(offerId: String, offer: com.sphereon.openid.oid4vci.common.model.CredentialOffer,
                ttlSeconds: Long, sessionId: String?): IdkResult<Unit, IdkError> {
                offers++
                return Ok(Unit)
            }
        }
        val instance = "00000000-0000-4000-8000-000000000011"
        val command = CreateCredentialOfferCommandImpl(execution = TestSessionExecution(), asBridge = NoOpAsBridge(),
            offerStore = offerStore, sessionStore = sessions, issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider(config),
            lifecycleInitializer = com.sphereon.openid.oid4vci.issuer.impl.lifecycle.OfferLifecycleInitializer(),
            issuanceDesignVersionSelector = selector(Ok(IssuanceDesignVersion(designId, 3))), credentialDesignService = designs.service)
        val args = com.sphereon.openid.oid4vci.issuer.command.CreateCredentialOfferArgs(
            instanceId = instance, issuerId = "https://issuer.example.com/oid4vci", credentialConfigurationIds = listOf(config),
            preAuthorizedCodeGrant = true, authorizationCodeGrant = false,
            authorizationPolicySnapshot = com.sphereon.openid.oid4vci.issuer.impl.testAuthorizationSnapshot(instance))
        assertTrue(command.execute(args).isErr)
        assertTrue(sessions.created.isEmpty())
        assertEquals(0, offers)

        var unsupportedPrepareCalls = 0
        val unsupportedFactory = object : com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory {
            override fun prepare(sourceJson: String, sourceSha256: String, format: String) =
                Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "governed format is unsupported")).also { unsupportedPrepareCalls++ }
        }
        val configuredButUnsupported = CreateCredentialOfferCommandImpl(execution = TestSessionExecution(), asBridge = NoOpAsBridge(),
            offerStore = offerStore, sessionStore = sessions, issuerConfigProvider = PublishedConfigurationsIssuerConfigProvider(config),
            lifecycleInitializer = com.sphereon.openid.oid4vci.issuer.impl.lifecycle.OfferLifecycleInitializer(),
            issuanceDesignVersionSelector = selector(Ok(IssuanceDesignVersion(designId, 3))), credentialDesignService = designs.service,
            governedContentValidatorFactory = unsupportedFactory)
        val unsupportedResult = configuredButUnsupported.execute(args)
        assertTrue(unsupportedResult.isErr)
        assertEquals("governed format is unsupported", unsupportedResult.error.message.defaultMessage)
        assertEquals(1, unsupportedPrepareCalls, "the configured factory must be reached and reject the governed capability")
        assertTrue(sessions.created.isEmpty(), "unsupported governed format must fail before session writes")
        assertEquals(0, offers, "unsupported governed format must fail before offer writes")
    }

    @Test
    fun deferredDispatchValidatesFinalContributedClaimsBeforeSigning() = runTest {
        val pin = com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(designId.toString(), 3)
        val instanceId = Uuid.random().toString()
        val authorizationServerId = Uuid.random()
        val authorizationServerIssuer = "https://as.example.com"
        val authorizationSnapshot = com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot(
            issuerId = Uuid.parse(instanceId),
            authorizationServerId = authorizationServerId,
            authorizationServerIssuer = authorizationServerIssuer,
            applicableGrants = setOf(com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant.AUTHORIZATION_CODE),
            profile = com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerSpecProfile.OID4VCI_1_0_FINAL,
            profileRevision = 1,
            bindingRevision = 1,
        )
        val designs = RecordingDesigns(listOf(record.copy(tenantId = com.sphereon.di.context.IdentityConstants.ANONYMOUS_TENANT_ID)),
            com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Governed("{}", "sha256:test"))
        val sessions = RecordingSessionStore()
        sessions.create(com.sphereon.openid.oid4vci.issuer.store.IssuanceSession(
            sessionId = "session", instanceId = instanceId, issuerId = "https://issuer.example.com",
            credentialConfigurationIds = listOf(config), status = com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus.DEFERRED,
            lifecycleCorrelationId = "correlation", createdAt = 0, expiresAt = Long.MAX_VALUE,
            preSeededAttributes = mapOf("value" to kotlinx.serialization.json.JsonPrimitive("old")),
            designSelections = mapOf(config to pin),
            authorizationPolicySnapshot = authorizationSnapshot,
        ))
        val entry = com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry(
            transactionId = "transaction", issuanceSessionId = "session", instanceId = instanceId,
            credentialConfigurationId = config, status = com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus.PENDING,
            createdAt = 0, expiresAt = Long.MAX_VALUE, designSelection = pin,
        )
        val deferred = RecordingDeferredStore()
        deferred.create(entry)
        val sdJwt = com.sphereon.openid.oid4vci.issuer.impl.format.IssuerConformanceFixtureTest.FakeSdJwtService()
        val handler = com.sphereon.openid.oid4vci.issuer.impl.format.IssuerConformanceFixtureTest().createSdJwtVcHandler(sdJwt)
        var validated: kotlinx.serialization.json.JsonObject? = null
        val contributedAttributes = mutableMapOf<String, kotlinx.serialization.json.JsonElement>(
            "value" to kotlinx.serialization.json.JsonPrimitive("final"),
        )
        val factory = object : com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory {
            override fun prepare(sourceJson: String, sourceSha256: String, format: String) = Ok(
                com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedContentValidator { claims ->
                    validated = claims
                    contributedAttributes["value"] = kotlinx.serialization.json.JsonPrimitive("mutated-after-freeze")
                    Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "invalid governed value"))
                },
            )
        }
        val configuration = object : com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider {
            override val issuerIdentifier = "https://issuer.example.com"
            override val credentialConfigurations = mapOf(config to com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported(format = "dc+sd-jwt", vct = "urn:test"))
            override val authorizationServers: List<String>? = null
            override val display: List<com.sphereon.openid.oid4vc.common.DisplayProperties>? = null
            override suspend fun credentialSigningConfigs() = mapOf(config to com.sphereon.openid.oid4vci.issuer.config.CredentialSigningConfig(expirationInDays = 1))
        }
        val contributor = object : com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor {
            override suspend fun contribute(session: com.sphereon.openid.oid4vci.issuer.store.IssuanceSession,
                tokenContext: com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext, credentialConfigurationId: String) =
                Ok(com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution(contributedAttributes))
        }
        val token = com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext(
            authorizationServerId = authorizationServerId.toString(),
            authorizationServerIssuer = authorizationServerIssuer,
            subject = "subject", clientId = "client", scope = null, credentialConfigurationIds = listOf(config))
        val lifecycle = object : com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook {}
        val issuerConfig = configuration
        val factoryForCommand = DeferredPipelineReExecutorFactory(
            recipientIdentifierClaims = NoRecipientIdentifierClaims,
            deferredStore = deferred,
            sessionStore = sessions,
            attributeContributor = contributor,
            issuerConfigProvider = issuerConfig,
            formatDispatch = DeferredPipelineReExecutorFactory.FormatDispatch(
                formatHandlers = setOf(handler),
                credentialDesignService = designs.service,
                governedContentValidatorFactory = factory,
            ),
            lifecycleHook = lifecycle,
        )
        val command = HandleDeferredCredentialRequestCommandImpl(
            execution = TestSessionExecution(appConfig = TestAppConfigService(mapOf("oid4vci.business-authorization.mode" to "ordinary"))),
            asBridge = NoOpAsBridge().apply { validatedTokenContext = token },
            deferredStore = deferred,
            sessionStore = sessions,
            notificationStore = object : com.sphereon.openid.oid4vci.issuer.store.NotificationStateStore {
                override suspend fun registerNotification(notificationId: String, protocolSessionId: String, instanceId: String, ttlSeconds: Long) = Ok(Unit)
                override suspend fun getNotificationIdentity(notificationId: String) = Ok(null)
                override suspend fun recordNotification(notificationId: String, event: com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent) = Ok(null)
            },
            clock = Clock.System,
            reExecutorFactory = factoryForCommand,
        )
        val response = command.execute(com.sphereon.openid.oid4vci.issuer.command.HandleDeferredCredentialRequestArgs(
            accessToken = "test-token",
            deferredRequest = com.sphereon.openid.oid4vci.common.model.DeferredCredentialRequest(transactionId = "transaction"),
        )).getOrElse { error("Deferred rejection should be represented as a retry response: ${it.message.defaultMessage}") }
        assertEquals("transaction", response.transactionId)
        assertNull(response.credentials, "the command must keep the deferred entry pending after governed rejection")
        assertEquals(kotlinx.serialization.json.JsonPrimitive("final"), validated?.get("value"))
        assertEquals(kotlinx.serialization.json.JsonPrimitive("mutated-after-freeze"), contributedAttributes["value"])
        assertNull(sdJwt.lastArgs)
        assertTrue(deferred.updated.isEmpty())
    }

    private data class DirectCredentialRun(
        val result: IdkResult<com.sphereon.openid.oid4vci.common.model.CredentialResponse, IdkError>,
        val validated: kotlinx.serialization.json.JsonObject?,
        val signerArgs: com.sphereon.sdjwt.IssueSdJwtArgs?,
        val deferred: RecordingDeferredStore,
        val sessions: RecordingSessionStore,
    )

    private suspend fun executeDirectCredentialCommand(
        origin: com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin =
            com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Governed("{}", "sha256:test"),
        selection: com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection =
            com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(designId.toString(), 3),
        useValidator: Boolean = true,
        acceptGovernedContent: Boolean = false,
        contribution: com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution? = null,
        formatHandler: com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler? = null,
        format: String = "dc+sd-jwt",
        signingKeyMode: com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode = com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode.None,
        controllerDocumentUrlResolver: com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver? = null,
        mandatoryValue: Boolean = false,
    ): DirectCredentialRun {
        val tenantId = com.sphereon.di.context.IdentityConstants.ANONYMOUS_TENANT_ID
        val pin = selection
        val semanticRecord = record.copy(
            tenantId = tenantId,
            claims = listOf(com.sphereon.data.store.credential.design.model.ClaimPresentation(
                path = listOf(com.sphereon.data.store.credential.design.model.ClaimPathSegment.Property("value")),
                labels = emptyList(),
                mandatory = mandatoryValue,
            )),
        )
        val designs = RecordingDesigns(listOf(semanticRecord), origin)
        val sessionId = Uuid.random().toString()
        val instanceId = Uuid.random().toString()
        val authorizationServerId = Uuid.random()
        val config = "Pid"
        val identifier = "urn:vdx:oid4vci:credential:$sessionId:$config"
        val snapshot = com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot(
            issuerId = Uuid.parse(instanceId),
            authorizationServerId = authorizationServerId,
            authorizationServerIssuer = "https://as.example.com",
            applicableGrants = setOf(com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant.AUTHORIZATION_CODE),
            profile = com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerSpecProfile.OID4VCI_1_0_FINAL,
            profileRevision = 1,
            bindingRevision = 1,
        )
        val sessions = RecordingSessionStore()
        sessions.create(com.sphereon.openid.oid4vci.issuer.store.IssuanceSession(
            sessionId = sessionId,
            instanceId = instanceId,
            issuerId = "https://issuer.example.com",
            credentialConfigurationIds = listOf(config),
            issuerState = sessionId,
            status = com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus.OFFER_CREATED,
            preSeededAttributes = mapOf("value" to kotlinx.serialization.json.JsonPrimitive("old")),
            authorizationPolicySnapshot = snapshot,
            createdAt = 0,
            expiresAt = Long.MAX_VALUE,
            designSelections = mapOf(config to pin),
        ))
        val configurations = mapOf(config to com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported(
            format = format, vct = "urn:test:pid"))
        val issuerConfig = object : com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider {
            override val issuerIdentifier = "https://issuer.example.com"
            override val credentialConfigurations = configurations
            override val authorizationServers: List<String>? = null
            override val display: List<com.sphereon.openid.oid4vc.common.DisplayProperties>? = null
            override suspend fun credentialSigningConfigs() = mapOf(config to
                com.sphereon.openid.oid4vci.issuer.config.CredentialSigningConfig(
                    signingKeyAlias = "test-key",
                    signingKeyMode = signingKeyMode,
                ))
        }
        val tokenContext = com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext(
            authorizationServerId = authorizationServerId.toString(),
            authorizationServerIssuer = "https://as.example.com",
            subject = "holder", clientId = "wallet", scope = null,
            credentialConfigurationIds = listOf(config),
            credentialIdentifiers = listOf(identifier),
            credentialIdentifierMappings = mapOf(identifier to config),
            issuerState = sessionId,
        )
        val asBridge = NoOpAsBridge().apply { validatedTokenContext = tokenContext }
        val signer = com.sphereon.openid.oid4vci.issuer.impl.format.IssuerConformanceFixtureTest.FakeSdJwtService()
        val handler = formatHandler
            ?: com.sphereon.openid.oid4vci.issuer.impl.format.IssuerConformanceFixtureTest().createSdJwtVcHandler(signer)
        val deferred = RecordingDeferredStore()
        var validated: kotlinx.serialization.json.JsonObject? = null
        val factory = if (useValidator) object : com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory {
            override fun prepare(sourceJson: String, sourceSha256: String, format: String) = Ok(
                com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedContentValidator { claims ->
                    validated = claims
                    if (acceptGovernedContent) Ok(Unit) else Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "invalid governed value"))
                },
            )
        } else null
        val command = HandleCredentialRequestCommandImpl(
            recipientIdentifierClaims = NoRecipientIdentifierClaims,
            execution = TestSessionExecution(appConfig = TestAppConfigService(mapOf("oid4vci.business-authorization.mode" to "ordinary"))),
            asBridge = asBridge,
            proofVerifiers = emptySet(),
            nonceManager = com.sphereon.openid.oid4vci.issuer.impl.nonce.NonceManager(object : com.sphereon.openid.oid4vci.issuer.store.CredentialNonceStore {
                override suspend fun create(nonce: String, ttlSeconds: Long) = Err(IdkError.INVALID_STATE(message = "unused"))
                override suspend fun consume(nonce: String) = Err(IdkError.INVALID_STATE(message = "unused"))
            }),
            formatHandlers = setOf(handler),
            attributeContributor = object : com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor {
                override suspend fun contribute(
                    session: com.sphereon.openid.oid4vci.issuer.store.IssuanceSession,
                    tokenContext: com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext,
                    credentialConfigurationId: String,
                ) = Ok(contribution ?: com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution(
                    attributes = mapOf("value" to kotlinx.serialization.json.JsonPrimitive("final")),
                ))
            },
            sessionStore = sessions,
            credentialRequestIdentityStore = object : com.sphereon.openid.oid4vci.issuer.store.CredentialRequestIdentityStore {
                override suspend fun resolveOrCreate(protocolSessionId: String, instanceId: String,
                    authorizationPolicySnapshot: com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot,
                    ttlSeconds: Long) = Err(IdkError.INVALID_STATE(message = "session flow must not create wallet identity"))
                override suspend fun get(protocolSessionId: String) = Err(IdkError.INVALID_STATE(message = "session flow must not read wallet identity"))
            },
            deferredStore = deferred,
            notificationStore = object : com.sphereon.openid.oid4vci.issuer.store.NotificationStateStore {
                override suspend fun registerNotification(notificationId: String, protocolSessionId: String, instanceId: String, ttlSeconds: Long) = Ok(Unit)
                override suspend fun getNotificationIdentity(notificationId: String) = Ok(null)
                override suspend fun recordNotification(notificationId: String, event: com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent) = Ok(null)
            },
            encryptor = com.sphereon.openid.oid4vci.issuer.impl.encryption.CredentialResponseEncryptor(
                com.sphereon.openid.oid4vci.issuer.impl.encryption.CredentialResponseEncryptorTest.FakeJweService(), issuerConfig),
            issuerConfigProvider = issuerConfig,
            credentialDesignService = designs.service.takeUnless {
                selection is com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign
            },
            instanceIdProvider = object : com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerInstanceIdProvider {
                override fun currentInstanceId() = instanceId
            },
            authorizationPolicyProvider = object : com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciIssuerAuthorizationPolicyProvider {
                override suspend fun resolve(tenantId: String, issuerInstanceId: String): com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciIssuerAuthorizationPolicy = error("pinned session snapshot is used")
            },
            authorizationServerSelection = object : com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationServerSelection {
                override fun select(policy: com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciIssuerAuthorizationPolicy,
                    request: com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationSelectionRequest) = error("pinned session snapshot is used")
            },
            governedContentValidatorFactory = factory,
            issuerControllerDocumentUrlResolver = controllerDocumentUrlResolver ?: object : com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver {
                override suspend fun resolve(): IdkResult<String, IdkError> =
                    Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "The issuer has no canonical HTTPS controller URL"))
            },
            clock = Clock.System,
        )

        val result = command.execute(com.sphereon.openid.oid4vci.issuer.command.HandleCredentialRequestArgs(
            accessToken = "test-token",
            credentialRequest = com.sphereon.openid.oid4vci.common.model.CredentialRequest(
                credentialIdentifier = identifier, format = format),
        ))

        return DirectCredentialRun(result, validated, signer.lastArgs, deferred, sessions)
    }

    @Test
    fun directCredentialCommandValidatesFinalContributedClaimsInRealSdJwtHandlerBeforeSigning() = runTest {
        val run = executeDirectCredentialCommand()
        assertTrue(run.result.isErr)
        assertEquals("invalid governed value", run.result.error.message.defaultMessage)
        assertEquals(kotlinx.serialization.json.JsonPrimitive("final"), run.validated?.get("value"))
        assertNull(run.signerArgs, "the final contributed value must be rejected before signing")
        assertTrue(run.deferred.created.isEmpty())
        assertTrue(run.deferred.updated.isEmpty())
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus.CREDENTIAL_REQUESTED, run.sessions.updated.last().status)
    }

    @Test
    fun directGovernedCredentialCommandSignsOnlyAfterValidatorAcceptsFinalClaims() = runTest {
        val run = executeDirectCredentialCommand(acceptGovernedContent = true)
        assertTrue(run.result.isOk)
        assertEquals(kotlinx.serialization.json.JsonPrimitive("final"), run.validated?.get("value"))
        assertEquals(kotlinx.serialization.json.JsonPrimitive("final"), run.signerArgs?.payload?.claims?.get("value"))
        assertTrue(run.deferred.created.isEmpty())
    }

    @Test
    fun rawAndNoDesignCredentialCommandsDoNotRequireGovernedValidator() = runTest {
        val raw = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
        )
        assertTrue(raw.result.isOk)
        assertNull(raw.validated)
        assertEquals(kotlinx.serialization.json.JsonPrimitive("final"), raw.signerArgs?.payload?.claims?.get("value"))

        val noDesign = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            selection = com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign,
            useValidator = false,
        )
        assertTrue(noDesign.result.isOk)
        assertNull(noDesign.validated)
        assertEquals(kotlinx.serialization.json.JsonPrimitive("final"), noDesign.signerArgs?.payload?.claims?.get("value"))
    }

    @Test
    fun governedDirectCommandWithoutValidatorFailsBeforeSigning() = runTest {
        val run = executeDirectCredentialCommand(useValidator = false)
        assertTrue(run.result.isErr)
        assertNull(run.signerArgs)
        assertTrue(run.deferred.created.isEmpty())
        assertTrue(run.deferred.updated.isEmpty())
    }

    /** Records the context it is handed, so a test can assert what the issuer passes to a handler. */
    private class CapturingLdpHandler(private val outcome: IdkResult<com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope, IdkError>? = null, override val supportedFormat: String = "ldp_vc") :
        com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler {
        override val mayDefer = false
        var context: com.sphereon.openid.oid4vci.issuer.format.IssuanceContext? = null
        override suspend fun canHandle(
            request: com.sphereon.openid.oid4vci.common.model.CredentialRequest,
            configuration: com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported,
        ) = configuration.format == supportedFormat

        override suspend fun issueCredential(
            request: com.sphereon.openid.oid4vci.common.model.CredentialRequest,
            context: com.sphereon.openid.oid4vci.issuer.format.IssuanceContext,
        ): IdkResult<com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope, IdkError> {
            this.context = context
            return outcome ?: Ok(com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope(
                credential = kotlinx.serialization.json.JsonPrimitive("signed"), format = supportedFormat))
        }
    }

    private fun preparedDocument(withValue: Boolean) = kotlinx.serialization.json.buildJsonObject {
        put("credentialSubject", kotlinx.serialization.json.buildJsonObject {
            if (withValue) put("value", kotlinx.serialization.json.JsonPrimitive("prepared"))
            put("other", kotlinx.serialization.json.JsonPrimitive("x"))
        })
    }

    @Test
    fun preparedContributionIsIssuedWithoutMergingPreSeededOfferAttributes() = runTest {
        val handler = CapturingLdpHandler()
        // The session pre-seeds value=old; the contribution also carries attributes and VCDM properties.
        val prepared = preparedDocument(withValue = true)
        val run = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
            format = "ldp_vc",
            formatHandler = handler,
            mandatoryValue = true,
            contribution = com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution(
                attributes = mapOf("extra" to kotlinx.serialization.json.JsonPrimitive("y")),
                preparedCredential = prepared,
            ),
        )
        assertTrue(run.result.isOk, "a prepared contribution must issue: ${if (run.result.isErr) run.result.error.message.defaultMessage else ""}")
        val seen = handler.context!!
        assertEquals(prepared, seen.preparedCredential)
        assertTrue(seen.attributes.isEmpty(), "pre-seeded and contributed attributes are not merged into a prepared credential")
        assertTrue(seen.credentialSubjects.isEmpty())
        assertTrue(seen.vcdmProperties.isEmpty())
    }

    @Test
    fun nativeHttpsJwkLdpReceivesServerResolvedControllerWithoutChangingProofAudience() = runTest {
        val strictController = "https://canonical.issuer.example/tenant/issuer"
        val resolver = object : com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver {
            override suspend fun resolve(): IdkResult<String, IdkError> = Ok(strictController)
        }
        for (format in listOf("ldp_vc", "vc")) {
        val handler = CapturingLdpHandler(supportedFormat = format)
        val run = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
            format = format,
            signingKeyMode = com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode.JwkThumbprint,
            controllerDocumentUrlResolver = resolver,
            formatHandler = handler,
        )

        assertTrue(run.result.isOk, "the server-resolved controller URL should reach the LDP handler")
        assertEquals("https://issuer.example.com", handler.context?.issuerIdentifier, "the OID4VCI proof audience remains the ordinary configured issuer")
        assertEquals(strictController, handler.context?.dataIntegrityControllerUrl)
        }
    }

    @Test
    fun nativeHttpsJwkLdpRefusesWithoutServerResolverAndDidModeKeepsExistingIssuer() = runTest {
        val missingResolverHandler = CapturingLdpHandler()
        val missingResolver = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
            format = "ldp_vc",
            signingKeyMode = com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode.JwkThumbprint,
            formatHandler = missingResolverHandler,
        )
        assertTrue(missingResolver.result.isErr)
        assertTrue(missingResolver.result.error.message.defaultMessage.contains("canonical HTTPS controller URL"))
        assertNull(missingResolverHandler.context, "JWK LDP must fail before format dispatch when canonical identity is unavailable")

        val didHandler = CapturingLdpHandler()
        val didMode = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
            format = "ldp_vc",
            signingKeyMode = com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode.Did("web"),
            formatHandler = didHandler,
        )
        assertTrue(didMode.result.isOk, "explicit DID issuer mode does not require an HTTPS CID resolver")
        assertEquals("https://issuer.example.com", didHandler.context?.issuerIdentifier)
        assertNull(didHandler.context?.dataIntegrityControllerUrl)
    }

    @Test
    fun mandatoryClaimsAreCheckedAgainstThePreparedCredentialSubjectOnly() = runTest {
        val handler = CapturingLdpHandler()
        // The offer pre-seeds value=old, which must not satisfy a mandatory claim the document lacks.
        val run = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
            format = "ldp_vc",
            formatHandler = handler,
            mandatoryValue = true,
            contribution = com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution(
                attributes = emptyMap(),
                preparedCredential = preparedDocument(withValue = false),
            ),
        )
        assertTrue(run.result.isErr)
        assertTrue(run.result.error.message.defaultMessage.contains("missing mandatory claims"), run.result.error.message.defaultMessage)
        assertNull(handler.context, "nothing may be signed")
    }

    @Test
    fun deferredPreparedContributionIssuesWithAccumulatedAttributesPresent() = runTest {
        val handler = CapturingLdpHandler()
        val prepared = preparedDocument(withValue = true)
        val run = runDeferredPrepared(handler, prepared)
        assertTrue(run.response.isOk, "the deferred prepared issuance must succeed")
        assertEquals(1, run.response.value.credentials?.size)
        val seen = handler.context!!
        assertEquals(prepared, seen.preparedCredential)
        assertTrue(seen.attributes.isEmpty(), "accumulated and pre-seeded attributes are not merged into a prepared credential")
        assertTrue(seen.credentialSubjects.isEmpty())
        assertTrue(seen.vcdmProperties.isEmpty())
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus.DELIVERED, run.store.get("transaction").getOrThrow()!!.status)
    }

    @Test
    fun deferredPreparedContributionCarriesTheHolderBindingFlag() = runTest {
        val handler = CapturingLdpHandler()
        val run = runDeferredPrepared(handler, preparedDocument(withValue = true), bindHolder = true)
        assertTrue(run.response.isOk, "the deferred prepared issuance must succeed")
        assertTrue(handler.context!!.bindHolderToCredentialSubject, "the deferred path must hand the flag to the format handler")
    }

    /** Resolves the holder DID exactly as the ldp_vc handler does for holder binding, and refuses without one. */
    private class HolderDidResolvingHandler : com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler {
        override val supportedFormat = "ldp_vc"
        override val mayDefer = false
        var resolved: String? = null
        override suspend fun canHandle(
            request: com.sphereon.openid.oid4vci.common.model.CredentialRequest,
            configuration: com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported,
        ) = configuration.format == supportedFormat

        override suspend fun issueCredential(
            request: com.sphereon.openid.oid4vci.common.model.CredentialRequest,
            context: com.sphereon.openid.oid4vci.issuer.format.IssuanceContext,
        ): IdkResult<com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope, IdkError> {
            resolved = com.sphereon.openid.oid4vci.issuer.impl.format.holderDidFromProof(context).getOrElse { return Err(it) }
            return Ok(com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope(credential = kotlinx.serialization.json.JsonPrimitive("signed"), format = supportedFormat))
        }
    }

    @Test
    fun deferredReExecutionBindsTheHolderDidStoredAtDeferral() = runTest {
        val handler = HolderDidResolvingHandler()
        val run = runDeferredPrepared(handler, preparedDocument(withValue = true), bindHolder = true, storedHolderDid = "did:example:holder-proof")
        assertTrue(run.response.isOk, "the deferred issuance must succeed: ${if (run.response.isErr) run.response.error.message.defaultMessage else ""}")
        assertEquals("did:example:holder-proof", handler.resolved)
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus.DELIVERED, run.store.get("transaction").getOrThrow()!!.status)
    }

    @Test
    fun deferredReExecutionWithoutAStoredHolderDidIsRefusedAndEndsFailed() = runTest {
        val handler = HolderDidResolvingHandler()
        val run = runDeferredPrepared(handler, preparedDocument(withValue = true), bindHolder = true, storedHolderDid = null)
        assertTrue(run.response.isErr)
        assertEquals("invalid_prepared_credential", run.response.error.code)
        val persisted = run.store.get("transaction").getOrThrow()!!
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus.FAILED, persisted.status, "must not stay ISSUING")
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.INVALID_PREPARED_CREDENTIAL, persisted.failureCode)
    }

    @Test
    fun preparedContributionCarriesTheHolderBindingFlag() = runTest {
        val handler = CapturingLdpHandler()
        val run = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
            format = "ldp_vc",
            formatHandler = handler,
            mandatoryValue = true,
            contribution = com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution(
                attributes = emptyMap(),
                preparedCredential = preparedDocument(withValue = true),
                bindHolderToCredentialSubject = true,
            ),
        )
        assertTrue(run.result.isOk, "a prepared contribution must issue: ${if (run.result.isErr) run.result.error.message.defaultMessage else ""}")
        assertTrue(handler.context!!.bindHolderToCredentialSubject)
    }

    @Test
    fun holderBindingWithoutAPreparedCredentialIsRefusedBeforeIssuance() = runTest {
        val handler = CapturingLdpHandler()
        val run = executeDirectCredentialCommand(
            origin = com.sphereon.data.store.credential.design.persistence.CredentialDesignVersionOrigin.Raw,
            useValidator = false,
            format = "ldp_vc",
            formatHandler = handler,
            mandatoryValue = false,
            contribution = com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution(
                attributes = mapOf("value" to kotlinx.serialization.json.JsonPrimitive("x")),
                bindHolderToCredentialSubject = true,
            ),
        )
        assertTrue(run.result.isErr)
        assertEquals("invalid_prepared_credential", run.result.error.code)
        assertNull(handler.context, "nothing may be signed")
    }

    @Test
    fun deferredRefusedPreparedCredentialEndsFailedAndNotIssuing() = runTest {
        val handler = CapturingLdpHandler(Err(com.sphereon.openid.oid4vci.issuer.impl.format.invalidPreparedCredential("refused")))
        val run = runDeferredPrepared(handler, preparedDocument(withValue = true))
        assertTrue(run.response.isErr)
        assertEquals("invalid_prepared_credential", run.response.error.code)
        val persisted = run.store.get("transaction").getOrThrow()!!
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus.FAILED, persisted.status)
        assertEquals(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode.INVALID_PREPARED_CREDENTIAL, persisted.failureCode)
    }

    private class DeferredPreparedRun(
        val response: IdkResult<com.sphereon.openid.oid4vci.common.model.CredentialResponse, IdkError>,
        val store: com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStore,
    )

    private suspend fun runDeferredPrepared(
        handler: com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler,
        prepared: kotlinx.serialization.json.JsonObject,
        bindHolder: Boolean = false,
        storedHolderDid: String? = null,
    ): DeferredPreparedRun {
        val nowMs = Clock.System.now().toEpochMilliseconds()
        val instanceId = Uuid.random().toString()
        val authorizationServerId = Uuid.random()
        val authorizationServerIssuer = "https://as.example.com"
        val snapshot = com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot(
            issuerId = Uuid.parse(instanceId),
            authorizationServerId = authorizationServerId,
            authorizationServerIssuer = authorizationServerIssuer,
            applicableGrants = setOf(com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationGrant.AUTHORIZATION_CODE),
            profile = com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerSpecProfile.OID4VCI_1_0_FINAL,
            profileRevision = 1,
            bindingRevision = 1,
        )
        val noDesign = com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign
        val sessions = RecordingSessionStore()
        sessions.create(com.sphereon.openid.oid4vci.issuer.store.IssuanceSession(
            sessionId = "session", instanceId = instanceId, issuerId = "https://issuer.example.com",
            credentialConfigurationIds = listOf(config), status = com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus.DEFERRED,
            lifecycleCorrelationId = "correlation", createdAt = nowMs, expiresAt = nowMs + 60_000,
            preSeededAttributes = mapOf("value" to kotlinx.serialization.json.JsonPrimitive("old")),
            accumulatedAttributes = mapOf("acc" to kotlinx.serialization.json.JsonPrimitive("z")),
            designSelections = mapOf(config to noDesign),
            authorizationPolicySnapshot = snapshot,
        ))
        val store = com.sphereon.openid.oid4vci.issuer.impl.store.KvDeferredCredentialStore(
            kvStoreManager = com.sphereon.openid.oid4vci.issuer.impl.store.InMemoryTestKvStoreManager(),
            kvStoreService = com.sphereon.openid.oid4vci.issuer.impl.store.UnconfiguredKvStoreService,
            execution = com.sphereon.openid.oid4vci.issuer.impl.store.NoOpSessionExecution(),
        )
        store.create(com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialEntry(
            transactionId = "transaction", issuanceSessionId = "session", instanceId = instanceId,
            credentialConfigurationId = config, status = com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialStatus.PENDING,
            createdAt = nowMs, expiresAt = nowMs + 60_000, designSelection = noDesign,
            holderDid = storedHolderDid,
        ))
        val configuration = object : com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider {
            override val issuerIdentifier = "https://issuer.example.com"
            override val credentialConfigurations = mapOf(config to com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported(format = "ldp_vc"))
            override val authorizationServers: List<String>? = null
            override val display: List<com.sphereon.openid.oid4vc.common.DisplayProperties>? = null
            override suspend fun credentialSigningConfigs() = mapOf(config to com.sphereon.openid.oid4vci.issuer.config.CredentialSigningConfig(expirationInDays = 1))
        }
        val contributor = object : com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContributor {
            override suspend fun contribute(session: com.sphereon.openid.oid4vci.issuer.store.IssuanceSession,
                tokenContext: com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext, credentialConfigurationId: String) =
                Ok(com.sphereon.openid.oid4vci.issuer.attribute.CredentialAttributeContribution(
                    attributes = mapOf("contributed" to kotlinx.serialization.json.JsonPrimitive("c")),
                    preparedCredential = prepared,
                    bindHolderToCredentialSubject = bindHolder,
                ))
        }
        val token = com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext(
            authorizationServerId = authorizationServerId.toString(),
            authorizationServerIssuer = authorizationServerIssuer,
            subject = "subject", clientId = "client", scope = null, credentialConfigurationIds = listOf(config))
        val command = HandleDeferredCredentialRequestCommandImpl(
            execution = TestSessionExecution(appConfig = TestAppConfigService(mapOf("oid4vci.business-authorization.mode" to "ordinary"))),
            asBridge = NoOpAsBridge().apply { validatedTokenContext = token },
            deferredStore = store,
            sessionStore = sessions,
            notificationStore = object : com.sphereon.openid.oid4vci.issuer.store.NotificationStateStore {
                override suspend fun registerNotification(notificationId: String, protocolSessionId: String, instanceId: String, ttlSeconds: Long) = Ok(Unit)
                override suspend fun getNotificationIdentity(notificationId: String) = Ok(null)
                override suspend fun recordNotification(notificationId: String, event: com.sphereon.openid.oid4vci.common.model.CredentialNotificationEvent) = Ok(null)
            },
            clock = Clock.System,
            reExecutorFactory = DeferredPipelineReExecutorFactory(
                recipientIdentifierClaims = NoRecipientIdentifierClaims,
                deferredStore = store,
                sessionStore = sessions,
                attributeContributor = contributor,
                issuerConfigProvider = configuration,
                formatDispatch = DeferredPipelineReExecutorFactory.FormatDispatch(formatHandlers = setOf(handler)),
                lifecycleHook = object : com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook {},
            ),
        )
        val response = command.execute(com.sphereon.openid.oid4vci.issuer.command.HandleDeferredCredentialRequestArgs(
            accessToken = "test-token",
            deferredRequest = com.sphereon.openid.oid4vci.common.model.DeferredCredentialRequest(transactionId = "transaction"),
        ))
        return DeferredPreparedRun(response, store)
    }

    @Test
    fun sessionPinSurvivesSelectionDriftAndRejectsMissingOrMismatchedHistory() = runTest {
        val session = com.sphereon.openid.oid4vci.issuer.store.IssuanceSession(
            sessionId = "pin-session", instanceId = "instance", issuerId = "issuer", credentialConfigurationIds = listOf(config),
            status = com.sphereon.openid.oid4vci.issuer.store.IssuanceSessionStatus.OFFER_CREATED, createdAt = 0, expiresAt = 1,
            designSelections = mapOf(config to com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.Pinned(designId.toString(), 3)),
        )
        val designs = RecordingDesigns(listOf(record))
        assertTrue(resolveSessionIssuanceDesign(designs.service, session, tenant, config).isOk)
        assertEquals(listOf(ResolveCredentialDesignInput(designId = designId, designVersion = 3)), designs.resolved)
        assertEquals(0, designs.found)
        assertTrue(resolveSessionIssuanceDesign(designs.service, session.copy(designSelections = null), tenant, config).isErr)
        assertTrue(resolveSessionIssuanceDesign(designs.service, session, tenant, "other").isErr)
        val wrong = RecordingDesigns(listOf(record.copy(id = Uuid.random())))
        assertTrue(resolveSessionIssuanceDesign(wrong.service, session, tenant, config).isErr)
        val noDesign = session.copy(designSelections = mapOf(config to com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection.NoDesign))
        assertNull(resolveSessionIssuanceDesign(null, noDesign, tenant, config).value)
    }

}

/** No designated identifier claims: these tests do not exercise recipient binding. */
private val NoRecipientIdentifierClaims = object : RecipientIdentifierClaimsSource {
    override suspend fun designated(): List<RecipientIdentifierClaim> = emptyList()
}
