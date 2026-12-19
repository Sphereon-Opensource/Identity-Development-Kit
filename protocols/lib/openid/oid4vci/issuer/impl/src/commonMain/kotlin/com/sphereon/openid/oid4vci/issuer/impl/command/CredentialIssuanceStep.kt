/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.conf.PropertyResolver
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.credential.design.CredentialDesignService
import com.sphereon.data.store.credential.design.IssuanceDesignVersionSelector
import com.sphereon.data.store.credential.design.impl.mapper.Oid4vciDesignMapper
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.common.model.Oid4vciErrors
import com.sphereon.openid.oid4vci.issuer.bridge.ValidatedTokenContext
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.config.resolveCredentialClaimSources
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatingFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatorFactory
import com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformerFactory
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedContentValidator
import com.sphereon.openid.oid4vci.issuer.format.SdPolicy
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.hook.PreSigningReservation
import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaimsSource
import com.sphereon.openid.oid4vci.issuer.hook.SigningClaimOutcome
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciBusinessAuthorizationArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.authorizeIssuerBusinessAction
import com.sphereon.openid.oid4vci.issuer.impl.format.INVALID_PREPARED_CREDENTIAL
import com.sphereon.openid.oid4vci.issuer.impl.format.governedSdJwtApplicationClaims
import com.sphereon.openid.oid4vci.issuer.port.FinalClaimsAttestationPermitPort
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedProof
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid
import com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver
import com.sphereon.openid.oid4vci.issuer.spi.IssuerFederationEntityResolver
import com.sphereon.openid.oid4vci.issuer.store.DeferredCredentialFailureCode
import com.sphereon.openid.oid4vci.issuer.store.IssuanceDesignSelection
import com.sphereon.openid.oid4vci.issuer.store.IssuanceSession
import dev.zacsweers.metro.Provider
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * The signing claim of one execution, created per call and passed down, never kept on a command. [held] names the token
 * and reservation identity while this execution holds the claim. [delivered] turns true once a response carrying
 * credentials is returned to the caller. [spent] turns true once the session is marked issued; after that the claim is
 * never given back, because the credential exists.
 */
internal class SigningClaim {
    var held: Pair<String, String>? = null
    var delivered: Boolean = false
    var spent: Boolean = false
}

/**
 * Everything one signing step needs, resolved by the caller. [session] is null only for a wallet-initiated request that
 * has no issuance session. [verifiedProofs] is empty for a configuration without proofs, which signs one unbound
 * credential. [preIssueFields] is what the caller records on the `PRE_ISSUE` phase.
 *
 * [issuerInstanceId] names the issuer instance for the business authorization decision. A sessionless request resolves
 * it from its stored identity, so it cannot be read back from [session].
 *
 * [designSelection] is the immutable design pin of the session (or of a sessionless request). [preparedCredential] is
 * complete content that is signed as is; [attributes] are then only used for the mandatory-claim checks. [holderDid] is
 * the DID a deferred entry kept for binding a prepared credential. [beforeSigning] runs after every check and the
 * signing claim, immediately before the format handler: it returns false when another execution already claimed the
 * signing boundary, and nothing is then signed.
 */
internal data class CredentialIssuanceInput(
    val request: CredentialRequest,
    val configId: String,
    val configuration: CredentialConfigurationSupported,
    val expectedAudience: String,
    val tokenContext: ValidatedTokenContext,
    val session: IssuanceSession?,
    val attributes: Map<String, JsonElement>,
    val vcdmProperties: JsonObject,
    val credentialId: String?,
    val credentialSubjects: List<JsonObject>,
    val verifiedProofs: List<VerifiedProof>,
    val preIssueFields: Map<String, JsonElement>,
    val issuerInstanceId: String,
    val designSelection: IssuanceDesignSelection,
    val preparedCredential: JsonObject? = null,
    val bindHolderToCredentialSubject: Boolean = false,
    val holderDid: String? = null,
    val mode: IssuanceMode = IssuanceMode.IMMEDIATE,
    val beforeSigning: (suspend () -> IdkResult<Boolean, IdkError>)? = null,
    /**
     * The lifecycle correlation of a wallet-initiated request, whose pipeline session was created at the credential
     * request because there is no issuance session; with [protocolSessionId] it records `PRE_ISSUE` for it.
     */
    val lifecycleCorrelationId: String? = null,
    val protocolSessionId: String? = null,
)

/** Which caller runs the signing step. */
internal enum class IssuanceMode {
    /** The credential request: a claim that cannot be taken refuses the request. */
    IMMEDIATE,

    /** The deferred poll of a bound session: the usage token is already reserved and only the signing claim is taken. */
    DEFERRED_POLL,
}

internal sealed interface CredentialIssuanceOutcome {
    /** One envelope per stored proof, or one for an unbound credential. */
    data class Issued(
        val envelopes: List<CredentialEnvelope>,
        val reservationId: String?,
    ) : CredentialIssuanceOutcome

    /** A format handler asked for the issuance to complete later. */
    data object Deferred : CredentialIssuanceOutcome

    /** Poll mode only: another request holds the signing claim, so nothing was signed and the poll may try again. */
    data object SigningBusy : CredentialIssuanceOutcome

    /** Poll mode only: the signing claim was refused, so this transaction can never be signed. */
    data object SigningRefused : CredentialIssuanceOutcome

    /** Poll mode only: the pinned design or the prepared credential can never be issued; [failureCode] says why. */
    data class Unissuable(val failureCode: DeferredCredentialFailureCode) : CredentialIssuanceOutcome
}

/**
 * The one signing step both the credential endpoint and the deferred poll run: design, mandatory claims, signing
 * configuration, status list, federation identifier, business authorization, `PRE_ISSUE`, handler lookup, the
 * reservation of a bound invitation, and one credential per verified proof.
 *
 * It is not injected. The callers build it from the collaborators they already hold, so the immediate and the polled
 * credential cannot drift apart. What happens around the step (notification, session status, `POST_ISSUANCE`, persisting
 * a ready entry) stays with the caller.
 */
internal class CredentialIssuanceStep(
    private val issuerConfigProvider: Oid4vciIssuerConfigProvider,
    private val formatHandlers: Set<CredentialFormatHandler>,
    private val credentialDesignService: CredentialDesignService?,
    private val issuanceDesignVersionSelector: IssuanceDesignVersionSelector?,
    private val federationEntityResolver: IssuerFederationEntityResolver?,
    private val lifecycleHook: Oid4vciIssuanceLifecycleHook?,
    private val preSigningReservation: Provider<PreSigningReservation>?,
    private val recipientIdentifierClaims: RecipientIdentifierClaimsSource,
    private val tenantIdProvider: () -> String?,
    private val businessModeProvider: () -> String?,
    private val governedContentValidatorFactory: GovernedContentValidatorFactory? = null,
    private val governedCredentialTransformerFactory: GovernedCredentialTransformerFactory? = null,
    /** Resolves the controller URL of native Data Integrity credentials; null leaves it unset. */
    private val issuerControllerDocumentUrlResolver: IssuerControllerDocumentUrlResolver? = null,
    /** Optional neutral attestation permit port enforcing verified-source claim receipts before signing. */
    private val finalClaimsAttestationPermitPort: Provider<FinalClaimsAttestationPermitPort>? = null,
) {
    suspend fun issue(
        input: CredentialIssuanceInput,
        claim: SigningClaim,
    ): IdkResult<CredentialIssuanceOutcome, IdkError> {
        val configId = input.configId
        val session = input.session

        val polling = input.mode == IssuanceMode.DEFERRED_POLL
        val format = input.configuration.format
        val tenantId =
            tenantIdProvider()
                ?: return Err(IdkError.INVALID_STATE(message = "A tenant must be resolved before a credential is issued"))
        val resolvedDesign =
            resolveSelectedIssuanceDesign(credentialDesignService, input.designSelection, tenantId, format, governedContentValidatorFactory)
                .getOrElse { error ->
                    // A pin that no longer resolves can never be issued; an owner that is unavailable stays retryable.
                    if (polling &&
                        (error.category == com.sphereon.core.api.error.ErrorCategory.NOT_FOUND || error.code == INVALID_CREDENTIAL_CONFIGURATION)
                    ) {
                        return Ok(CredentialIssuanceOutcome.Unissuable(DeferredCredentialFailureCode.ISSUANCE_DESIGN_REBIND_REQUIRED))
                    }
                    return Err(error)
                }
        val governedValidation =
            prepareGovernedContent(credentialDesignService, input.designSelection, tenantId, format, governedContentValidatorFactory)
                .getOrElse { return Err(it) }
        val governedTransformer =
            prepareGovernedTransformer(credentialDesignService, input.designSelection, tenantId, format, governedCredentialTransformerFactory)
                .getOrElse { return Err(it) }

        val businessMode = businessModeProvider()
        if (businessMode != "ordinary" && businessMode != "required") {
            return Err(IdkError.FORBIDDEN_ERROR(message = "issuer_business_policy_not_configured"))
        }
        authorizeIssuerBusinessAction(
            required = businessMode == "required",
            args =
                Oid4vciBusinessAuthorizationArgs(
                    input.issuerInstanceId,
                    session?.sessionId,
                    session?.lifecycleCorrelationId,
                    configId,
                ),
            hook = lifecycleHook,
        ).getOrElse { return Err(it) }

        // PRE_ISSUE runs right before signing, after the credential request, and the claims its connectors add are
        // mapped into this credential: every claim check and the signature below see them. It adds claims; a claim the
        // credential request already settled (an owner's or the offer's claim included) keeps its value. A prepared
        // credential is complete content, so nothing is merged into it.
        val preIssueClaims = recordPreIssue(input).getOrElse { return Err(it) }
        val attributes =
            if (input.preparedCredential != null) input.attributes else preIssueClaims.filterKeys { it !in input.attributes } + input.attributes

        val designClaims = resolvedDesign?.design?.claims.orEmpty()
        val typedSd = format == CredentialFormat.SD_JWT_VC.value
        val sdPolicies: Map<String, SdPolicy> =
            if (typedSd && designClaims.isNotEmpty()) {
                typedSdPolicyProjection(designClaims, attributes)
                    ?: return if (polling) {
                        Ok(CredentialIssuanceOutcome.Unissuable(DeferredCredentialFailureCode.UNSUPPORTED_TYPED_SD_POLICY))
                    } else {
                        Err(unsupportedTypedSdPolicyError())
                    }
            } else {
                designIssuanceSdPolicies(designClaims)
            }
        val mandatoryClaims: Set<String> =
            designClaims
                .filter { it.mandatory }
                .map { claimPresentation -> Oid4vciDesignMapper.claimPathString(claimPresentation) }
                .toSet()

        val structuralSubject = supportsStructuralCredentialSubject(format) && designClaims.isNotEmpty()
        val missingMandatoryClaims =
            if (structuralSubject) {
                val subjects =
                    input.credentialSubjects.ifEmpty {
                        // Mandatory claims of a prepared credential are checked against its credentialSubject only.
                        input.preparedCredential?.let { preparedCredentialSubjects(it) ?: listOf(JsonObject(emptyMap())) }
                            ?: listOf(JsonObject(attributes))
                    }
                subjects.flatMap { subject ->
                    missingMandatoryTypedClaimPaths(designClaims.filter { it.mandatory }.map { it.path }, subject).map { it.toString() }
                }
            } else {
                missingMandatoryClaimPaths(mandatoryClaims, attributes)
            }
        if (typedSd && attributes.containsKey("ld") &&
            missingMandatoryTypedClaimPaths(designClaims.filter { it.mandatory }.map { it.path }, attributes).isNotEmpty()
        ) {
            return Err(IdkError.fromString(code = Oid4vciErrors.INVALID_CREDENTIAL_REQUEST, message = "missing mandatory VCLD claims"))
        }
        if (missingMandatoryClaims.isNotEmpty()) {
            return Err(
                IdkError.fromString(
                    code = Oid4vciErrors.INVALID_CREDENTIAL_REQUEST,
                    message = "missing mandatory claims: ${missingMandatoryClaims.joinToString()}",
                ),
            )
        }

        val signingConfig =
            issuerConfigProvider.signingConfigReloadingOnMiss(configId)
                ?: return Err(
                    IdkError.fromString(
                        code = INVALID_CREDENTIAL_CONFIGURATION,
                        message =
                            "Credential configuration '$configId' has no issuance signing configuration; " +
                                "refusing to issue without platform config",
                    ),
                )

        // Native HTTPS Data Integrity has a distinct, CID-resolvable controller identity, resolved from the server-owned
        // tenant/instance binding and never from the request. Proof audience and protocol URLs keep expectedAudience.
        val dataIntegrityControllerUrl =
            if (issuerControllerDocumentUrlResolver != null &&
                CredentialFormat.fromValue(format)?.isDataIntegrity == true &&
                signingConfig.signingKeyMode == SigningKeyMode.JwkThumbprint
            ) {
                issuerControllerDocumentUrlResolver.resolve().getOrElse { return Err(it) }
            } else {
                null
            }

        // A configuration that declares a status list whose binding cannot be resolved aborts the request: a credential
        // issued without its status claim can never be revoked.
        val statusListBinding = issuerConfigProvider.statusListBindingForIssuance(configId).getOrElse { return Err(it) }

        // A membership that cannot be determined refuses the request instead of issuing a credential that may lack the
        // federation content the profile requires. Resolved before any status entry is reserved.
        val federationEntityIdentifier =
            resolveIssuerFederationEntityIdentifier(federationEntityResolver, input.expectedAudience).getOrElse { return Err(it) }

        val handler =
            formatHandlers.firstOrNull { it.canHandle(input.request, input.configuration) }
                ?: return Err(IdkError.fromString(code = "unsupported_credential_format", message = "No format handler for format: ${input.configuration.format}"))
        if (governedValidation != null && handler !is GovernedContentValidatingFormatHandler) {
            return Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Selected format handler cannot validate governed content"))
        }
        if (session == null && handler.mayDefer) {
            return Err(IdkError.SERVICE_UNAVAILABLE_ERROR(message = "Deferred issuance without a durable issuance operation is unavailable"))
        }

        // Attributes handed to the format handler; a prepared credential carries its own content.
        var issuanceAttributes: Map<String, JsonElement> = if (input.preparedCredential != null) emptyMap() else attributes
        var handlerValidator: PreparedGovernedContentValidator? = governedValidation
        if (polling) {
            // A poll signs a frozen copy, and validates governed SD-JWT content before the non-retryable signing boundary
            // is claimed. The handler then gets a no-op validator, because these immutable values are already accepted.
            issuanceAttributes = Json.parseToJsonElement(JsonObject(issuanceAttributes).toString()) as JsonObject
            if (governedValidation != null && typedSd) {
                val claims = governedSdJwtApplicationClaims(issuanceAttributes, sdPolicies).getOrElse { return Err(it) }
                governedValidation.validate(claims).getOrElse { return Err(it) }
                handlerValidator = PreparedGovernedContentValidator { Ok(Unit) }
            }
        }

        // The one decision that a bound usage token yields one credential is taken here, atomically, before the signer runs.
        // It has two parts: the reservation of the token, which is never given back (not even when signing fails), and
        // the signing claim of this session, which the caller gives back only when no credential was delivered.
        val holderKeys = input.verifiedProofs.map { it.holderBindingKey }
        val boundUsageToken = session?.boundUsageToken
        val reservationId: String?
        if (input.mode == IssuanceMode.DEFERRED_POLL && boundUsageToken != null) {
            val polled =
                claimSigningAtPoll(boundUsageToken, session?.sessionId, holderKeys, preSigningReservation?.invoke())
                    .getOrElse { return Err(it) }
            when (polled.outcome) {
                SigningClaimOutcome.CLAIMED -> Unit
                SigningClaimOutcome.IN_PROGRESS -> return Ok(CredentialIssuanceOutcome.SigningBusy)
                SigningClaimOutcome.REFUSED -> return Ok(CredentialIssuanceOutcome.SigningRefused)
            }
            reservationId = polled.reservationId
        } else {
            reservationId =
                claimBeforeSigning(
                    boundUsageToken = boundUsageToken,
                    sessionId = session?.sessionId,
                    holderKeys = holderKeys,
                    principal = {
                        credentialRequestPrincipal(
                            input.tokenContext,
                            session?.authorizationPolicySnapshot,
                            issuanceGrantOf(session),
                            recipientIdentifierClaims.designated(),
                        )
                    },
                    reservation = preSigningReservation?.invoke(),
                ).getOrElse { return Err(it) }
        }
        if (reservationId != null) claim.held = boundUsageToken?.let { it to reservationId }

        input.beforeSigning?.let { claimBoundary ->
            if (!claimBoundary().getOrElse { return Err(it) }) return Ok(CredentialIssuanceOutcome.SigningBusy)
        }

        // Fail closed before claiming or signing if this credential configuration requires verified
        // authentic-source claims and no attestation permit port is wired.
        val requiredVerifiedClaimPaths =
            input.configuration.verifiedSourceClaimPaths.filter { it.isNotBlank() }.toSet()
        val resolvedPermitPort = finalClaimsAttestationPermitPort?.invoke()
        if (requiredVerifiedClaimPaths.isNotEmpty() && resolvedPermitPort == null) {
            return Err(
                IdkError.ILLEGAL_ARGUMENT_ERROR(
                    message = "Credential configuration '$configId' requires verified source claims $requiredVerifiedClaimPaths but no FinalClaimsAttestationPermitPort is configured",
                ),
            )
        }

        // A configuration without proofs signs one credential with no holder binding.
        val proofs: List<VerifiedProof?> = input.verifiedProofs.ifEmpty { listOf(null) }
        val results =
            coroutineScope {
                proofs
                    .mapIndexed { proofIndex, proof ->
                        async {
                            @OptIn(ExperimentalUuidApi::class)
                            val attestationOpId =
                                if (requiredVerifiedClaimPaths.isNotEmpty()) {
                                    "${session?.sessionId ?: input.tokenContext.subject}:$configId:$proofIndex:${Uuid.random()}"
                                } else {
                                    null
                                }
                            handler.issueCredential(
                                input.request,
                                IssuanceContext(
                                    subject = input.tokenContext.subject,
                                    clientId = input.tokenContext.clientId,
                                    issuerIdentifier = input.expectedAudience,
                                    dataIntegrityControllerUrl = dataIntegrityControllerUrl,
                                    issuerInstanceId = input.issuerInstanceId,
                                    credentialConfigurationId = configId,
                                    credentialConfiguration = input.configuration,
                                    holderBindingKey = proof?.holderBindingKey,
                                    holderIdentifier = proof?.holderIdentifier,
                                    holderKeyId = proof?.keyId,
                                    verifiedHolderDid = proof?.verifiedHolderDid,
                                    keyAttestation = proof?.keyAttestation,
                                    attributes = issuanceAttributes,
                                    vcdmProperties = input.vcdmProperties,
                                    credentialId = input.credentialId,
                                    credentialSubjects = input.credentialSubjects,
                                    preparedCredential = input.preparedCredential,
                                    bindHolderToCredentialSubject = input.bindHolderToCredentialSubject,
                                    holderDid = input.holderDid,
                                    governedContentValidator = handlerValidator,
                                    governedCredentialTransformer = governedTransformer,
                                    finalClaimsAttestationPermitPort =
                                        if (requiredVerifiedClaimPaths.isNotEmpty()) resolvedPermitPort else null,
                                    attestationOperationId = attestationOpId,
                                    requiredVerifiedClaimPaths = requiredVerifiedClaimPaths,
                                    issuanceSessionId = session?.sessionId ?: input.tokenContext.subject,
                                    tenantId = tenantId,
                                    sdPolicies = sdPolicies,
                                    mandatoryClaims = mandatoryClaims,
                                    signingKeyAlias = signingConfig.signingKeyAlias,
                                    signingKeyMode = signingConfig.signingKeyMode,
                                    signingVerificationMethodId = signingConfig.signingVerificationMethodId,
                                    dataIntegrityCryptosuite = signingConfig.dataIntegrityCryptosuite,
                                    signingX5c = signingConfig.signingX5c,
                                    issuanceClockSkewInSeconds = issuerConfigProvider.issuanceClockSkewInSeconds,
                                    // Null stays null: the format handler owns what an absent validity period means.
                                    expirationInDays = signingConfig.expirationInDays,
                                    statusListBinding = statusListBinding,
                                    federationEntityIdentifier = federationEntityIdentifier,
                                ),
                            )
                        }
                    }.awaitAll()
            }
        val envelopes =
            results.map { result ->
                result.getOrElse { error ->
                    // A refused prepared credential never becomes valid on a retry.
                    if (polling && error.code == INVALID_PREPARED_CREDENTIAL) {
                        return Ok(CredentialIssuanceOutcome.Unissuable(DeferredCredentialFailureCode.INVALID_PREPARED_CREDENTIAL))
                    }
                    return Err(error)
                }
            }

        // If any credential of the batch is deferred, the whole response is deferred. A claim taken above is not spent, so
        // the caller gives it back and the usage token stays reserved for the poll.
        if (envelopes.any { it.deferred }) return Ok(CredentialIssuanceOutcome.Deferred)
        return Ok(CredentialIssuanceOutcome.Issued(envelopes, reservationId))
    }

    /**
     * Records `PRE_ISSUE` for the issuance session, or for the pipeline session a wallet-initiated request created, and
     * returns the claims of this credential the lifecycle mapped from every connector output so far.
     */
    private suspend fun recordPreIssue(input: CredentialIssuanceInput): IdkResult<Map<String, JsonElement>, IdkError> {
        val session = input.session
        val correlationId = session?.lifecycleCorrelationId ?: input.lifecycleCorrelationId ?: return Ok(emptyMap())
        val protocolSessionId = session?.sessionId ?: input.protocolSessionId ?: return Ok(emptyMap())
        val hook = lifecycleHook ?: return Ok(emptyMap())
        val result =
            hook
                .recordPhase(
                    Oid4vciPhaseLifecycleArgs(
                        correlationId = correlationId,
                        protocolSessionId = protocolSessionId,
                        phase = Oid4vciIssuancePhase.PRE_ISSUE,
                        credentialConfigurationId = input.configId,
                        fields = input.preIssueFields,
                    ),
                ).getOrElse { return Err(it) }
        return Ok(result.attributes)
    }
}

/**
 * Merges the attributes a credential is signed with. Priority, lowest first: wallet-initiated configuration and the
 * authenticated user's claims (only when there is no [session]), configured claim sources, the session's pre-seeded
 * attributes, its accumulated attributes, then what the attribute contributor [contributed].
 */
internal suspend fun resolveMergedCredentialAttributes(
    session: IssuanceSession?,
    tokenContext: ValidatedTokenContext,
    configId: String,
    issuerConfigProvider: Oid4vciIssuerConfigProvider,
    propertyResolver: PropertyResolver?,
    issuerInstanceId: String?,
    contributed: Map<String, JsonElement>,
): IdkResult<Map<String, JsonElement>, IdkError> {
    val merged = mutableMapOf<String, JsonElement>()
    if (session == null) {
        // Wallet-initiated authorization-code flows have no issuer-created offer/session. Resolve attributes by
        // authenticated subject through the explicit config-backed source. A local AS login's UserInfo, surfaced only on
        // the issuer's explicit opt-in, overrides that baseline. Federated identity claims are never merged wholesale.
        merged.putAll(
            resolveConfiguredWalletInitiatedSubjectAttributes(
                propertyResolver = propertyResolver,
                subject = tokenContext.subject,
                credentialConfigurationId = configId,
                issuerInstanceId = issuerInstanceId,
            ).getOrElse { return Err(it) },
        )
        if (tokenContext.upstreamIssuer == null) {
            tokenContext.userinfoClaims?.let { merged.putAll(it) }
        }
    }
    // Federated identity claims reach the credential only where a claim definition of this credential configuration
    // names them as its source. Offer data still wins over them.
    merged.putAll(
        resolveCredentialClaimSources(
            sources = issuerConfigProvider.credentialClaimSources(configId).getOrElse { return Err(it) },
            token = tokenContext,
        ),
    )
    session?.preSeededAttributes?.let { merged.putAll(it) }
    session?.accumulatedAttributes?.let { merged.putAll(it) }
    merged.putAll(contributed)
    return Ok(merged)
}
