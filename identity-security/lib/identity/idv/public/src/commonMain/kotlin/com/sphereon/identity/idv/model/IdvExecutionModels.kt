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

package com.sphereon.identity.idv.model

import com.sphereon.attribute.flow.AttributeBag
import com.sphereon.attribute.flow.AttributePath
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.data.store.party.model.PartyType
import com.sphereon.identity.matching.model.IdentityMatch
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

@JsExportCompat
@Serializable
data class IdvSubjectRef(
    val ownerPartyId: String? = null,
    val identityId: String? = null,
    val targetPartyType: PartyType,
    val relationshipContext: PartyRelationshipRef? = null,
)

@JsExportCompat
@Serializable
data class PartyRelationshipRef(
    val organizationPartyId: String,
    val relationshipType: String,
)

@JsExportCompat
@Serializable
data class IdvExecutionContext(
    val tenantId: String,
    val subject: IdvSubjectRef,
    val availableAttributes: AttributeBag = AttributeBag.empty(),
    val entryPointType: IdvEntryPointType? = null,
    val triggerType: IdvTriggerType? = null,
    val workflowId: String? = null,
    val correlationId: String? = null,
)

@JsExportCompat
@Serializable
sealed interface IdvError {
    val message: String
    val nodeId: IdvNodeId?
}

@Serializable
data class DriverError(
    override val message: String,
    override val nodeId: IdvNodeId,
    val methodId: IdvMethodId,
    val providerErrorCode: String? = null,
    val retryable: Boolean = false,
    /** Why the step failed, in the stable failure vocabulary; null when the driver cannot say. */
    val reason: IdvFailureReason? = null,
) : IdvError

@Serializable
data class GraphEvaluationError(
    override val message: String,
    override val nodeId: IdvNodeId,
    val failedChildren: List<IdvNodeId> = emptyList(),
) : IdvError

/**
 * A run ended below a required level. [requiredIdentityAssurance]/[achievedIdentityAssurance] are
 * identity levels (null when none is required, or none was proven);
 * [requiredAuthenticationAssurance]/[achievedAuthenticationAssurance] are authentication levels.
 */
@Serializable
data class AssuranceError(
    override val message: String,
    override val nodeId: IdvNodeId? = null,
    val requiredIdentityAssurance: EidasAssuranceLevel? = null,
    val achievedIdentityAssurance: EidasAssuranceLevel? = null,
    val requiredAuthenticationAssurance: AuthAssuranceLevel? = null,
    val achievedAuthenticationAssurance: AuthAssuranceLevel? = null,
) : IdvError

@Serializable
data class ComplianceError(
    override val message: String,
    override val nodeId: IdvNodeId? = null,
    val regulation: TrustFrameworkType? = null,
    val violation: String,
) : IdvError

@Serializable
data class LifecycleError(
    override val message: String,
    override val nodeId: IdvNodeId? = null,
    val status: IdvExecutionStatus,
) : IdvError

@Serializable
data class MaterializationError(
    override val message: String,
    override val nodeId: IdvNodeId? = null,
    val failedRules: List<String> = emptyList(),
) : IdvError

/**
 * A step refused to act now because of a rate limit, such as a resend interval. The step stays where it was;
 * it can act again after [retryAfterMs]. As an `IdkError` it carries [CODE] and [RETRY_AFTER_MS_META].
 */
@Serializable
data class RateLimitError(
    override val message: String,
    override val nodeId: IdvNodeId? = null,
    val retryAfterMs: Long? = null,
) : IdvError {
    companion object {
        /** The `IdkError` code of a rate-limited step. */
        const val CODE: String = "IDV_RATE_LIMIT_ERROR"

        /** The `IdkError` meta key that holds [retryAfterMs]. */
        const val RETRY_AFTER_MS_META: String = "retryAfterMs"
    }
}

@Serializable
data class ConcurrencyError(
    override val message: String,
    override val nodeId: IdvNodeId? = null,
    val expectedVersion: Long,
    val actualVersion: Long,
) : IdvError

@JsExportCompat
@Serializable
data class IdvUseCaseDefinition(
    val id: IdvUseCaseId,
    val tenantId: String,
    val name: String,
    val description: String? = null,
    val enabled: Boolean = true,
    val target: IdvTargetPolicy,
    val triggers: List<IdvUseCaseTrigger>,
    val graph: IdvNode,
    val policy: IdvExecutionPolicy,
    val materializations: List<IdvMaterializationRule>,
    val userMessage: String? = null,
    val completionMessage: String? = null,
)

@JsExportCompat
@Serializable
data class IdvTargetPolicy(
    val associationType: IdentityAssociationType,
    val allowExistingIdentity: Boolean = true,
    val autoCreateParty: Boolean = true,
)

/**
 * How a run of a use case is proofed and how long it may take. What a run must reach is its target
 * ([IdvExecution.target]), resolved from assurance profiles when it starts, not part of the use case.
 *
 * - [etsiUseCase]: the ETSI TS 119 461 identity proofing use case the flow is tagged with, for example
 *   `9.2.4`; null for an untagged flow. Only a tagged run records a level of identity proofing.
 * - [targetLoip]: the level of identity proofing the tagged use case is aimed at.
 * - [proofingContext]: the identity proofing context of the purpose the run serves, when one is bound.
 */
@JsExportCompat
@Serializable
data class IdvExecutionPolicy(
    val sessionTtlSeconds: Int = 3600,
    val allowPartialCompletion: Boolean = false,
    val rateLimitPolicy: RateLimitPolicy? = null,
    val etsiUseCase: String? = null,
    val targetLoip: IdvLoip? = null,
    val proofingContext: IdvProofingContext? = null,
    /** Who a run proves; the proofing rules use it (an eID use case proves a natural person). */
    val applicant: IdvApplicantKind? = null,
    val territoryId: String? = null,
    /** Assurance a historical saved flow already demanded before its purpose used a profile. */
    val legacyAssuranceFloor: IdvAssuranceTarget? = null,
)

/**
 * The assurance requirement a run must meet, resolved from one or more assurance profiles by the
 * caller. The engine offers only the paths that can meet it, refuses a start when none can, and checks
 * it when the run completes.
 *
 * - [profileIds]: the profiles the target was made from; [primaryProfileId] is the strictest one.
 * - [identityAssurance]: the lowest identity assurance; [proofingLevel] the lowest level of identity
 *   proofing of an ETSI TS 119 461 use case the run meets; [useCases] the use cases (clause numbers)
 *   that count, empty for any. [useCasesConflict] is true when the profiles allowed no common use case.
 * - [authenticationAssurance]: the lowest authentication assurance; `aal3` needs a hardware-bound,
 *   phishing-resistant authenticator. [phishingResistant] asks for phishing-resistant authentication,
 *   [requiredAmr] for authentication method references (RFC 8176) the completed steps must produce.
 * - [applicantKind]: who the run must prove; [applicantKindConflict] is true when the profiles asked
 *   for different applicants.
 *
 * Age limits are not part of a target: a run meets them at the moment it completes.
 */
@JsExportCompat
@Serializable
data class IdvAssuranceTarget(
    @JsExportIgnoreCompat
    val profileIds: List<String> = emptyList(),
    val primaryProfileId: String? = null,
    val identityAssurance: EidasAssuranceLevel? = null,
    val authenticationAssurance: AuthAssuranceLevel? = null,
    val phishingResistant: Boolean = false,
    /** The authentication must use a device-bound, non-exportable key proven by attestation; separate from [authenticationAssurance]. */
    val hardwareBound: Boolean = false,
    @JsExportIgnoreCompat
    val requiredAmr: Set<String> = emptySet(),
    val proofingLevel: IdvLoip? = null,
    @JsExportIgnoreCompat
    val useCases: Set<String> = emptySet(),
    val useCasesConflict: Boolean = false,
    val applicantKind: IdvApplicantKind? = null,
    val applicantKindConflict: Boolean = false,
) {
    /** True when the target asks nothing. */
    val isEmpty: Boolean
        get() = identityAssurance == null && authenticationAssurance == null && !phishingResistant && !hardwareBound && requiredAmr.isEmpty() &&
            proofingLevel == null && useCases.isEmpty() && !useCasesConflict && applicantKind == null && !applicantKindConflict
}

/** A tenant profile resolved by the engine before the run began. */
@JsExportCompat
@Serializable
data class IdvNamedAssuranceTarget(
    val profileId: String,
    val target: IdvAssuranceTarget,
    val maxAuthAgeSeconds: Long? = null,
    val maxProofingAgeSeconds: Long? = null,
)

@JsExportCompat
@Serializable
data class RateLimitPolicy(
    val maxExecutionsPerHour: Int? = null,
    val maxExecutionsPerDay: Int? = null,
    val maxConcurrentExecutions: Int? = null,
    val perSubjectLimit: Boolean = true,
)

@JsExportCompat
@Serializable
data class IdvUseCaseTrigger(
    val entryPointType: IdvEntryPointType? = null,
    @JsExportIgnoreCompat
    val credentialTypes: Set<String>? = null,
    @JsExportIgnoreCompat
    val dcqlQueryIds: Set<String>? = null,
    @JsExportIgnoreCompat
    val credentialSetIds: Set<String>? = null,
    val attributePredicates: List<AttributePredicate>? = null,
    @JsExportIgnoreCompat
    val providerIds: Set<String>? = null,
    @JsExportIgnoreCompat
    val formIds: Set<String>? = null,
    val triggerType: IdvTriggerType? = null,
    val priority: Int = 0,
    @JsExportIgnoreCompat
    val customTags: Set<String>? = null,
)

@JsExportCompat
@Serializable
sealed interface IdvMaterializationRule

@Serializable
data class CreateIdentifiersMaterialization(
    val fromNodes: Set<IdvNodeId>? = null,
    val identifierFilter: Set<IdentifierType>? = null,
) : IdvMaterializationRule

@Serializable
data class CreateIdentityMatchMaterialization(
    val fromNodes: Set<IdvNodeId>? = null,
    val hashAlgorithm: JwaAlgorithm = JwaAlgorithm.HS256,
) : IdvMaterializationRule

@Serializable
data class CreateRelationshipMaterialization(
    val relationshipType: String,
    val sourceNodeId: IdvNodeId,
) : IdvMaterializationRule

@Serializable
data class CreateRegistrationMaterialization(
    val registrationType: String,
    val sourceNodeId: IdvNodeId,
    val jurisdictionCountry: String? = null,
) : IdvMaterializationRule

@Serializable
data class AttachEvidenceMaterialization(
    val fromNodes: Set<IdvNodeId>? = null,
) : IdvMaterializationRule

@Serializable
data class MarkVerifiedMaterialization(
    val role: String? = null,
    val forUseCaseId: IdvUseCaseId? = null,
) : IdvMaterializationRule

@JsExportCompat
@Serializable
data class IdvExecution(
    val executionId: IdvExecutionId,
    val useCaseId: IdvUseCaseId,
    val tenantId: String,
    val subject: IdvSubjectRef,
    val status: IdvExecutionStatus,
    @JsExportIgnoreCompat
    val nodeStates: Map<IdvNodeId, IdvNodeState>,
    val currentPendingActions: List<NodePendingAction>,
    val accumulatedAttributes: AttributeBag,
    val results: List<IdvNodeResult>,
    val errors: List<IdvError>,
    val pendingMaterializations: List<IdvMaterializationRule>,
    val version: Long,
    val createdAt: Instant,
    val expiresAt: Instant,
    val workflowId: String? = null,
    val correlationId: String? = null,
    /**
     * The method definitions the run uses, as they were when it started, in the form the method
     * definition store wrote them. Null when the store keeps no snapshots.
     */
    val methodSnapshot: JsonObject? = null,
    /** Identity assurance the completed steps reached; set when the run completes, null when no step gave identity evidence. */
    val achievedIdentityAssurance: EidasAssuranceLevel? = null,
    /** Authentication assurance the completed steps reached; set when the run completes, null when no step authenticated. */
    val achievedAuthenticationAssurance: AuthAssuranceLevel? = null,
    /** Whether the authentication the completed steps reached resists phishing; set when the run completes. */
    val achievedPhishingResistant: Boolean? = null,
    /**
     * The assurance the run must meet, as its caller resolved it from assurance profiles; null for none.
     * The run offers only the paths that can meet it.
     */
    val target: IdvAssuranceTarget? = null,
    /**
     * Whether the completed run met [target] (true when it has none); set when the run completes, null
     * before. A run that completes below its target fails.
     */
    val targetMet: Boolean? = null,
    /**
     * Level of identity proofing the completed run reached in its tagged use case; set when the run
     * completes, null for an untagged flow or when the use case was not met.
     */
    val achievedLoip: IdvLoip? = null,
    /** The tagged identity proofing use case the completed run met, for example `9.2.4`; null when none. */
    val achievedUseCase: String? = null,
    /** Why the run failed, when it failed for a reason of the failure vocabulary. */
    val failureReason: IdvFailureReason? = null,
    /** Where the applicant can contest a failed proofing; taken from the proofing context when the run starts. */
    val redressUri: String? = null,
    /** When the run reached a terminal status (completed, failed, expired or cancelled); null while it is open. */
    val completedAt: Instant? = null,
    @JsExportIgnoreCompat
    val namedAssuranceTargets: List<IdvNamedAssuranceTarget> = emptyList(),
    @JsExportIgnoreCompat
    val satisfiedAssuranceProfileIds: List<String> = emptyList(),
    /** Earliest completed step contributing to the authentication facts credited at settlement. */
    val authenticationAchievedAt: Instant? = null,
    /** Earliest completed step contributing to the identity proofing facts credited at settlement. */
    val identityProofedAt: Instant? = null,
)

/**
 * An action the person has to take for [nodeId]. [skipNodeId] names the node a skip request should
 * name when the person may skip this step: the node itself when it is optional, or the nearest
 * optional group around it; null when the step cannot be skipped.
 */
@JsExportCompat
@Serializable
data class NodePendingAction(
    val nodeId: IdvNodeId,
    val methodId: IdvMethodId,
    val action: IdvPendingAction,
    val skipNodeId: IdvNodeId? = null,
)

/**
 * What one completed step produced. [identityAssurance] is the standalone identity assurance the step
 * reached (only bound eID evidence has one) and [authenticationAssurance] the authentication assurance;
 * each is null when the step reached none (a contact check is no identity evidence, a form is no
 * authenticator). [phishingResistant] is true when the step's authentication resisted phishing, [hardwareBound] when
 * its authenticator was proven hardware-bound.
 *
 * [evidence] holds the identity evidence the step collected and validated, and [bindings] how evidence
 * (of this step or an earlier one, named by its id) was bound to the applicant. The levels of identity
 * proofing are computed over the evidence and bindings of the whole run. [audit] records how the step ran.
 */
@JsExportCompat
@Serializable
data class IdvNodeResult(
    val nodeId: IdvNodeId,
    val methodId: IdvMethodId,
    val identifiers: List<ResolvedIdentifier>,
    @JsExportIgnoreCompat
    val attributes: Map<AttributePath, JsonElement>,
    val identityAssurance: EidasAssuranceLevel?,
    val authenticationAssurance: AuthAssuranceLevel?,
    val phishingResistant: Boolean = false,
    /**
     * True only when the step's authenticator was proven hardware-bound: a trusted attestation of a model the policy
     * covers, never synced. A fact of its own, never inferred from [authenticationAssurance].
     */
    val hardwareBound: Boolean = false,
    @JsExportIgnoreCompat
    val amr: Set<AuthMethodReference>,
    val audit: IdvStepAudit,
    @JsExportIgnoreCompat
    val evidence: List<IdvEvidenceRecord> = emptyList(),
    @JsExportIgnoreCompat
    val bindings: List<IdvBindingRecord> = emptyList(),
    val trustFramework: TrustFrameworkType? = null,
    val evidenceStrength: EvidenceStrength? = null,
    val applicantPresence: IdvApplicantPresence? = null,
    val verifiedAttributesMetadata: VerifiedAttributesMetadata? = null,
)

@JsExportCompat
@Serializable
data class ResolvedIdentifier(
    val type: IdentifierType,
    val value: String,
    val verified: Boolean,
    /**
     * The identity level the identifier was proven at: set only when the step's evidence carries a level
     * of its own (an eID means bound to the applicant). Null for a verified contact address or a matched
     * record, which prove control or a match, not identity.
     */
    val identityAssurance: EidasAssuranceLevel? = null,
)

/**
 * How a step ran, for audit: the component ([provider]) and operation ([method]) that produced the
 * result, when, a hash of the upstream response and free metadata. Not identity evidence; see
 * [IdvEvidenceRecord] for that.
 */
@JsExportCompat
@Serializable
data class IdvStepAudit(
    val provider: String,
    val method: String,
    val timestamp: Instant,
    @JsExportIgnoreCompat
    val metadata: Map<String, JsonElement> = emptyMap(),
    val responseHash: String? = null,
)

@JsExportCompat
@Serializable
data class VerifiedAttributesMetadata(
    val trustFramework: TrustFrameworkType,
    val identityAssurance: EidasAssuranceLevel,
    val evidenceType: IdvEvidenceType,
    val verificationMethod: String,
)

@JsExportCompat
@Serializable
data class IdvExecutionResult(
    val executionId: IdvExecutionId,
    val status: IdvExecutionStatus,
    /** Identity assurance the run reached; null when no completed step gave identity evidence. */
    val identityAssurance: EidasAssuranceLevel?,
    /** Authentication assurance the run reached; null when no completed step authenticated. */
    val authenticationAssurance: AuthAssuranceLevel?,
    val phishingResistant: Boolean = false,
    @JsExportIgnoreCompat
    val combinedAmr: Set<AuthMethodReference>,
    val allIdentifiers: List<ResolvedIdentifier>,
    val allAttributes: AttributeBag,
    /** True when the run completed and met its target (or has none). */
    val targetMet: Boolean = false,
    val errors: List<IdvError>,
    val materializationStatus: IdvMaterializationResult? = null,
    /** Level of identity proofing reached in the flow's tagged use case; null when untagged or not met. */
    val loip: IdvLoip? = null,
    /** The tagged identity proofing use case the run met, for example `9.2.4`; null when none. */
    val useCase: String? = null,
    /** Why the run failed, when it failed for a reason of the failure vocabulary. */
    val failureReason: IdvFailureReason? = null,
    /** Where the applicant can contest a failed proofing, from the proofing context. */
    val redressUri: String? = null,
    @JsExportIgnoreCompat
    val satisfiedAssuranceProfileIds: List<String> = emptyList(),
)

@JsExportCompat
@Serializable
data class IdvMaterializationResult(
    val createdIdentifiers: List<String>,
    val createdMatches: List<String>,
    val createdRelationships: List<String>,
    val createdRegistrations: List<String>,
    val errors: List<MaterializationError> = emptyList(),
)

@JsExportCompat
@Serializable
data class CompiledIdvGraph(
    val rootNode: IdvNode,
    @JsExportIgnoreCompat
    val nodesById: Map<IdvNodeId, IdvNode>,
    val executionOrder: List<IdvNodeId>,
)

@JsExportCompat
@Serializable
data class IdvNodeDispatchResult(
    val execution: IdvExecution,
    val outcome: DispatchOutcome,
)

@JsExportCompat
@Serializable
data class IdvMaterializationProjection(
    val execution: IdvExecution,
    val materializationResult: IdvMaterializationResult,
    val createdMatches: List<IdentityMatch> = emptyList(),
)
