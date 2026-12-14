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
import com.sphereon.attribute.flow.AttributeBinding
import com.sphereon.attribute.flow.AttributePath
import com.sphereon.attribute.flow.InputFieldId
import com.sphereon.core.api.IdkResult
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import com.sphereon.data.store.party.model.IdentifierType
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/**
 * Marker contract for an IDV method node config. Open (non-sealed) so EDK method
 * modules (`vdx/edk/lib/identity/idv/method-*`) can ship their own definition data
 * classes next to the corresponding [IdvMethodDriver]. The IDK ships only the
 * built-in definitions whose drivers live in IDK ([OidcMethodDefinition],
 * [WalletMethodDefinition], [AttributeMatchMethodDefinition]); EDK email,
 * magic-link, password-reset, document, biometric, etc. ship theirs in EDK.
 *
 * Serialization: the engine reads/writes definitions through SqlDelight or in-memory
 * stores via [com.sphereon.identity.idv.store.IdvMethodDefinitionStore]; the
 * `kotlinx.serialization` polymorphic registry must be configured per deployment to
 * include every method module on the classpath. There is no automatic discovery —
 * method-module DI bindings register the driver, the deployment wires the
 * serialization module separately (see each method's KDoc).
 */
@JsExportCompat
interface IdvMethodDefinition {
    val id: IdvMethodId
    val type: IdvMethodType
    val enabled: Boolean
    val assurance: IdvAssuranceProfile
    val compliance: IdvComplianceProfile
}

/**
 * What a method can prove.
 *
 * - [maxIdentityAssurance]: the identity assurance a completed step reports at most. Ignored when
 *   [providesIdentityEvidence] is false.
 * - [maxAuthenticationAssurance]: the authentication assurance a completed step reports at most. Ignored when
 *   [providesAuthentication] is false.
 * - [providesIdentityEvidence]: false for steps that validate a contact or attribute, or only prove
 *   control of an authenticator; they add nothing to the identity assurance of a run.
 * - [providesAuthentication]: false for steps that are not an authenticator (email, form, record
 *   match); they add nothing to the authentication assurance of a run.
 * - [factors]: the authentication factor kinds a completed step proves.
 * - [authenticatorType]: the NIST SP 800-63B-4 authenticator type of the step, when it is one.
 * - [phishingResistant]: true when the step's authentication resists phishing.
 * - [selfAsserted]: true when the attributes a step produces are the person's own statements (a
 *   form). The engine records them as unverified.
 * - [evidenceProduced]: the kinds of identity evidence a completed step can collect, with their role.
 * - [bindingProduced]: the ways a completed step can bind evidence to the applicant.
 * - [requiresEvidence]: evidence that must already be on the path for the step's bindings to count
 *   (a face comparison needs a document to compare against).
 */
@JsExportCompat
@Serializable
data class IdvAssuranceProfile(
    val maxIdentityAssurance: EidasAssuranceLevel,
    val maxAuthenticationAssurance: AuthAssuranceLevel,
    @JsExportIgnoreCompat
    val amrCapabilities: Set<AuthMethodReference>,
    val providesIdentityEvidence: Boolean = true,
    val providesAuthentication: Boolean = true,
    @JsExportIgnoreCompat
    val factors: Set<IdvFactorKind> = emptySet(),
    val authenticatorType: IdvAuthenticatorType? = null,
    val phishingResistant: Boolean = false,
    /**
     * True when every authentication of the method proves a device-bound, non-exportable key by attestation (a passkey
     * method whose policy covers the model); separate from [maxAuthenticationAssurance], never derived from it.
     */
    val hardwareBound: Boolean = false,
    val selfAsserted: Boolean = false,
    @JsExportIgnoreCompat
    val evidenceProduced: List<IdvEvidenceProduction> = emptyList(),
    @JsExportIgnoreCompat
    val bindingProduced: Set<IdvBindingMethod> = emptySet(),
    @JsExportIgnoreCompat
    val requiresEvidence: Set<IdvEvidenceType> = emptySet(),
)

@JsExportCompat
@Serializable
data class IdvOutputProfile(
    @JsExportIgnoreCompat
    val producedIdentifierTypes: Set<IdentifierType>,
    @JsExportIgnoreCompat
    val producedAttributes: Set<AttributePath>,
)

@JsExportCompat
@Serializable
data class IdvComplianceProfile(
    @JsExportIgnoreCompat
    val regulatoryFrameworks: Set<TrustFrameworkType> = emptySet(),
    val trustFramework: TrustFrameworkType? = null,
    val evidenceStrength: EvidenceStrength? = null,
    val applicantPresence: IdvApplicantPresence? = null,
    val requiresExplicitConsent: Boolean = false,
    @JsExportIgnoreCompat
    val restrictedIdentifiers: Set<IdentifierType> = emptySet(),
    @JsExportIgnoreCompat
    val applicableTerritories: Set<String>? = null,
    @JsExportIgnoreCompat
    val territoryRestrictions: Map<String, TerritoryRestriction> = emptyMap(),
)

@JsExportCompat
@Serializable
data class TerritoryRestriction(
    val prohibited: Boolean = false,
    @JsExportIgnoreCompat
    val requiresLegalBasis: Set<IdentifierType> = emptySet(),
    @JsExportIgnoreCompat
    val additionalRequirements: Set<String> = emptySet(),
)

/**
 * Sign-in at an OpenID Connect provider with the authorization code flow and PKCE.
 *
 * [discoveryUrl] is the provider's OpenID configuration document, or its issuer identifier.
 * [clientId] is the client identifier registered at the provider; [clientSecretId] is the opaque
 * identifier of the client secret in the tenant's secret store, resolved when the code is exchanged.
 */
@Serializable
data class OidcMethodDefinition(
    override val id: IdvMethodId,
    override val type: IdvMethodType = IdvMethodType.OIDC,
    val scope: IdvMethodScope = IdvMethodScope.APP,
    val tenantId: String? = null,
    override val enabled: Boolean = true,
    val display: IdvDisplay,
    override val assurance: IdvAssuranceProfile,
    val output: IdvOutputProfile,
    override val compliance: IdvComplianceProfile = IdvComplianceProfile(),
    val discoveryUrl: String,
    val clientId: String,
    val clientSecretId: String,
    val scopes: Set<String> = setOf("openid"),
    val attributeMappings: List<AttributeMapping>,
    val subjectBinding: AttributeBinding,
    val requiredAttributes: Set<AttributePath> = emptySet(),
    val userInfoEnabled: Boolean = false,
    val userInfoAttributeMappings: List<AttributeMapping> = emptyList(),
    val tokenEndpointOverride: String? = null,
    val authorizationEndpointOverride: String? = null,
    val additionalParams: Map<String, String> = emptyMap(),
    val opaqueProviderSettings: JsonObject? = null,
    /** Optional space-separated `acr_values` sent on the outbound OIDC authorization redirect. */
    val acrValues: List<String> = emptyList(),
    /** Optional OIDC4IDA `claims` JSON object (e.g. `verified_claims`) sent on the outbound redirect. */
    val claimsRequest: JsonObject? = null,
) : IdvMethodDefinition

/**
 * A credential presentation over OpenID for Verifiable Presentations against a saved DCQL query.
 *
 * The verifier instance [verifierInstanceId] creates the request, derives its own client identifier,
 * validates the response and decides issuer trust through its trust domains; the method carries no
 * issuer list of its own. [credentialType] names the credential the query asks for (its `vct` or
 * doctype), [dcqlQuery] is the query JSON as it was when the run started, and [dcqlQueryId] the saved
 * query it came from, when there is one.
 */
@Serializable
data class WalletMethodDefinition(
    override val id: IdvMethodId,
    override val type: IdvMethodType = IdvMethodType.WALLET,
    val scope: IdvMethodScope = IdvMethodScope.APP,
    val tenantId: String? = null,
    override val enabled: Boolean = true,
    val display: IdvDisplay,
    override val assurance: IdvAssuranceProfile,
    val output: IdvOutputProfile,
    override val compliance: IdvComplianceProfile = IdvComplianceProfile(),
    val credentialType: String,
    val dcqlQuery: String,
    val dcqlQueryId: String? = null,
    /** Channels over which the wallet may be asked; see [WalletPresentationChannel]. */
    val presentationChannels: Set<WalletPresentationChannel> = setOf(WalletPresentationChannel.DC_API, WalletPresentationChannel.REDIRECT),
    /** Verifier instance that owns every OID4VP session created by this method. */
    val verifierInstanceId: String,
    val presentationDefinition: String? = null,
    val attributeMappings: List<AttributeMapping>,
    val requiredAttributes: Set<AttributePath> = emptySet(),
    val trustFramework: TrustFrameworkType? = null,
    val acceptedLoAs: Set<EidasAssuranceLevel>? = null,
) : IdvMethodDefinition

/**
 * A channel over which a wallet presentation is requested. [DC_API] is the W3C Digital Credentials API, in which
 * the browser authenticates the verifier's origin (phishing resistant); [REDIRECT] is an OpenID4VP request by
 * link or QR code, which is not.
 */
@JsExportCompat
@Serializable
enum class WalletPresentationChannel {
    @SerialName("dc_api")
    DC_API,

    @SerialName("redirect")
    REDIRECT,
}

/**
 * Looks an attribute gathered earlier up in [source] (an auxiliary record of the tenant or a trusted
 * register). A match is supplementary evidence of the [IdvRecordMatchSource.evidenceType] kind; it never
 * sets an identity level.
 */
@Serializable
data class AttributeMatchMethodDefinition(
    override val id: IdvMethodId,
    override val type: IdvMethodType = IdvMethodType.RECORD_MATCH,
    val source: IdvRecordMatchSource = IdvRecordMatchSource.AUXILIARY_RECORD,
    val scope: IdvMethodScope = IdvMethodScope.APP,
    val tenantId: String? = null,
    override val enabled: Boolean = true,
    val display: IdvDisplay,
    override val assurance: IdvAssuranceProfile,
    val output: IdvOutputProfile,
    override val compliance: IdvComplianceProfile = IdvComplianceProfile(),
    val identifierType: IdentifierType,
    val targetAttributeBinding: AttributeBinding,
    val hashBeforeLookup: Boolean = true,
) : IdvMethodDefinition

@JsExportCompat
@Serializable
data class AttributeMapping(
    val sourceAttribute: AttributePath,
    val targetAttribute: AttributePath,
    val identifierType: IdentifierType? = null,
    val required: Boolean = false,
)

@JsExportCompat
interface IdvMethodDriver {
    val methodType: IdvMethodType

    suspend fun dispatch(work: DispatchWork): IdkResult<DispatchOutcome, IdvError>

    suspend fun submit(work: SubmitWork): IdkResult<SubmitOutcome, IdvError>

    suspend fun callback(work: CallbackWork): IdkResult<CallbackOutcome, IdvError>

    suspend fun poll(work: PollWork): IdkResult<PollOutcome, IdvError>

    suspend fun cancel(work: CancelWork): IdkResult<CancelOutcome, IdvError>
}

@JsExportCompat
@Serializable
data class DispatchWork(
    val executionId: IdvExecutionId,
    val nodeId: IdvNodeId,
    val methodDefinition: IdvMethodDefinition,
    val resolvedAttributes: AttributeBag,
    val callbackBaseUrl: String,
)

@JsExportCompat
@Serializable
sealed interface DispatchOutcome

@Serializable
data class PendingDispatch(
    val action: IdvPendingAction,
) : DispatchOutcome

@Serializable
data class ImmediateResult(
    val result: IdvNodeResult,
) : DispatchOutcome

@JsExportCompat
@Serializable
data class SubmitWork(
    val executionId: IdvExecutionId,
    val nodeId: IdvNodeId,
    val methodDefinition: IdvMethodDefinition,
    @JsExportIgnoreCompat
    val input: Map<InputFieldId, JsonElement>,
    val driverState: JsonObject? = null,
)

@JsExportCompat
@Serializable
sealed interface SubmitOutcome

@Serializable
data class SubmitComplete(
    val result: IdvNodeResult,
) : SubmitOutcome

@Serializable
data class SubmitPending(
    val action: IdvPendingAction,
) : SubmitOutcome

@Serializable
data class SubmitFailed(
    val error: IdvError,
) : SubmitOutcome

@JsExportCompat
@Serializable
data class CallbackWork(
    val executionId: IdvExecutionId,
    val nodeId: IdvNodeId,
    val methodDefinition: IdvMethodDefinition,
    @JsExportIgnoreCompat
    val callbackData: Map<String, String>,
    val driverState: JsonObject? = null,
)

@JsExportCompat
@Serializable
sealed interface CallbackOutcome

@Serializable
data class CallbackComplete(
    val result: IdvNodeResult,
) : CallbackOutcome

@Serializable
data class CallbackPending(
    val action: IdvPendingAction,
) : CallbackOutcome

@Serializable
data class CallbackFailed(
    val error: IdvError,
) : CallbackOutcome

@JsExportCompat
@Serializable
data class PollWork(
    val executionId: IdvExecutionId,
    val nodeId: IdvNodeId,
    val methodDefinition: IdvMethodDefinition,
    val driverState: JsonObject? = null,
)

@JsExportCompat
@Serializable
sealed interface PollOutcome

@Serializable
data class PollComplete(
    val result: IdvNodeResult,
) : PollOutcome

@Serializable
data class PollPending(
    val action: PollAction,
) : PollOutcome

@Serializable
data class PollFailed(
    val error: IdvError,
) : PollOutcome

@JsExportCompat
@Serializable
data class CancelWork(
    val executionId: IdvExecutionId,
    val nodeId: IdvNodeId,
    val methodDefinition: IdvMethodDefinition,
    val driverState: JsonObject? = null,
)

@JsExportCompat
@Serializable
sealed interface CancelOutcome

@Serializable
data class CancelAcknowledged(
    val cleanedUp: Boolean,
) : CancelOutcome
