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

import com.sphereon.attribute.flow.AttributeBinding
import com.sphereon.attribute.flow.AttributePath
import com.sphereon.attribute.flow.InputFieldId
import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

/**
 * A node of a verification graph.
 *
 * - [optional]: the person may skip the node once it is reached. A skipped node counts as done for
 *   its parent and adds nothing to the levels of the run.
 * - [skipIfAttributePresent]: the node is skipped, the same way, when it is reached while the run
 *   already holds this attribute.
 * - [runOnlyIfAttributePresent]: the node is skipped, the same way, when it is reached while the run
 *   does not hold this attribute. Use it for a step that only applies once an earlier step produced
 *   the attribute, such as a sign-in with the factors of an account the run found.
 */
@JsExportCompat
@Serializable
sealed interface IdvNode {
    val nodeId: IdvNodeId
    val optional: Boolean
    val skipIfAttributePresent: AttributePath?
    val runOnlyIfAttributePresent: AttributePath?
}

@Serializable
data class MethodNode(
    override val nodeId: IdvNodeId,
    val methodId: IdvMethodId,
    val inputBindings: List<AttributeBinding> = emptyList(),
    val configOverrides: JsonObject? = null,
    override val skipIfAttributePresent: AttributePath? = null,
    override val runOnlyIfAttributePresent: AttributePath? = null,
    val displayOverride: IdvDisplay? = null,
    override val optional: Boolean = false,
) : IdvNode

@Serializable
data class SequenceNode(
    override val nodeId: IdvNodeId,
    val children: List<IdvNode>,
    override val optional: Boolean = false,
    override val skipIfAttributePresent: AttributePath? = null,
    override val runOnlyIfAttributePresent: AttributePath? = null,
    /** The name the flow gives this group; a page that offers its members as a choice shows it as the heading. */
    val displayOverride: IdvDisplay? = null,
) : IdvNode

@Serializable
data class ParallelNode(
    override val nodeId: IdvNodeId,
    val children: List<IdvNode>,
    val joinPolicy: JoinPolicy = JoinPolicy.All,
    val failurePolicy: FailurePolicy = FailurePolicy.FailFast,
    override val optional: Boolean = false,
    override val skipIfAttributePresent: AttributePath? = null,
    override val runOnlyIfAttributePresent: AttributePath? = null,
    /** The name the flow gives this group; a page that offers its members as a choice shows it as the heading. */
    val displayOverride: IdvDisplay? = null,
) : IdvNode

@Serializable
data class ChoiceNode(
    override val nodeId: IdvNodeId,
    val children: List<IdvNode>,
    val selectionPolicy: SelectionPolicy = SelectionPolicy.UserSelect,
    override val optional: Boolean = false,
    override val skipIfAttributePresent: AttributePath? = null,
    override val runOnlyIfAttributePresent: AttributePath? = null,
    /** The name the flow gives this group; a page that offers its members as a choice shows it as the heading. */
    val displayOverride: IdvDisplay? = null,
) : IdvNode

@Serializable
data class ThresholdNode(
    override val nodeId: IdvNodeId,
    val children: List<IdvNode>,
    val minimumSuccesses: Int,
    val failurePolicy: FailurePolicy = FailurePolicy.WaitForAll,
    override val optional: Boolean = false,
    override val skipIfAttributePresent: AttributePath? = null,
    override val runOnlyIfAttributePresent: AttributePath? = null,
    /** The name the flow gives this group; a page that offers its members as a choice shows it as the heading. */
    val displayOverride: IdvDisplay? = null,
) : IdvNode

@JsExportCompat
@Serializable
enum class JoinPolicy {
    All,
    Any,
    BestEffort,
}

@JsExportCompat
@Serializable
enum class SelectionPolicy {
    UserSelect,
    HighestAssurance,
    LowestCost,
    FirstAvailable,
}

@JsExportCompat
@Serializable
enum class FailurePolicy {
    FailFast,
    WaitForAll,
    ContinueOnFailure,
}

@JsExportCompat
@Serializable
data class IdvDisplay(
    val name: String,
    val description: String? = null,
    val iconUri: String? = null,
)

@JsExportCompat
@Serializable
sealed interface IdvNodeState {
    val nodeId: IdvNodeId
    val status: IdvNodeStatus
    val version: Long
}

@Serializable
data class PendingNodeState(
    override val nodeId: IdvNodeId,
    override val status: IdvNodeStatus = IdvNodeStatus.PENDING,
    override val version: Long = 0,
) : IdvNodeState

/**
 * A step waiting for the person or a provider. [attempts] counts the failed tries of the step so far
 * and [maxAttempts] is the most it allows; null when the step sets no limit.
 */
@Serializable
data class DispatchedNodeState(
    override val nodeId: IdvNodeId,
    override val status: IdvNodeStatus = IdvNodeStatus.DISPATCHED,
    override val version: Long,
    val pendingAction: IdvPendingAction,
    val driverState: JsonObject? = null,
    val dispatchedAt: Instant,
    val attempts: Int = 0,
    val maxAttempts: Int? = null,
) : IdvNodeState

@Serializable
data class CompletedNodeState(
    override val nodeId: IdvNodeId,
    override val status: IdvNodeStatus = IdvNodeStatus.COMPLETED,
    override val version: Long,
    val result: IdvNodeResult,
    val completedAt: Instant,
) : IdvNodeState

/**
 * A step that failed. [reason] is the stable failure reason, when known; [attempts] the tries made and
 * [maxAttempts] the most the step allowed (null when it set no limit).
 */
@Serializable
data class FailedNodeState(
    override val nodeId: IdvNodeId,
    override val status: IdvNodeStatus = IdvNodeStatus.FAILED,
    override val version: Long,
    val error: IdvError,
    val failedAt: Instant,
    val reason: IdvFailureReason? = null,
    val attempts: Int = 0,
    val maxAttempts: Int? = null,
) : IdvNodeState

@Serializable
data class SkippedNodeState(
    override val nodeId: IdvNodeId,
    override val status: IdvNodeStatus = IdvNodeStatus.SKIPPED,
    override val version: Long,
    val reason: String,
) : IdvNodeState

@Serializable
data class CancelledNodeState(
    override val nodeId: IdvNodeId,
    override val status: IdvNodeStatus = IdvNodeStatus.CANCELLED,
    override val version: Long,
    val cancelledAt: Instant,
    val reason: String? = null,
) : IdvNodeState

@JsExportCompat
@Serializable
sealed interface IdvPendingAction

@Serializable
data class RedirectAction(
    val url: String,
    val callbackRef: String,
    val expiresAt: Instant? = null,
) : IdvPendingAction

/**
 * A request the person's browser hands to the W3C Digital Credentials API:
 * `navigator.credentials.get({ digital: { requests } })`. The browser returns the wallet's response
 * to the page, which sends it back to the run as the step's callback data under
 * [RESPONSE_PARAMETER] (the `data.response` member of the credential, for OpenID4VP an encrypted
 * `dc_api.jwt` response). [redirect] is the same-step alternative for a wallet reached through a
 * link or QR code, set when the method allows both.
 */
@Serializable
data class DigitalCredentialsAction(
    val requests: List<DigitalCredentialsRequest>,
    val callbackRef: String,
    val expiresAt: Instant? = null,
    val redirect: RedirectAction? = null,
) : IdvPendingAction {
    companion object {
        /** Callback data key under which the page returns the wallet's response. */
        const val RESPONSE_PARAMETER: String = "response"
    }
}

/**
 * One entry of a Digital Credentials API request: the exchange [protocol] (for OpenID4VP
 * `openid4vp-v1-signed` or `openid4vp-v1-unsigned`) and its [data] (for the signed protocol
 * `{"request": "<signed request object>"}`).
 */
@JsExportCompat
@Serializable
data class DigitalCredentialsRequest(
    val protocol: String,
    val data: JsonObject,
) {
    companion object {
        const val PROTOCOL_OPENID4VP_SIGNED: String = "openid4vp-v1-signed"
        const val PROTOCOL_OPENID4VP_UNSIGNED: String = "openid4vp-v1-unsigned"
    }
}

@Serializable
data class UserInputAction(
    val form: InputFormDescriptor,
) : IdvPendingAction

@Serializable
data class PollAction(
    val nextCheckAt: Instant,
    val pollIntervalMs: Long = 5000,
) : IdvPendingAction

@Serializable
data class WaitForCallbackAction(
    val callbackRef: String,
    val expiresAt: Instant,
) : IdvPendingAction

@Serializable
data class CompletedAction(
    val result: IdvNodeResult,
) : IdvPendingAction

@JsExportCompat
@Serializable
data class InputFormDescriptor(
    val fields: List<InputField>,
    val submitLabel: String = "Submit",
)

@JsExportCompat
@Serializable
data class InputField(
    val id: InputFieldId,
    val label: String,
    val type: InputFieldType,
    val required: Boolean = true,
    val options: List<InputOption>? = null,
)

@JsExportCompat
@Serializable
enum class InputFieldType {
    TEXT,
    CODE,
    SELECT,
    HIDDEN,

    /**
     * Browser renders as `<input type="password">` so the value is masked on
     * screen and excluded from password-manager autofill on hostile origins.
     * The transport itself does not impose a different validation contract;
     * the driver is responsible for any server-side strength / breach checks.
     */
    PASSWORD,
}

@JsExportCompat
@Serializable
data class InputOption(
    val value: String,
    val label: String,
    val description: String? = null,
    val iconUri: String? = null,
)
