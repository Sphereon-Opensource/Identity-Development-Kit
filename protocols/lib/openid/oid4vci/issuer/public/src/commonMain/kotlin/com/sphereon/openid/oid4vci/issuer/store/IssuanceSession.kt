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

package com.sphereon.openid.oid4vci.issuer.store

import com.sphereon.core.api.http.callback.CallbackSigningAlgorithm
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import com.sphereon.openid.oid4vci.issuer.authorization.Oid4vciAuthorizationPolicySnapshot
import com.sphereon.openid.oid4vci.issuer.proof.VerifiedProof
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement

/** Canonical identity constraints shared by OID4VCI session producers and history events. */
object Oid4vciSessionIdentity {
    const val MAX_IDENTIFIER_LENGTH: Int = 190

    fun normalize(
        fieldName: String,
        value: String,
    ): String {
        val normalized = value.trim()
        require(normalized.isNotEmpty()) { "$fieldName must not be blank" }
        require(normalized.length <= MAX_IDENTIFIER_LENGTH) {
            "$fieldName must not exceed $MAX_IDENTIFIER_LENGTH characters"
        }
        return normalized
    }

    fun requireCanonical(
        fieldName: String,
        value: String,
    ) {
        require(value == normalize(fieldName, value)) { "$fieldName must not contain surrounding whitespace" }
    }
}

@JsExportCompat
@Serializable
data class IssuanceSession(
    val sessionId: String,
    val instanceId: String,
    val issuerId: String,
    val credentialConfigurationIds: List<String>,
    /** Exact persisted issuance-template resource used to create the offer. */
    val issuanceTemplateResourceId: String? = null,
    val issuerState: String? = null,
    val authorizationContextRef: String? = null,
    val status: IssuanceSessionStatus,
    val subject: String? = null,
    val clientId: String? = null,
    val credentialIdentifiers: List<String> = emptyList(),
    @JsExportIgnoreCompat
    val preSeededAttributes: Map<String, JsonElement>? = null,
    @JsExportIgnoreCompat
    val accumulatedAttributes: Map<String, JsonElement>? = null,
    /**
     * Opaque usage-token bound to this issuance (set when the offer was minted
     * from an invitation / redemption flow). Carried end-to-end so
     * post-issuance hooks can correlate the credential to its source without
     * the offer/issuance layers needing to understand invitation semantics.
     */
    val boundUsageToken: String? = null,
    /** Pre-authorized code for this issuance when the pre-auth flow was used. */
    val preAuthCode: String? = null,
    /**
     * Optional per-session allow-list narrowing which post-issuance hook
     * command IDs fire for this issuance. Null = no narrowing (the deployment-
     * level resolved set wins). Non-null = the hook dispatcher intersects
     * the deployment-level set with this list so a single batch / single
     * offer can scope hooks (test batch limiting to the consume hook,
     * audit-only batch skipping webhooks, etc.).
     */
    val postIssuanceHookAllowList: List<String>? = null,
    /** Webhook requested by the offer creator for issuance status notifications. */
    val callback: IssuanceSessionCallbackConfig? = null,
    /** Caller-controlled opaque correlation state. Never interpreted by the issuer. */
    val state: String? = null,
    /** Opaque join key returned by an issuer lifecycle extension. Null in the simple IDK issuer path. */
    val lifecycleCorrelationId: String? = null,
    /** Immutable AS/grant/profile snapshot retained for the complete authorization transaction. */
    @JsExportIgnoreCompat
    val authorizationPolicySnapshot: Oid4vciAuthorizationPolicySnapshot? = null,
    val createdAt: Long,
    val expiresAt: Long,
    /** Server-derived per-configuration selection. Null marks a pre-selection legacy session. */
    @JsExportIgnoreCompat
    val designSelections: Map<String, IssuanceDesignSelection>? = null,
    /**
     * Why a credential request ended the offer, set together with [IssuanceSessionStatus.FAILED] when the issuer refused a
     * credential no later request could get. Null for every other session, and for a failed session whose cause is not known.
     */
    val failureCause: IssuanceFailureCause? = null,
    /** Epoch milliseconds at which the issuer sent the credential response. Null until then. */
    val credentialIssuedAt: Long? = null,
    /**
     * True when the credential response carried a `notification_id`, so the wallet may report with
     * `credential_accepted` or `credential_failure` (OID4VCI 1.0 Section 11). The wallet need not report, and the
     * issuer never waits for it: [IssuanceSessionStatus.CREDENTIAL_ISSUED] is the success, and
     * [IssuanceSessionStatus.COMPLETED] records a `credential_accepted` that arrived afterwards.
     */
    val walletNotificationRequested: Boolean = false,
) {
    init {
        Oid4vciSessionIdentity.requireCanonical("protocolSessionId", sessionId)
        Oid4vciSessionIdentity.requireCanonical("instanceId", instanceId)
    }
}

/** Why the issuer refused a credential in a way that ends the offer. */
@JsExportCompat
@Serializable
enum class IssuanceFailureCause {
    /** The offer's own data cannot make the credential, for example a governed profile that cannot express the offered values. */
    OFFER_CONTENT,

    /**
     * The issuer's own configuration cannot make or sign the credential, for example a signing suite whose canonicalisation the
     * credential's JSON-LD contexts do not support. The offered data is not at fault.
     */
    ISSUER_CONFIGURATION,

    /**
     * The issuer sent the credential, and the wallet reported with a `credential_failure` notification (OID4VCI 1.0
     * Section 11) that it did not store it, for example because the credential did not verify at the wallet.
     */
    WALLET_REPORTED_FAILURE,
}

@Serializable
sealed interface IssuanceDesignSelection {
    @Serializable
    @kotlinx.serialization.SerialName("pinned")
    data class Pinned(val designId: String, val version: Int) : IssuanceDesignSelection
    @Serializable
    @kotlinx.serialization.SerialName("no_design")
    data object NoDesign : IssuanceDesignSelection
}

@JsExportCompat
@Serializable
data class IssuanceSessionCallbackConfig(
    val url: String,
    val statuses: List<IssuanceSessionStatus> = emptyList(),
    val includeIssuanceData: Boolean = false,
    /** Secret reference used to sign this session's callbacks. Absent means the registry default applies. */
    val secretRef: String? = null,
    val signing: CallbackSigningAlgorithm? = null,
)

@JsExportCompat
@Serializable
enum class IssuanceSessionStatus {
    OFFER_CREATED,
    OFFER_RECEIVED,
    TOKEN_REQUESTED,
    CREDENTIAL_REQUESTED,
    CREDENTIAL_ISSUED,
    DEFERRED,
    COMPLETED,
    EXPIRED,
    FAILED,
}

@JsExportCompat
@Serializable
data class DeferredCredentialEntry(
    val transactionId: String,
    val issuanceSessionId: String,
    val instanceId: String,
    val credentialConfigurationId: String,
    val status: DeferredCredentialStatus,
    val credentialResponse: JsonElement? = null,
    val credentialResponses: List<JsonElement>? = null,
    val notificationId: String? = null,
    val retryAfterSeconds: Int = 5,
    /**
     * Proofs the wallet presented and the issuer verified when the credential was deferred. A later poll signs
     * for these holder keys; without them the credential would carry no holder binding. Every deferral writes them;
     * the empty default lets an entry stored before they were kept still decode, so its disposition can be decided.
     */
    val verifiedProofs: List<VerifiedProof> = emptyList(),
    /** Epoch milliseconds. */
    val createdAt: Long,
    /** Epoch milliseconds. */
    val expiresAt: Long,
    val failureCode: DeferredCredentialFailureCode? = null,
    @JsExportIgnoreCompat
    val designSelection: IssuanceDesignSelection? = null,
    /**
     * The DID the holder proved at the original credential request (the DID of a DID `kid`, or the
     * `did:jwk` of the proof key), kept so that a re-executed deferred issuance can bind a prepared
     * credential to the holder. Never the raw key; null when the proof was not DID-bound or
     * did:jwk-derivable. Immutable after creation.
     */
    val holderDid: String? = null,
    /**
     * True when the deferral waits for an approval or an external decision about the pipeline session. Such an entry
     * is not re-executed by a poll until [releasedAt] is set by the issuance signal. False for every other deferral and
     * for entries stored before the flag existed: a poll of those re-runs the pipeline and may sign. Immutable after
     * creation.
     */
    val awaitsRelease: Boolean = false,
    /**
     * Epoch milliseconds at which the issuance signal released an entry that [awaitsRelease]. Set once, on a PENDING
     * entry, and never changed afterwards. The entry stays PENDING; the wallet's next call claims ISSUING and signs.
     */
    val releasedAt: Long? = null,
) {
    /** Whether a poll may re-run the pipeline and sign this entry: it does not wait for a release, or was released. */
    val isReleasedForSigning: Boolean get() = !awaitsRelease || releasedAt != null

    init {
        Oid4vciSessionIdentity.requireCanonical("protocolSessionId", issuanceSessionId)
        Oid4vciSessionIdentity.requireCanonical("instanceId", instanceId)
    }
}

@JsExportCompat
@Serializable
enum class DeferredCredentialFailureCode {
    UNSUPPORTED_TYPED_SD_POLICY,
    ISSUANCE_DESIGN_REBIND_REQUIRED,
    /** The prepared credential was refused by the format handler; the entry is terminal. */
    INVALID_PREPARED_CREDENTIAL,
    /** An approver or external decision denied the issuance, or its signing claim was refused; the entry is terminal. */
    CREDENTIAL_REQUEST_DENIED,
}

@JsExportCompat
@Serializable
enum class DeferredCredentialStatus {
    PENDING,
    /** A poll has claimed re-execution; after this point an external signing outcome is ambiguous. */
    ISSUING,
    READY,
    FAILED,
    EXPIRED,
    DELIVERED,
}
