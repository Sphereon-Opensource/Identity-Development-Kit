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

import com.sphereon.attribute.flow.AttributePath
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.coroutineContext
import kotlin.time.Instant

// Identity proofing terms of ETSI TS 119 461 V2.1.1: evidence that is collected, validated and bound
// to the applicant. A level of identity proofing (LoIP) belongs to a whole identity proofing use case
// that a run met, never to a single step.

/**
 * The kind of person or organisation an identity proofing run is about (ETSI TS 119 461 "applicant").
 * [CONTACT] verifies a contact detail only and proves no identity.
 */
@JsExportCompat
@Serializable
enum class IdvApplicantKind {
    @SerialName("natural_person")
    NATURAL_PERSON,

    @SerialName("legal_person")
    LEGAL_PERSON,

    @SerialName("natural_person_representing_legal_person")
    NATURAL_PERSON_REPRESENTING_LEGAL_PERSON,

    @SerialName("contact")
    CONTACT,
}

/** Where the applicant is during proofing (ETSI TS 119 461 clause 3.1). */
@JsExportCompat
@Serializable
enum class IdvApplicantPresence {
    @SerialName("physical_presence")
    PHYSICAL_PRESENCE,

    @SerialName("attended_remote")
    ATTENDED_REMOTE,

    @SerialName("unattended_remote")
    UNATTENDED_REMOTE,
}

/** How a validation or binding was performed: by a person, by a machine, or by both. */
@JsExportCompat
@Serializable
enum class IdvOperationMode {
    @SerialName("manual")
    MANUAL,

    @SerialName("hybrid")
    HYBRID,

    @SerialName("automated")
    AUTOMATED,
}

/**
 * Level of identity proofing of ETSI TS 119 461: [BASELINE] gives a substantial and [EXTENDED] a high
 * level of confidence. Set only when a run met a tagged identity proofing use case.
 */
@JsExportCompat
@Serializable
enum class IdvLoip {
    @SerialName("baseline")
    BASELINE,

    @SerialName("extended")
    EXTENDED,
}

/**
 * Kind of identity evidence.
 *
 * - [EID_MEANS]: an electronic identification means (an eIDAS eID, an EUDI Wallet PID presented with
 *   its device binding verified, an upstream identity provider asserting an eID). Authoritative.
 * - [DIGITAL_IDENTITY_DOCUMENT]: an identity document read from its chip. Authoritative.
 * - [PHYSICAL_IDENTITY_DOCUMENT]: an identity document checked optically. Authoritative.
 * - [ATTESTATION]: an attestation of attributes (EAA, QEAA, PuB-EAA). Supplementary for a natural
 *   person; [IdvEvidenceRecord.qualified] marks a QEAA.
 * - [PROOF_OF_ACCESS]: the applicant showed control of a contact address, such as an email. Supplementary.
 * - [AUXILIARY_RECORD]: an attribute matched against a record the tenant holds. Supplementary.
 * - [TRUSTED_REGISTER]: an attribute matched against a trusted register. Supplementary.
 */
@JsExportCompat
@Serializable
enum class IdvEvidenceType {
    @SerialName("eid_means")
    EID_MEANS,

    @SerialName("digital_identity_document")
    DIGITAL_IDENTITY_DOCUMENT,

    @SerialName("physical_identity_document")
    PHYSICAL_IDENTITY_DOCUMENT,

    @SerialName("attestation")
    ATTESTATION,

    @SerialName("proof_of_access")
    PROOF_OF_ACCESS,

    @SerialName("auxiliary_record")
    AUXILIARY_RECORD,

    @SerialName("trusted_register")
    TRUSTED_REGISTER,
}

/**
 * Role of a piece of evidence. [AUTHORITATIVE] evidence can carry an identity level once validated and
 * bound; [SUPPLEMENTARY] evidence supports attributes and never sets a level.
 */
@JsExportCompat
@Serializable
enum class IdvEvidenceRole {
    @SerialName("authoritative")
    AUTHORITATIVE,

    @SerialName("supplementary")
    SUPPLEMENTARY,
}

/** How evidence was bound to the applicant (ETSI TS 119 461 clause 8.4). */
@JsExportCompat
@Serializable
enum class IdvBindingMethod {
    /** The applicant authenticated with the eID means that is the evidence. */
    @SerialName("eid_authentication")
    EID_AUTHENTICATION,

    /** The applicant proved control of the key the evidence is bound to. */
    @SerialName("holder_key")
    HOLDER_KEY,

    @SerialName("face_biometric")
    FACE_BIOMETRIC,

    @SerialName("face_manual")
    FACE_MANUAL,

    @SerialName("face_combined")
    FACE_COMBINED,

    @SerialName("legal_representation")
    LEGAL_REPRESENTATION,
}

/** One task of identity proofing (ETSI TS 119 461 clause 4.2). */
@JsExportCompat
@Serializable
enum class IdvTask {
    @SerialName("initiation")
    INITIATION,

    @SerialName("collection")
    COLLECTION,

    @SerialName("validation")
    VALIDATION,

    @SerialName("binding")
    BINDING,

    @SerialName("issuing")
    ISSUING,
}

/** Outcome of a revocation or status check of evidence. */
@JsExportCompat
@Serializable
enum class IdvStatusCheck {
    @SerialName("not_available")
    NOT_AVAILABLE,

    @SerialName("valid")
    VALID,

    @SerialName("revoked")
    REVOKED,

    @SerialName("unknown")
    UNKNOWN,
}

/** Where a record match looks a value up: a record the tenant holds, or a trusted register. */
@JsExportCompat
@Serializable
enum class IdvRecordMatchSource {
    @SerialName("auxiliary_record")
    AUXILIARY_RECORD,

    @SerialName("trusted_register")
    TRUSTED_REGISTER,
    ;

    /** The evidence type a successful match produces. */
    val evidenceType: IdvEvidenceType
        get() = when (this) {
            AUXILIARY_RECORD -> IdvEvidenceType.AUXILIARY_RECORD
            TRUSTED_REGISTER -> IdvEvidenceType.TRUSTED_REGISTER
        }
}

/** Why a step or run failed, in a stable vocabulary the applicant pages and audit can show. */
@JsExportCompat
@Serializable
enum class IdvFailureReason {
    @SerialName("evidence_unusable_quality")
    EVIDENCE_UNUSABLE_QUALITY,

    @SerialName("evidence_not_genuine")
    EVIDENCE_NOT_GENUINE,

    @SerialName("evidence_expired")
    EVIDENCE_EXPIRED,

    @SerialName("evidence_revoked")
    EVIDENCE_REVOKED,

    @SerialName("issuer_not_trusted")
    ISSUER_NOT_TRUSTED,

    @SerialName("document_type_not_accepted")
    DOCUMENT_TYPE_NOT_ACCEPTED,

    @SerialName("chip_clone_check_failed")
    CHIP_CLONE_CHECK_FAILED,

    @SerialName("pad_failed")
    PAD_FAILED,

    @SerialName("iad_failed")
    IAD_FAILED,

    @SerialName("face_mismatch")
    FACE_MISMATCH,

    @SerialName("attribute_mismatch")
    ATTRIBUTE_MISMATCH,

    @SerialName("review_rejected")
    REVIEW_REJECTED,

    @SerialName("review_disagreement")
    REVIEW_DISAGREEMENT,

    @SerialName("retries_exhausted")
    RETRIES_EXHAUSTED,

    @SerialName("provider_unavailable")
    PROVIDER_UNAVAILABLE,

    @SerialName("cancelled_by_applicant")
    CANCELLED_BY_APPLICANT,

    @SerialName("timeout")
    TIMEOUT,
}

/** Identifier of an evidence record, unique within a run. Bindings name the evidence they bind by it. */
@JsExportCompat
@Serializable
data class IdvEvidenceId(
    val value: String,
)

/** Identifier of a manual review task. */
@JsExportCompat
@Serializable
data class IdvReviewTaskId(
    val value: String,
)

/** Who issued or asserted the evidence: a document issuer, an eID scheme operator, an attestation provider. */
@JsExportCompat
@Serializable
data class IdvEvidenceIssuer(
    val id: String? = null,
    val name: String? = null,
    /** ISO 3166-1 alpha-2 country of the issuer, when known. */
    val country: String? = null,
)

/** The trust anchor that validated the issuer: a trust domain, one of its anchors, and the certificate used. */
@JsExportCompat
@Serializable
data class IdvTrustAnchorRef(
    val trustDomainId: String,
    val anchorId: String? = null,
    val certificateThumbprint: String? = null,
)

/** The component that performed a task: a provider instance, its kind and version. */
@JsExportCompat
@Serializable
data class IdvComponentRef(
    val type: String,
    val providerInstanceId: String? = null,
    val version: String? = null,
)

/**
 * How evidence was validated (ETSI TS 119 461 clause 8.3). [checks] names the checks performed, for
 * example `passive_authentication` or `active_authentication`.
 */
@JsExportCompat
@Serializable
data class IdvValidationResult(
    val typeAccepted: Boolean,
    val issuerTrusted: Boolean,
    /** Null when the evidence carries no signature to check. */
    val signatureValid: Boolean? = null,
    val withinValidity: Boolean,
    val statusCheck: IdvStatusCheck = IdvStatusCheck.NOT_AVAILABLE,
    val genuine: Boolean,
    @JsExportIgnoreCompat
    val checks: Set<String> = emptySet(),
    val mode: IdvOperationMode = IdvOperationMode.AUTOMATED,
    val reviewRef: IdvReviewTaskId? = null,
) {
    /** True when every check passed: accepted type, trusted issuer, a valid or absent signature, in validity, not revoked, genuine. */
    val passed: Boolean
        get() = typeAccepted && issuerTrusted && signatureValid != false && withinValidity &&
            statusCheck != IdvStatusCheck.REVOKED && genuine
}

/** Presentation attack detection outcome of a biometric binding. */
@JsExportCompat
@Serializable
data class IdvPadOutcome(
    val passed: Boolean,
    val evaluationRef: String? = null,
)

/** Injection attack detection outcome of a biometric binding, with the CEN/TS 18099 level the component is evaluated at. */
@JsExportCompat
@Serializable
data class IdvIadOutcome(
    val passed: Boolean,
    val level: Int? = null,
    val evaluationRef: String? = null,
)

/**
 * One piece of identity evidence collected in a run, with its validation. Only hashes of document
 * numbers are kept, never images.
 *
 * - [assertedLevel]: for [IdvEvidenceType.EID_MEANS], the eIDAS level of assurance of the eID means
 *   as its scheme or the asserting party states it.
 * - [scheme]: for [IdvEvidenceType.EID_MEANS], the eID scheme, for example `eudi_pid` or a notified scheme name.
 * - [qualified]: for [IdvEvidenceType.ATTESTATION], true for a qualified attestation (QEAA).
 * - [attributesValidated]: the attributes this evidence validated.
 */
@JsExportCompat
@Serializable
data class IdvEvidenceRecord(
    val id: IdvEvidenceId,
    val type: IdvEvidenceType,
    val role: IdvEvidenceRole,
    val validation: IdvValidationResult,
    val issuer: IdvEvidenceIssuer? = null,
    val documentType: DocumentType? = null,
    val documentNumberHash: String? = null,
    val issuedAt: Instant? = null,
    val validUntil: Instant? = null,
    val trustAnchorRef: IdvTrustAnchorRef? = null,
    val assertedLevel: EidasAssuranceLevel? = null,
    val scheme: String? = null,
    val qualified: Boolean = false,
    @JsExportIgnoreCompat
    val attributesValidated: Set<AttributePath> = emptySet(),
    val componentRef: IdvComponentRef? = null,
    @JsExportIgnoreCompat
    val tasks: Set<IdvTask> = emptySet(),
)

/**
 * How one piece of evidence ([evidenceId]) was bound to the applicant. Naming the evidence makes "the
 * same applicant" hold by construction: a binding only counts for the evidence it names.
 */
@JsExportCompat
@Serializable
data class IdvBindingRecord(
    val evidenceId: IdvEvidenceId,
    val method: IdvBindingMethod,
    val passed: Boolean,
    val mode: IdvOperationMode = IdvOperationMode.AUTOMATED,
    val presence: IdvApplicantPresence? = null,
    val score: Double? = null,
    val threshold: Double? = null,
    val pad: IdvPadOutcome? = null,
    val iad: IdvIadOutcome? = null,
    val componentRef: IdvComponentRef? = null,
)

/** One kind of evidence a method can produce, with its role. */
@JsExportCompat
@Serializable
data class IdvEvidenceProduction(
    val type: IdvEvidenceType,
    val role: IdvEvidenceRole,
)

/** Documents a proofing context accepts: a document type and the states that issue it (empty for any). */
@JsExportCompat
@Serializable
data class IdvAcceptedDocument(
    val documentType: DocumentType,
    @JsExportIgnoreCompat
    val issuingStates: List<String> = emptyList(),
)

/** What happens to proofing records and images, per proofing context. */
@JsExportCompat
@Serializable
data class IdvProofingRetention(
    /** Days a proofing record is kept after the run ends; null for the platform default. */
    val proofingRecordDays: Int? = null,
    /** True when document images may be kept with the proofing record; false deletes them once decided. */
    val imageRetention: Boolean = false,
    /** True when a copy of the identity document is kept. */
    val copyOfDocument: Boolean = false,
)

/**
 * The identity proofing context of a purpose (ETSI TS 119 461 clause 4.3): the rules a run for that
 * purpose follows besides its levels. Bound to a purpose next to its flow. Issuer trust comes from
 * [trustDomainIds]; the context never copies issuer trust.
 */
@JsExportCompat
@Serializable
data class IdvProofingContext(
    /** ISO 3166-1 alpha-2 jurisdiction the proofing serves, when one applies. */
    val jurisdiction: String? = null,
    /** Level of identity proofing a run must reach; null for none. */
    val requiredLoip: IdvLoip? = null,
    @JsExportIgnoreCompat
    val acceptedDocuments: List<IdvAcceptedDocument> = emptyList(),
    val retention: IdvProofingRetention? = null,
    /** Text the applicant consents to at initiation. */
    val consentText: String? = null,
    /** Where an applicant can contest a failed proofing. */
    val redressUri: String? = null,
    @JsExportIgnoreCompat
    val trustDomainIds: List<String> = emptyList(),
)

/**
 * The evidence and bindings a run collected so far, in run order, and the kind of applicant the run
 * proves ([applicant], null when the run's policy names none). A driver reads the applicant to give an
 * attestation its role: authoritative for a legal person, supplementary otherwise.
 */
@JsExportCompat
@Serializable
data class IdvRunEvidence(
    val evidence: List<IdvEvidenceRecord> = emptyList(),
    val bindings: List<IdvBindingRecord> = emptyList(),
    val applicant: IdvApplicantKind? = null,
) {
    /** The evidence with [id], or null. */
    fun find(id: IdvEvidenceId): IdvEvidenceRecord? = evidence.firstOrNull { it.id == id }

    /** The passed bindings of the evidence with [id]. */
    fun bindingsOf(id: IdvEvidenceId): List<IdvBindingRecord> = bindings.filter { it.evidenceId == id && it.passed }

    companion object {
        val EMPTY: IdvRunEvidence = IdvRunEvidence()
    }
}

/**
 * Gives a method driver the evidence and bindings the run collected before the current step, for
 * example a binding step that needs the document an earlier step read. The engine makes it available
 * for the duration of every driver call; outside a driver call it reads as empty.
 */
interface IdvEvidenceReader {
    suspend fun current(): IdvRunEvidence
}

/**
 * The run evidence as an element of the coroutine context. The engine runs each driver call inside
 * `withContext(IdvRunEvidenceElement(evidence))`; [CoroutineIdvEvidenceReader] reads it.
 */
class IdvRunEvidenceElement(
    val evidence: IdvRunEvidence,
) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<IdvRunEvidenceElement>
}

/** Reads the run evidence the engine placed in the current coroutine context. */
object CoroutineIdvEvidenceReader : IdvEvidenceReader {
    override suspend fun current(): IdvRunEvidence = coroutineContext[IdvRunEvidenceElement]?.evidence ?: IdvRunEvidence.EMPTY
}
