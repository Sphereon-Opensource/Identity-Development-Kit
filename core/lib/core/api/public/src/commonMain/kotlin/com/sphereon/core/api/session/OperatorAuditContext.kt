/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.core.api.session

import kotlinx.serialization.Serializable
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.coroutineContext

/**
 * Provenance of a submission. A reason supplied before token exchange has neither
 * subject nor client. Only the authenticated receiver fills them from a verified actor.
 * This is never an authentication credential or permission to act as the submitter.
 */
@Serializable
data class OperatorAuditTrail(
    val tenantId: String,
    val clientId: String?,
    val subject: String?,
    val reason: String,
    val ticketId: String? = null,
    val platformPartyId: String? = null,
) {
    init {
        require((clientId == null) == (subject == null))
        require(subject != null || platformPartyId == null)
    }

    override fun toString(): String = "OperatorAuditTrail([REDACTED])"
}

/** Request-supplied purpose, validated by the exchange layer. Holds no actor identity. */
abstract class PendingOperatorExchange(val reason: String, val ticketId: String?) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<PendingOperatorExchange>
}

/** Implemented by internal job envelopes, separate from user-supplied command arguments. */
interface OperatorAuditedInput {
    val tenantId: String
    val operatorAudit: OperatorAuditTrail?
}

/**
 * The audit actor and request purpose have independent lifetimes at HTTP ingress.
 * Use [forJob] to mask both when switching to a separately persisted submission.
 */
class OperatorAuditContext(private val trail: OperatorAuditTrail?) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<OperatorAuditContext> {
        private object NoPendingExchange : PendingOperatorExchange("", null)

        /** Reject mismatched provenance before any nested dispatch, even back to the original tenant. */
        fun forJob(tenantId: String?, trail: OperatorAuditTrail?): CoroutineContext =
            OperatorAuditContext(trail?.takeIf { !tenantId.isNullOrBlank() && it.tenantId == tenantId }) + NoPendingExchange

        suspend fun capture(tenantId: String?): OperatorAuditTrail? {
            if (tenantId.isNullOrBlank()) return null
            val submitted = coroutineContext[Key]?.trail
            if (submitted != null) return submitted.takeIf { it.tenantId == tenantId }
            val pending = coroutineContext[PendingOperatorExchange] ?: return null
            if (pending === NoPendingExchange) return null
            return OperatorAuditTrail(tenantId, null, null, pending.reason, pending.ticketId)
        }

        suspend fun current(): CoroutineContext {
            val audit = coroutineContext[Key] ?: OperatorAuditContext(null)
            val pending = coroutineContext[PendingOperatorExchange] ?: NoPendingExchange
            return audit + pending
        }
    }
}
