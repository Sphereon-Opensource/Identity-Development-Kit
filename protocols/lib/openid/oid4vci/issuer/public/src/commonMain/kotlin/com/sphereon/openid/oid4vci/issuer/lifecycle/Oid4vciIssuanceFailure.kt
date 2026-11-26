/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.lifecycle

import com.sphereon.core.api.log.Log
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.coroutines.cancellation.CancellationException

/**
 * The keys of the objects the issuer adds to the phase fields of an issuance. The lifecycle keeps the fields of every
 * phase with the issuance, so a later phase still reads what an earlier one added.
 */
object Oid4vciLifecycleFieldKeys {
    /** The Credential Offer as the Wallet receives it, as a JSON object (OID4VCI 1.0 Section 4.1.1). */
    const val OFFER: String = "oid4vci.offer"

    /** The Credential Offer URI handed to the End-User. */
    const val OFFER_URI: String = "oid4vci.offerUri"

    /** The Transaction Code of a Pre-Authorized Code offer. Absent when the offer has none. */
    const val TX_CODE: String = "oid4vci.txCode"

    /** Why the issuance ended without a Credential, as a JSON object; see [Oid4vciIssuanceFailure]. */
    const val FAILURE: String = "oid4vci.failure"
}

/** The issuer endpoint at which an issuance ended without a Credential. */
enum class Oid4vciFailureEndpoint(
    val value: String,
) {
    OFFER("offer"),
    AUTHORIZATION("authorization"),
    TOKEN("token"),
    CREDENTIAL("credential"),
    DEFERRED("deferred"),
    NOTIFICATION("notification"),
}

/**
 * Why an issuance ended without a Credential: the [endpoint], the protocol [error] code, its [errorDescription] and,
 * for a Wallet notification, the notification [event]. Absent members are left out of [toJson].
 */
data class Oid4vciIssuanceFailure(
    val endpoint: Oid4vciFailureEndpoint,
    val error: String? = null,
    val errorDescription: String? = null,
    val event: String? = null,
) {
    /** The failure as the JSON object stored under [Oid4vciLifecycleFieldKeys.FAILURE]. */
    fun toJson(): JsonObject =
        JsonObject(
            buildMap {
                put("endpoint", JsonPrimitive(endpoint.value))
                error?.takeIf { it.isNotBlank() }?.let { put("error", JsonPrimitive(it)) }
                errorDescription?.takeIf { it.isNotBlank() }?.let { put("errorDescription", JsonPrimitive(it.take(MAX_DESCRIPTION_LENGTH))) }
                event?.takeIf { it.isNotBlank() }?.let { put("event", JsonPrimitive(it)) }
            },
        )

    /** The phase fields of the [Oid4vciIssuancePhase.FAILED] phase. */
    fun toFields(): Map<String, JsonElement> = mapOf(Oid4vciLifecycleFieldKeys.FAILURE to toJson())

    companion object {
        /** The longest error description passed on; a longer one is cut. */
        const val MAX_DESCRIPTION_LENGTH: Int = 200
    }
}

/**
 * Records the [Oid4vciIssuancePhase.FAILED] phase for the issuance [correlationId] identifies, best effort.
 *
 * The Wallet's answer is decided before this runs and does not depend on it: an error the phase returns, and anything it
 * throws, is logged with its error code or type only and swallowed. Only cancellation propagates. The lifecycle decides
 * whether the same failure of the same issuance already ran; the issuer never records this phase for a failure of the
 * phase itself.
 */
suspend fun Oid4vciIssuanceLifecycleHook.reportIssuanceFailure(
    correlationId: String,
    protocolSessionId: String,
    failure: Oid4vciIssuanceFailure,
    credentialConfigurationId: String? = null,
) {
    try {
        val recorded =
            recordPhase(
                Oid4vciPhaseLifecycleArgs(
                    correlationId = correlationId,
                    protocolSessionId = protocolSessionId,
                    phase = Oid4vciIssuancePhase.FAILED,
                    credentialConfigurationId = credentialConfigurationId,
                    fields = failure.toFields(),
                ),
            )
        if (recorded.isErr) {
            Log.app().withTag(FAILURE_LOG_TAG).warn("OID4VCI_FAILED_PHASE_NOT_RECORDED endpoint=${failure.endpoint.value} code=${recorded.error.code}")
        }
    } catch (cancellation: CancellationException) {
        throw cancellation
    } catch (thrown: Throwable) {
        Log.app().withTag(FAILURE_LOG_TAG).warn("OID4VCI_FAILED_PHASE_NOT_RECORDED endpoint=${failure.endpoint.value} type=${thrown::class.simpleName}")
    }
}

private const val FAILURE_LOG_TAG: String = "Oid4vciIssuanceFailure"
