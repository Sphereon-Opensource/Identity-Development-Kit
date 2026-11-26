/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.lifecycle

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.issuer.command.CreateCredentialOfferArgs
import com.sphereon.openid.oid4vci.issuer.config.CredentialIssuancePolicyConfig
import com.sphereon.openid.oid4vci.issuer.config.CredentialIssuancePolicyResolver
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceLifecycleHook
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuancePhase
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciOfferLifecycleArgs
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciPhaseLifecycleArgs
import com.sphereon.openid.oid4vci.common.model.CredentialOffer
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciFailureEndpoint
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciIssuanceFailure
import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciLifecycleFieldKeys
import com.sphereon.openid.oid4vci.issuer.lifecycle.reportIssuanceFailure
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray

@Inject
@SingleIn(SessionScope::class)
class OfferLifecycleInitializer(
    private val policyResolver: CredentialIssuancePolicyResolver? = null,
    private val lifecycleHook: Oid4vciIssuanceLifecycleHook? = null,
) {
    suspend fun validateGrants(args: CreateCredentialOfferArgs): IdkResult<Unit, IdkError> {
        val resolver = policyResolver ?: return Ok(Unit)
        for (configId in args.credentialConfigurationIds) {
            val violation = findGrantPolicyViolation(args, configId, resolver.resolve(configId))
            if (violation != null) return Err(violation)
        }
        return Ok(Unit)
    }

    suspend fun initializeLifecycle(args: CreateCredentialOfferArgs, protocolSessionId: String): IdkResult<String?, IdkError> {
        val hook = lifecycleHook ?: return Ok(null)
        val correlationId =
            hook
                .initializeOffer(
                    Oid4vciOfferLifecycleArgs(
                        issuerId = args.issuerId,
                        credentialConfigurationIds = args.credentialConfigurationIds,
                        preAuthorizedCodeGrant = args.preAuthorizedCodeGrant,
                        authorizationCodeGrant = args.authorizationCodeGrant,
                        txCodeRequired = args.txCodeRequired,
                        initialFields = args.combinedInitialLifecycleFields(args.preSeededAttributes.orEmpty()),
                        trustedContext = args.trustedContext,
                        boundUsageToken = args.boundUsageToken,
                    ),
                ).getOrElse { return Err(it) }
                .correlationId
                ?: return Ok(null)

        recordOfferPhase(args, correlationId, protocolSessionId, Oid4vciIssuancePhase.START)
        if (args.preAuthorizedCodeGrant) {
            recordOfferPhase(args, correlationId, protocolSessionId, Oid4vciIssuancePhase.PRE_AUTHORIZED)
        }
        // AUTHORIZATION is not an offer phase: it is recorded when the authorization server is about to issue the
        // authorization code for this offer, with the authenticated subject.
        return Ok(correlationId)
    }

    /**
     * Records the [Oid4vciIssuancePhase.OFFER_CREATED] phase once the [offer] and its [offerUri] exist, before they are
     * handed out. The phase fields are those of the offer phases plus the offer as the Wallet receives it, its URI and,
     * when the offer has one, the Transaction Code. Without a lifecycle or a [correlationId] nothing is recorded. An
     * error is the refusal of the offer.
     */
    suspend fun recordOfferCreated(
        args: CreateCredentialOfferArgs,
        correlationId: String?,
        protocolSessionId: String,
        offer: CredentialOffer,
        offerUri: String,
        txCode: String?,
    ): IdkResult<Unit, IdkError> {
        val hook = lifecycleHook ?: return Ok(Unit)
        if (correlationId == null) return Ok(Unit)
        val fields =
            args.toProtocolFields() +
                buildMap {
                    put(Oid4vciLifecycleFieldKeys.OFFER, OFFER_JSON.encodeToJsonElement(CredentialOffer.serializer(), offer))
                    put(Oid4vciLifecycleFieldKeys.OFFER_URI, JsonPrimitive(offerUri))
                    txCode?.takeIf { it.isNotEmpty() }?.let { put(Oid4vciLifecycleFieldKeys.TX_CODE, JsonPrimitive(it)) }
                }
        return hook
            .recordPhase(
                Oid4vciPhaseLifecycleArgs(
                    correlationId = correlationId,
                    protocolSessionId = protocolSessionId,
                    phase = Oid4vciIssuancePhase.OFFER_CREATED,
                    fields = fields,
                ),
            ).map { }
    }

    /** Records, best effort, that the offer of [correlationId] was refused after it was created ([refusal]). */
    suspend fun reportOfferRefused(
        correlationId: String?,
        protocolSessionId: String,
        refusal: IdkError,
    ) {
        val hook = lifecycleHook ?: return
        if (correlationId == null) return
        hook.reportIssuanceFailure(
            correlationId = correlationId,
            protocolSessionId = protocolSessionId,
            failure = Oid4vciIssuanceFailure(Oid4vciFailureEndpoint.OFFER, error = refusal.code, errorDescription = refusal.message.defaultMessage),
        )
    }

    private fun findGrantPolicyViolation(
        args: CreateCredentialOfferArgs,
        configId: String,
        policy: CredentialIssuancePolicyConfig,
    ): IdkError? {
        if (args.preAuthorizedCodeGrant && !policy.preAuthorizedCodeAllowed) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(
                message = "Pre-authorized code grant is not allowed for credential configuration '$configId'",
            )
        }
        if (args.authorizationCodeGrant && !policy.authorizationCodeAllowed) {
            return IdkError.ILLEGAL_ARGUMENT_ERROR(
                message = "Authorization code grant is not allowed for credential configuration '$configId'",
            )
        }
        return null
    }

    private suspend fun recordOfferPhase(
        args: CreateCredentialOfferArgs,
        correlationId: String,
        protocolSessionId: String,
        phase: Oid4vciIssuancePhase,
    ) {
        lifecycleHook
            ?.recordPhase(
                Oid4vciPhaseLifecycleArgs(
                    correlationId = correlationId,
                    protocolSessionId = protocolSessionId,
                    phase = phase,
                    fields = args.toProtocolFields(),
                ),
            )?.getOrElse { error(it.toString()) }
    }

    private fun CreateCredentialOfferArgs.toProtocolFields() =
        buildMap {
            put("oid4vci.issuerId", JsonPrimitive(issuerId))
            put(
                "oid4vci.credentialConfigurationIds",
                buildJsonArray { credentialConfigurationIds.forEach { add(it) } },
            )
            put("oid4vci.preAuthorizedCodeGrant", JsonPrimitive(preAuthorizedCodeGrant))
            put("oid4vci.authorizationCodeGrant", JsonPrimitive(authorizationCodeGrant))
            put("oid4vci.txCodeRequired", JsonPrimitive(txCodeRequired))
            boundUsageToken?.let { put("oid4vci.boundUsageToken", JsonPrimitive(it)) }
        }

    private fun CreateCredentialOfferArgs.combinedInitialLifecycleFields(subjectFields: Map<String, JsonElement>) =
        buildMap {
            putAll(subjectFields)
            putAll(initialLifecycleFields)
        }

    private companion object {
        /** Encodes the offer the way the offer endpoint serves it: members without a value are left out. */
        val OFFER_JSON: Json =
            Json {
                encodeDefaults = false
                ignoreUnknownKeys = true
            }
    }
}
