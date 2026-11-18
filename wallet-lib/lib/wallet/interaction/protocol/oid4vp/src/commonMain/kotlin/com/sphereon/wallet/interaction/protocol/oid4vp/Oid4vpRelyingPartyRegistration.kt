/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.openid.oid4vp.common.ClientIdScheme
import com.sphereon.openid.oid4vp.common.VerifierAttestationData
import com.sphereon.openid.oid4vp.common.toWrpRequestedCredential
import com.sphereon.openid.oid4vp.dcql.ClaimsPathPointer
import com.sphereon.openid.oid4vp.dcql.DcqlClaimQuery
import com.sphereon.openid.oid4vp.holder.ResolvedOid4vpRequest
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential
import com.sphereon.wallet.interaction.WalletBusinessWalletElements
import com.sphereon.wallet.interaction.WalletRegistrationAssessment
import com.sphereon.wallet.interaction.WalletRegistrationOutcome
import com.sphereon.wallet.interaction.WalletRelyingPartyCertificates
import com.sphereon.wallet.interaction.WalletVerifierInfoElement
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray

/** Private session key holding the registered subset a DISCLOSE_REGISTERED_SUBSET decision narrowed the request to. */
internal const val REGISTERED_SUBSET_PRIVATE_KEY: String = "relying_party.registered_subset"

private val X509_CLIENT_ID_SCHEMES = setOf(ClientIdScheme.X509_HASH, ClientIdScheme.X509_SAN_DNS, ClientIdScheme.X509_SAN_URI)

/**
 * The EUDI relying-party certificates of this request for the wallet's trust evaluation: the authenticated
 * request-object chain of an X.509 client identifier (the access certificate first), the `registration_cert`
 * elements of `verifier_info`, and the ADR 24 business wallet elements. Null when the request carries none.
 */
fun ResolvedOid4vpRequest.relyingPartyCertificates(): WalletRelyingPartyCertificates? {
    val accessChain =
        if (verifierInfo.clientIdValid && verifierInfo.clientIdScheme in X509_CLIENT_ID_SCHEMES) verifierInfo.requestObjectCertificateChain else emptyList()
    val businessWallet =
        verifierAttestations.orEmpty()
            .filter { it.format in WalletBusinessWalletElements.FORMATS }
            .map { element ->
                WalletVerifierInfoElement(
                    format = element.format,
                    data =
                        when (val data = element.data) {
                            is VerifierAttestationData.StringData -> JsonPrimitive(data.value)
                            is VerifierAttestationData.ObjectData -> data.value
                        },
                )
            }
    val certificates =
        WalletRelyingPartyCertificates(
            accessCertificateChain = accessChain,
            registrationCertificates = registrationCertificates.map { it.data },
            otherVerifierInfo = businessWallet,
            requestNonce = request.nonce,
            requestClientId = verifierInfo.clientId,
        )
    return certificates.takeUnless { it.isEmpty }
}

/** What each DCQL Credential Query asks for, keyed by its id, for the over-asking comparison. */
fun ResolvedOid4vpRequest.requestedCredentialsByRequirement(): Map<String, WrpRequestedCredential> =
    dcqlQuery?.credentials.orEmpty().associate { it.id to it.toWrpRequestedCredential() }

/** The registered subset of [assessment] for the requirements that ask for more than registered. */
internal fun registeredSubsetOf(assessment: WalletRegistrationAssessment): Map<String, List<List<JsonElement>>> =
    assessment.byRequirement
        .filterValues { it.outcome == WalletRegistrationOutcome.OUTSIDE_REGISTRATION }
        .keys
        .associateWith { assessment.registeredSubsetByRequirement[it].orEmpty() }

internal fun encodeRegisteredSubset(subset: Map<String, List<List<JsonElement>>>): String =
    JsonObject(subset.mapValues { (_, paths) -> JsonArray(paths.map(::JsonArray)) }).toString()

internal fun decodeRegisteredSubset(encoded: String?): Map<String, List<List<JsonElement>>>? =
    encoded?.let {
        runCatching {
            (Oid4vpWalletInteractionProtocolAdapter.json.parseToJsonElement(it) as JsonObject)
                .mapValues { (_, paths) -> paths.jsonArray.map { path -> path.jsonArray.toList() } }
        }.getOrNull()
    }

/**
 * This request narrowed to [subset]: a Credential Query with an empty subset is removed (and from credential sets),
 * one with a subset discloses only those claims. Queries outside [subset] are unchanged.
 */
fun ResolvedOid4vpRequest.withRegisteredSubset(subset: Map<String, List<List<JsonElement>>>?): ResolvedOid4vpRequest {
    val query = dcqlQuery ?: return this
    if (subset.isNullOrEmpty()) return this
    val credentials =
        query.credentials.mapNotNull { credential ->
            val paths = subset[credential.id] ?: return@mapNotNull credential
            if (paths.isEmpty()) return@mapNotNull null
            val claims =
                credential.claims?.filter { it.path.components in paths }?.takeIf { it.isNotEmpty() }
                    ?: paths.map { DcqlClaimQuery(path = ClaimsPathPointer(it)) }
            // Claim sets reference claim ids; any set naming a removed claim no longer applies.
            val keptIds = claims.mapNotNull { it.id }.toSet()
            credential.copy(
                claims = claims,
                claim_sets = credential.claim_sets?.filter { set -> set.all { it in keptIds } }?.takeIf { it.isNotEmpty() },
            )
        }
    val keptIds = credentials.map { it.id }.toSet()
    val credentialSets =
        query.credential_sets
            ?.map { set -> set.copy(options = set.options.filter { option -> option.all { it in keptIds } }) }
            ?.filter { it.options.isNotEmpty() }
            ?.takeIf { it.isNotEmpty() }
    return copy(dcqlQuery = query.copy(credentials = credentials, credential_sets = credentialSets))
}
