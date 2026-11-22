/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.openid.oid4vci.common.issuerInfoRegistrationCertificates
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.common.providesAttestation
import com.sphereon.trust.eudi.wrp.WrpCredential
import com.sphereon.trust.eudi.wrp.WrpCredentialMeta
import com.sphereon.wallet.interaction.WalletRegisteredCredential
import com.sphereon.wallet.interaction.acceptedRegistrations
import com.sphereon.wallet.interaction.eudiContext
import com.sphereon.wallet.interaction.WalletRelyingPartyCertificates
import com.sphereon.wallet.interaction.WalletRelyingPartyEvidence
import com.sphereon.wallet.interaction.WalletRelyingPartyPolicy
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlin.time.Instant

/**
 * The issuer's EUDI relying-party certificates from its signed metadata (ETSI TS 119 472-3): the `x5c` of the
 * metadata JWS (the issuer's access certificate first) and the `registration_cert` elements of `issuer_info`. The
 * holder verified the JWS before handing the metadata over. Null when the metadata carries neither.
 */
fun CredentialIssuerMetadata.relyingPartyCertificates(): WalletRelyingPartyCertificates? {
    val chain = signedMetadata?.let(::protectedHeaderX5c).orEmpty()
    val certificates =
        WalletRelyingPartyCertificates(
            accessCertificateChain = chain,
            registrationCertificates = issuerInfoRegistrationCertificates,
        )
    return certificates.takeUnless { it.isEmpty }
}

/** The outcome of the issuance registration check (plan: issuance steps 6 and 7). */
enum class Oid4vciIssuerRegistrationOutcome {
    /** An accepted registration certificate lists every offered credential type in `provides_attestations`. */
    REGISTERED,

    /** No accepted registration certificate, or the offered types are not all registered: warn. */
    WARN,

    /** As [WARN], but the wallet provider policy makes it a hard stop. */
    REFUSE,
}

/**
 * Checks the offered credential configurations against the accepted registration certificates of [evidence]. An
 * accepted certificate is already bound to the issuer's access certificate (`sub`), so this checks that one of them
 * lists every offered type in `provides_attestations`.
 */
fun issuerRegistrationOutcome(
    evidence: WalletRelyingPartyEvidence?,
    offered: Map<String, CredentialConfigurationSupported>,
    policy: WalletRelyingPartyPolicy,
    now: Instant,
): Oid4vciIssuerRegistrationOutcome {
    val covered =
        offered.isNotEmpty() &&
            evidence?.acceptedRegistrations.orEmpty().any { registration ->
                offered.values.all { configuration -> registration.providesAttestations.any { it.toWrpCredential().providesAttestation(configuration) } }
            }
    return when {
        covered -> Oid4vciIssuerRegistrationOutcome.REGISTERED
        evidence?.eudiContext != true -> Oid4vciIssuerRegistrationOutcome.WARN
        policy.registrationMandatory(now) -> Oid4vciIssuerRegistrationOutcome.REFUSE
        else -> Oid4vciIssuerRegistrationOutcome.WARN
    }
}

private fun WalletRegisteredCredential.toWrpCredential(): WrpCredential =
    WrpCredential(format = format, meta = WrpCredentialMeta(vctValues = vctValues.ifEmpty { null }, doctypeValue = doctype))

private val headerJson = Json { ignoreUnknownKeys = true }

private fun protectedHeaderX5c(jws: String): List<String> =
    runCatching {
        val header = headerJson.parseToJsonElement(jws.trim().substringBefore('.').decodeFrom(Encoding.BASE64URL).decodeToString()) as JsonObject
        (header["x5c"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
    }.getOrDefault(emptyList())
