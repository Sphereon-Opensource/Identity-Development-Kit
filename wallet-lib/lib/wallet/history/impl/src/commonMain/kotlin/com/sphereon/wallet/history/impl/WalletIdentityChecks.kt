/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.SessionScopedCommandRegistry
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.core.x509.certificateFromDer
import com.sphereon.did.resolver.ResolveDidArgs
import com.sphereon.did.resolver.ResolveDidCommand
import com.sphereon.wallet.history.WalletIdentityCheckExecutor
import com.sphereon.wallet.history.WalletIdentityCheckKind
import com.sphereon.wallet.history.WalletIdentityCheckPathElement
import com.sphereon.wallet.history.WalletIdentityCheckRequest
import com.sphereon.wallet.history.WalletIdentityCheckResult
import com.sphereon.wallet.history.WalletIdentityCheckResultStore
import com.sphereon.wallet.history.WalletIdentityCheckRow
import com.sphereon.wallet.history.WalletIdentityCheckSection
import com.sphereon.wallet.history.WalletIdentityCheckVerdict
import com.sphereon.wallet.history.WalletPartyIdentifierTypes
import com.sphereon.wallet.history.certificate
import com.sphereon.wallet.history.WalletPartySourceStore
import com.sphereon.wallet.interaction.WalletCounterpartyClientAuthentication
import com.sphereon.wallet.interaction.WalletCounterpartyRole
import com.sphereon.wallet.interaction.WalletCounterpartySummary
import com.sphereon.wallet.interaction.WalletCounterpartyTrustRequest
import com.sphereon.wallet.interaction.WalletCounterpartyTrustResolver
import com.sphereon.wallet.interaction.WalletCounterpartyTrustSummary
import com.sphereon.wallet.interaction.WalletProtocol
import com.sphereon.wallet.interaction.WalletTrustChainLinks
import com.sphereon.wallet.interaction.WalletTrustStatus
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlin.time.Clock

/**
 * Runs identity checks on a contact's identifiers and keeps the last result of each. Checks run
 * when a contact's identity view opens and on demand; nothing schedules them.
 */
class WalletIdentityCheckService(
    private val executors: Set<WalletIdentityCheckExecutor>,
    private val results: WalletIdentityCheckResultStore,
    private val partySources: WalletPartySourceStore,
    private val clock: Clock = Clock.System,
) {
    suspend fun run(
        walletUnitId: String,
        partyId: String,
        identifierType: String,
        identifier: String,
        kind: WalletIdentityCheckKind,
    ): IdkResult<WalletIdentityCheckResult, IdkError> {
        val contact = partySources.get(walletUnitId, partyId).getOrElse { return Err(it) }
            ?: return Err(IdkError.NOT_FOUND_ERROR(resource = "wallet_contact:$partyId"))
        if (contact.identifiers.none { it.type == identifierType && it.value == identifier }) {
            return Err(IdkError.NOT_FOUND_ERROR(message = "wallet_identity_check_identifier_not_of_contact"))
        }
        val chain =
            contact.sources
                .firstOrNull { it.kind.certificate && it.subjectIdentifier == identifier }
                ?.certificateChain
                .orEmpty()
        val roles = contact.identifiers.filter { it.value == identifier }.mapNotNull { it.role }.toSet()
        val request = WalletIdentityCheckRequest(walletUnitId, kind, identifierType, identifier, partyId, chain, roles)
        val executor = executors.firstOrNull { it.kind == kind && it.supports(request) }
        val result =
            if (executor == null) {
                unavailable(request, "identity_check.unsupported", clock.now().epochSeconds)
            } else {
                try {
                    executor.run(request).getOrElse { error -> unavailable(request, "identity_check.failed", clock.now().epochSeconds, error.code) }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Exception) {
                    unavailable(request, "identity_check.failed", clock.now().epochSeconds, failure::class.simpleName)
                }
            }
        return results.put(result.copy(partyId = partyId))
    }

    /** Runs every supported check of every identifier of the contact, as when its identity view opens. */
    suspend fun runAll(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<List<WalletIdentityCheckResult>, IdkError> {
        val contact = partySources.get(walletUnitId, partyId).getOrElse { return Err(it) } ?: return Ok(emptyList())
        val out = mutableListOf<WalletIdentityCheckResult>()
        for (identifier in contact.identifiers) {
            val chain =
                contact.sources
                    .firstOrNull { it.kind.certificate && it.subjectIdentifier == identifier.value }
                    ?.certificateChain
                    .orEmpty()
            for (kind in WalletIdentityCheckKind.entries) {
                val probe = WalletIdentityCheckRequest(walletUnitId, kind, identifier.type, identifier.value, partyId, chain)
                if (executors.none { it.kind == kind && it.supports(probe) }) continue
                out += run(walletUnitId, partyId, identifier.type, identifier.value, kind).getOrElse { return Err(it) }
            }
        }
        return Ok(out)
    }

    suspend fun list(
        walletUnitId: String,
        partyId: String,
    ): IdkResult<List<WalletIdentityCheckResult>, IdkError> = results.listForParty(walletUnitId, partyId)
}

private fun unavailable(
    request: WalletIdentityCheckRequest,
    summary: String,
    at: Long,
    errorCode: String? = null,
): WalletIdentityCheckResult =
    WalletIdentityCheckResult(
        walletUnitId = request.walletUnitId,
        kind = request.kind,
        identifierType = request.identifierType,
        identifier = request.identifier,
        partyId = request.partyId,
        verdict = WalletIdentityCheckVerdict.UNAVAILABLE,
        summary = summary,
        checkedAtEpochSeconds = at,
        errorCode = errorCode,
    )

/**
 * Shows the certificate chain: subject, issuer, validity, names, key usage, fingerprint and the path
 * to the root, together with what the wallet's own trust evaluation says about it. The certificate
 * passes only when that evaluation (the trust domains of the wallet: trusted lists or an OpenID
 * Federation) recognises it, exactly as during an interaction; names that link up prove nothing.
 */
class CertificateViewCheckExecutor(
    private val trustResolver: WalletCounterpartyTrustResolver,
    private val clock: Clock = Clock.System,
) : WalletIdentityCheckExecutor {
    override val kind: WalletIdentityCheckKind = WalletIdentityCheckKind.CERTIFICATE_VIEW

    override fun supports(request: WalletIdentityCheckRequest): Boolean =
        request.identifierType == WalletPartyIdentifierTypes.X509 && request.certificateChain.isNotEmpty()

    override suspend fun run(request: WalletIdentityCheckRequest): IdkResult<WalletIdentityCheckResult, IdkError> {
        val chain =
            try {
                request.certificateChain.map { certificateFromDer(it.decodeFromBase64()) }
            } catch (failure: Exception) {
                return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "wallet_identity_check_certificate_unreadable", throwable = failure))
            }
        val leaf = chain.first()
        val now = clock.now()
        val subject = parseDistinguishedName(leaf.subjectDN)
        val issuer = parseDistinguishedName(leaf.issuerDN)
        val expired = chain.any { now < it.notBefore || now > it.notAfter }
        val linked = chain.zipWithNext().all { (child, parent) -> child.issuerDN == parent.subjectDN }
        val trust = evaluateCertificate(trustResolver, request)
        val verdict =
            when {
                expired || !linked || trust.status == WalletTrustStatus.BLOCKED -> WalletIdentityCheckVerdict.FAILED
                trust.status != WalletTrustStatus.TRUSTED -> WalletIdentityCheckVerdict.WARNING
                else -> WalletIdentityCheckVerdict.PASSED
            }
        return Ok(
            WalletIdentityCheckResult(
                walletUnitId = request.walletUnitId,
                kind = kind,
                identifierType = request.identifierType,
                identifier = request.identifier,
                partyId = request.partyId,
                verdict = verdict,
                summary =
                    when {
                        expired -> "certificate.view.outside_validity"
                        !linked -> "certificate.view.chain_broken"
                        trust.status == WalletTrustStatus.BLOCKED -> "certificate.view.blocked"
                        trust.status != WalletTrustStatus.TRUSTED -> "certificate.view.not_trusted"
                        else -> "certificate.view.trusted"
                    },
                sections =
                    listOf(
                        trustSection(trust),
                        WalletIdentityCheckSection("subject", subject.rows()),
                        WalletIdentityCheckSection("issuer", issuer.rows()),
                        WalletIdentityCheckSection(
                            "validity",
                            listOf(
                                WalletIdentityCheckRow("validity.not_before", leaf.notBefore.toString()),
                                WalletIdentityCheckRow("validity.not_after", leaf.notAfter.toString()),
                            ),
                        ),
                        WalletIdentityCheckSection(
                            "names",
                            buildList {
                                leaf.subjectAlternativeNames?.dnsNames?.forEach { add(WalletIdentityCheckRow("names.dns", it)) }
                                leaf.subjectAlternativeNames?.uris?.forEach { add(WalletIdentityCheckRow("names.uri", it)) }
                                leaf.keyUsage?.flags?.filterValues { it }?.keys?.forEach { add(WalletIdentityCheckRow("names.key_usage", it.value)) }
                                add(WalletIdentityCheckRow("names.sha256", certificateThumbprint(request.certificateChain.first()).removePrefix("sha256:")))
                                leaf.serialNumber?.let { add(WalletIdentityCheckRow("names.serial", it)) }
                            },
                        ),
                    ),
                path = chain.map { it.pathElement() },
                checkedAtEpochSeconds = now.epochSeconds,
            ),
        )
    }
}

/**
 * The current trust standing of the certificate: the wallet's trust evaluation run again, the same
 * pipeline and trust-domain configuration an OID4VP interaction uses (trusted lists with their
 * service status, or an OpenID Federation chain, and revocation as that pipeline handles it). The
 * result says whether, and through which list or federation, the certificate is trusted now. No
 * issuer the counterparty supplied is consulted on its own.
 */
class CertificateStatusCheckExecutor(
    private val trustResolver: WalletCounterpartyTrustResolver,
    private val clock: Clock = Clock.System,
) : WalletIdentityCheckExecutor {
    override val kind: WalletIdentityCheckKind = WalletIdentityCheckKind.CERTIFICATE_STATUS

    override fun supports(request: WalletIdentityCheckRequest): Boolean =
        request.identifierType == WalletPartyIdentifierTypes.X509 && request.certificateChain.isNotEmpty()

    override suspend fun run(request: WalletIdentityCheckRequest): IdkResult<WalletIdentityCheckResult, IdkError> {
        val trust = evaluateCertificate(trustResolver, request)
        val verdict =
            when (trust.status) {
                WalletTrustStatus.TRUSTED -> WalletIdentityCheckVerdict.PASSED
                WalletTrustStatus.BLOCKED -> WalletIdentityCheckVerdict.FAILED
                WalletTrustStatus.WARNING, WalletTrustStatus.UNKNOWN -> WalletIdentityCheckVerdict.WARNING
            }
        return Ok(
            WalletIdentityCheckResult(
                walletUnitId = request.walletUnitId,
                kind = kind,
                identifierType = request.identifierType,
                identifier = request.identifier,
                partyId = request.partyId,
                verdict = verdict,
                summary = "certificate.status.${trust.status.name.lowercase()}",
                sections = listOf(trustSection(trust)),
                checkedAtEpochSeconds = clock.now().epochSeconds,
            ),
        )
    }
}

/**
 * Runs the wallet's trust evaluation for the certificate as the X.509 client identifier of a
 * verifier, the way an OID4VP request presents it. A failing evaluation is reported as unknown trust.
 */
internal suspend fun evaluateCertificate(
    trustResolver: WalletCounterpartyTrustResolver,
    request: WalletIdentityCheckRequest,
): WalletCounterpartyTrustSummary {
    val leafHash = hash(request.certificateChain.first().decodeFromBase64(), DigestAlg.SHA256).encodeToBase64Url()
    val counterparty = WalletCounterpartySummary(role = WalletCounterpartyRole.VERIFIER, identifier = leafHash)
    return try {
        trustResolver.resolve(
            WalletCounterpartyTrustRequest(
                counterparty = counterparty,
                protocol = WalletProtocol.OID4VP,
                clientAuthentication =
                    WalletCounterpartyClientAuthentication(
                        scheme = WalletCounterpartyClientAuthentication.SCHEME_X509_HASH,
                        identifier = leafHash,
                        certificateChain = request.certificateChain,
                    ),
            ),
        )
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        WalletCounterpartyTrustSummary(counterparty = counterparty, status = WalletTrustStatus.UNKNOWN, diagnostics = listOf("wallet.interaction.trust.resolution_error"))
    }
}

/** What the trust evaluation found: its status, the lists, federations or domains that recognise the party, and why. */
private fun trustSection(trust: WalletCounterpartyTrustSummary): WalletIdentityCheckSection =
    WalletIdentityCheckSection(
        "trust",
        buildList {
            add(WalletIdentityCheckRow("trust.status", trust.status.name))
            trust.sources.forEach { source ->
                add(WalletIdentityCheckRow("trust.source.${source.type.name.lowercase()}", source.displayName ?: source.identifier))
            }
            trust.domainAdmission?.admittingDomain?.let { add(WalletIdentityCheckRow("trust.domain", it)) }
            trust.trustChain?.hops?.lastOrNull()?.let { add(WalletIdentityCheckRow("trust.anchor", it.displayName ?: it.identifier)) }
            trust.diagnostics.forEach { add(WalletIdentityCheckRow("trust.diagnostic", it)) }
        },
    )

/** Resolves a DID through the IDK resolution command and lists its keys and services. */
class DidResolutionCheckExecutor(
    private val registry: SessionScopedCommandRegistry,
    private val clock: Clock = Clock.System,
) : WalletIdentityCheckExecutor {
    override val kind: WalletIdentityCheckKind = WalletIdentityCheckKind.DID_RESOLUTION

    override fun supports(request: WalletIdentityCheckRequest): Boolean = request.identifier.startsWith("did:")

    override suspend fun run(request: WalletIdentityCheckRequest): IdkResult<WalletIdentityCheckResult, IdkError> {
        val now = clock.now().epochSeconds
        val command = registry.get(ResolveDidCommand.COMMAND_ID) as? ResolveDidCommand
            ?: return Ok(unavailable(request, "did.resolution.resolver_unavailable", now, "did_resolver_command_unavailable"))
        val resolution = command.execute(ResolveDidArgs(request.identifier)).getOrElse { error ->
            return Ok(unavailable(request, "did.resolution.failed", now, error.code))
        }
        val document = resolution.didDocument
        if (document == null) {
            return Ok(
                WalletIdentityCheckResult(
                    walletUnitId = request.walletUnitId,
                    kind = kind,
                    identifierType = request.identifierType,
                    identifier = request.identifier,
                    partyId = request.partyId,
                    verdict = WalletIdentityCheckVerdict.FAILED,
                    summary = "did.resolution.not_resolved",
                    checkedAtEpochSeconds = now,
                    errorCode = resolution.didResolutionMetadata.error,
                ),
            )
        }
        return Ok(
            WalletIdentityCheckResult(
                walletUnitId = request.walletUnitId,
                kind = kind,
                identifierType = request.identifierType,
                identifier = request.identifier,
                partyId = request.partyId,
                verdict = WalletIdentityCheckVerdict.PASSED,
                summary = "did.resolution.resolved",
                sections =
                    listOf(
                        WalletIdentityCheckSection(
                            "document",
                            buildList {
                                add(WalletIdentityCheckRow("document.method", request.identifier.substringAfter("did:").substringBefore(':')))
                                add(WalletIdentityCheckRow("document.id", document.id))
                                document.controller.forEach { add(WalletIdentityCheckRow("document.controller", it)) }
                            },
                        ),
                        WalletIdentityCheckSection(
                            "keys",
                            document.verificationMethod.orEmpty().map { WalletIdentityCheckRow(it.id, it.type) },
                        ),
                        WalletIdentityCheckSection(
                            "services",
                            document.service.orEmpty().map { service ->
                                val endpoint =
                                    when (val value = service.serviceEndpoint) {
                                        is JsonPrimitive -> value.contentOrNull ?: value.toString()
                                        is JsonArray -> value.joinToString(", ") { (it as? JsonPrimitive)?.contentOrNull ?: it.toString() }
                                        else -> value.toString()
                                    }
                                WalletIdentityCheckRow(service.type.joinToString(", "), endpoint)
                            },
                        ),
                    ),
                checkedAtEpochSeconds = now,
            ),
        )
    }
}

/**
 * Verifies an OpenID Federation entity's trust chain through the wallet's own trust resolver, the
 * same evaluation an interaction runs. Hosts construct it with their trust resolver and add it to
 * the executor set.
 */
class TrustResolverFederationChainCheckExecutor(
    private val trustResolver: WalletCounterpartyTrustResolver,
    private val clock: Clock = Clock.System,
) : WalletIdentityCheckExecutor {
    override val kind: WalletIdentityCheckKind = WalletIdentityCheckKind.FEDERATION_TRUST_CHAIN

    override fun supports(request: WalletIdentityCheckRequest): Boolean = request.identifierType == WalletPartyIdentifierTypes.FEDERATION_ENTITY

    override suspend fun run(request: WalletIdentityCheckRequest): IdkResult<WalletIdentityCheckResult, IdkError> {
        // The entity is checked in the role the wallet met it in: an issuer as a credential issuer (the way an offer
        // from it is evaluated), anything else as an OpenID Federation verifier client.
        val asIssuer = WalletCounterpartyRole.ISSUER in request.roles && WalletCounterpartyRole.VERIFIER !in request.roles
        val summary =
            trustResolver.resolve(
                if (asIssuer) {
                    WalletCounterpartyTrustRequest(
                        counterparty = WalletCounterpartySummary(role = WalletCounterpartyRole.ISSUER, identifier = request.identifier),
                        protocol = WalletProtocol.OID4VCI,
                    )
                } else {
                    WalletCounterpartyTrustRequest(
                        counterparty = WalletCounterpartySummary(role = WalletCounterpartyRole.VERIFIER, identifier = request.identifier),
                        protocol = WalletProtocol.CUSTOM,
                        clientAuthentication =
                            WalletCounterpartyClientAuthentication(
                                scheme = WalletCounterpartyClientAuthentication.SCHEME_OPENID_FEDERATION,
                                identifier = request.identifier,
                            ),
                    )
                },
            )
        val chain = summary.trustChain
        val verdict =
            when {
                summary.status == WalletTrustStatus.BLOCKED || chain?.links == WalletTrustChainLinks.BROKEN -> WalletIdentityCheckVerdict.FAILED
                summary.status == WalletTrustStatus.TRUSTED && chain?.links == WalletTrustChainLinks.VERIFIED -> WalletIdentityCheckVerdict.PASSED
                else -> WalletIdentityCheckVerdict.WARNING
            }
        val anchor = chain?.hops?.lastOrNull()
        return Ok(
            WalletIdentityCheckResult(
                walletUnitId = request.walletUnitId,
                kind = kind,
                identifierType = request.identifierType,
                identifier = request.identifier,
                partyId = request.partyId,
                verdict = verdict,
                summary = "federation.chain.${verdict.name.lowercase()}",
                sections =
                    listOf(
                        WalletIdentityCheckSection(
                            "result",
                            buildList {
                                add(WalletIdentityCheckRow("result.status", summary.status.name))
                                chain?.links?.let { add(WalletIdentityCheckRow("result.signatures", it.name)) }
                                anchor?.let { add(WalletIdentityCheckRow("result.anchor", it.displayName ?: it.identifier)) }
                                chain?.trustMarks?.forEach { add(WalletIdentityCheckRow("result.trust_mark", it)) }
                                summary.diagnostics.forEach { add(WalletIdentityCheckRow("result.diagnostic", it)) }
                            },
                        ),
                    ),
                path = chain?.hops.orEmpty().map { WalletIdentityCheckPathElement(it.displayName ?: it.identifier, it.position.name) },
                checkedAtEpochSeconds = clock.now().epochSeconds,
            ),
        )
    }
}

private fun Map<String, String>.rows(): List<WalletIdentityCheckRow> = map { (attribute, value) -> WalletIdentityCheckRow("dn.${attribute.lowercase()}", value) }

private fun Certificate.pathElement(): WalletIdentityCheckPathElement {
    val subject = parseDistinguishedName(subjectDN)
    return WalletIdentityCheckPathElement(
        name = subject["CN"] ?: subject["O"] ?: subjectDN,
        detail = if (issuerDN == subjectDN) "root" else null,
    )
}
