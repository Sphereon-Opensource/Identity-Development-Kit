/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.core.x509.certificateFromDer
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletCodes as Codes
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletElementVerification
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletElementVerifier
import com.sphereon.trust.eudi.wrp.WrpBusinessWalletFormats as Formats
import com.sphereon.trust.eudi.wrp.WrpEvaluationStatus
import com.sphereon.trust.eudi.wrp.WrpIssueSeverity
import com.sphereon.trust.eudi.wrp.WrpJson
import com.sphereon.trust.eudi.wrp.WrpPresentationBinding
import com.sphereon.trust.eudi.wrp.WrpSignerTrustEvaluator
import com.sphereon.trust.eudi.wrp.WrpSignerTrustResult
import com.sphereon.trust.eudi.wrp.WrpStatusListReference
import com.sphereon.trust.eudi.wrp.WrpStatusReference
import com.sphereon.trust.eudi.wrp.WrpStatusResolver
import com.sphereon.trust.eudi.wrp.WrpVerificationContext
import com.sphereon.trust.eudi.wrp.WrpVerificationIssue
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.SHA512
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

/**
 * Business-wallet `verifier_info` element verification (see [WrpBusinessWalletElementVerifier]).
 *
 * Both formats travel as `<issuer-signed JWT>~[disclosures~]<KB-JWT>` (ADR Decision 1 example). The `ebwoid` element
 * is an SD-JWT VC presentation (rb-ebwoid chapter 5) that must not use selective disclosure, so it carries no
 * disclosures. The `ebw_wallet_unit` element is the BWIA of CS-05 followed by its Key Binding JWT, which is verified
 * with the BWIA `cnf` key and bound with `sd_hash` exactly as RFC 9901 section 4.3 defines it for an SD-JWT without
 * disclosures.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpBusinessWalletElementVerifier>())
class DefaultWrpBusinessWalletElementVerifier(
    private val statusResolver: WrpStatusResolver,
) : WrpBusinessWalletElementVerifier {
    override suspend fun verify(
        format: String,
        presentation: String,
        binding: WrpPresentationBinding,
        context: WrpVerificationContext,
        signerTrust: WrpSignerTrustEvaluator?,
    ): WrpBusinessWalletElementVerification {
        if (format !in Formats.FORMATS) return unreadable(format, Codes.UNSUPPORTED_FORMAT, "Unsupported business wallet format '$format'")
        val parts = presentation.split(SEPARATOR)
        if (parts.size < 2) return unreadable(format, Codes.NOT_A_PRESENTATION, "The element is not a key-bound presentation")
        val issuer = decodeJws(parts.first()) ?: return unreadable(format, Codes.UNREADABLE, "The issuer-signed JWT cannot be decoded")
        val chain =
            try {
                issuer.header.x5c().map { certificateFromDer(it.decodeFromBase64()) }
            } catch (e: Exception) {
                if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                return unreadable(format, Codes.UNREADABLE, "The x5c header cannot be decoded")
            }
        val ebwoid = format == Formats.EBWOID
        val requirement = if (ebwoid) "rb-ebwoid" else "CS-05"
        val issues = mutableListOf<WrpVerificationIssue>()
        val payload = issuer.payload

        val signature = checkSignature(issuer, chain, ebwoid, requirement, issues)
        val content =
            if (ebwoid) {
                checkEbwoidContent(issuer, parts.subList(1, parts.size - 1), issues)
            } else {
                checkWalletUnitContent(issuer, parts.size, issues)
            }
        val validity = checkValidity(payload, chain.firstOrNull(), context, requirement, issues)
        val status = if (ebwoid) ebwoidStatus(payload, context, issues) else walletUnitStatus(payload, context, issues)
        val keyBinding = checkKeyBinding(presentation, parts.last(), payload, binding, context, issues)
        val trust = evaluateTrust(chain, context, signerTrust, issues)

        return WrpBusinessWalletElementVerification(
            format = format,
            signature = signature,
            content = content,
            validity = validity,
            status = status,
            keyBinding = keyBinding,
            trust = trust,
            claims = payload,
            signerChain = chain,
            issues = issues,
        )
    }

    private suspend fun checkSignature(
        issuer: DecodedJws,
        chain: List<Certificate>,
        ebwoid: Boolean,
        requirement: String,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val alg = issuer.header.string("alg")
        val allowed = if (ebwoid) WrpSignatures.SUPPORTED_ALGORITHMS else BWUA_ALGORITHMS
        if (alg == null || alg !in allowed) {
            issues += error(Codes.ALG, if (ebwoid) "rb-ebwoid 10" else "CS-05 7.1", "Unsupported or missing alg '$alg'")
            return WrpEvaluationStatus.FAILED
        }
        val leaf = chain.firstOrNull()
        if (leaf == null) {
            issues += error(Codes.X5C_MISSING, if (ebwoid) "rb-ebwoid 10" else "CS-05 7.3", "The header carries no x5c signer certificate")
            return WrpEvaluationStatus.FAILED
        }
        val valid =
            try {
                WrpSignatures.verify(alg, leaf.getPublicKeyJwk(), issuer.signingInput, issuer.signature)
            } catch (e: Exception) {
                if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                false
            }
        if (!valid) {
            issues += error(Codes.SIGNATURE, requirement, "The issuer signature does not verify with the x5c leaf key")
            return WrpEvaluationStatus.FAILED
        }
        return WrpEvaluationStatus.PASSED
    }

    /** rb-ebwoid sections 3.2, 4.5 and 5.1. */
    private fun checkEbwoidContent(
        issuer: DecodedJws,
        disclosures: List<String>,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val before = issues.size
        val payload = issuer.payload
        val typ = issuer.header.string("typ")
        if (typ !in Formats.SD_JWT_VC_TYPES) issues += error(Codes.TYP, "rb-ebwoid 5", "typ must be an SD-JWT VC type, got '$typ'")
        if (payload.string("vct") != Formats.EBWOID_VCT) issues += error(Codes.VCT, "rb-ebwoid 5.1", "vct must be '${Formats.EBWOID_VCT}'")
        if (disclosures.any { it.isNotEmpty() } || payload.containsKey(SD_CLAIM)) {
            issues += error(Codes.SELECTIVE_DISCLOSURE, "rb-ebwoid 4.5", "The EBWOID must be presented atomically, without selective disclosure")
        }
        for (claim in listOf("id", "name")) {
            if (payload.string(claim).isNullOrBlank()) issues += error(Codes.CLAIM_MISSING, "rb-ebwoid 3.2", "The mandatory claim '$claim' is missing")
        }
        if (payload["status"] == null && !shortLived(payload)) {
            issues += error(Codes.STATUS_MISSING, "rb-ebwoid 4.5", "A status claim is required when the validity period exceeds 24 hours")
        }
        return if (issues.size == before) WrpEvaluationStatus.PASSED else WrpEvaluationStatus.FAILED
    }

    /** CS-05 sections 7.1 and 8.1 (claims of TS3 clause 2.3.1) and the ADR Decision 1 element shape. */
    private fun checkWalletUnitContent(
        issuer: DecodedJws,
        partCount: Int,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val before = issues.size
        val payload = issuer.payload
        if (partCount != 2) issues += error(Codes.UNEXPECTED_PARTS, "ADR Decision 1", "The wallet unit element must be '<BWIA>~<KB-JWT>'")
        val typ = issuer.header.string("typ")
        if (typ != Formats.BWIA_TYP) issues += error(Codes.TYP, "CS-05 A.1", "typ must be '${Formats.BWIA_TYP}', got '$typ'")
        if ((payload["cnf"] as? JsonObject)?.get("jwk") !is JsonObject) issues += error(Codes.CLAIM_MISSING, "CS-05 7.1", "The cnf key is missing")
        val clientStatus = payload["client_status"] as? JsonObject
        if (clientStatus?.get("status") !is JsonObject || clientStatus["exp"]?.let { (it as? JsonPrimitive)?.longOrNull } == null) {
            issues += error(Codes.CLAIM_MISSING, "CS-05 7.1", "client_status with status and exp is missing")
        }
        val iat = payload.long("iat")
        val exp = payload.long("exp")
        if (iat != null && exp != null && exp - iat >= MAX_BWIA_LIFETIME_SECONDS) {
            issues += error(Codes.LIFETIME_TOO_LONG, "CS-05 7.1", "The BWIA time-to-live must be under 24 hours")
        }
        return if (issues.size == before) WrpEvaluationStatus.PASSED else WrpEvaluationStatus.FAILED
    }

    private fun checkValidity(
        payload: JsonObject,
        leaf: Certificate?,
        context: WrpVerificationContext,
        requirement: String,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val before = issues.size
        val now = context.now
        val exp = payload.long("exp")
        if (exp == null) {
            issues += error(Codes.EXP_MISSING, requirement, "exp is missing")
        } else if (Instant.fromEpochSeconds(exp) < now - context.clockSkew) {
            issues += error(Codes.EXPIRED, requirement, "The attestation expired at ${Instant.fromEpochSeconds(exp)}")
        }
        payload.long("iat")?.let { iat ->
            if (Instant.fromEpochSeconds(iat) > now + context.clockSkew) issues += error(Codes.IAT_FUTURE, requirement, "iat is in the future")
        }
        payload.long("nbf")?.let { nbf ->
            if (Instant.fromEpochSeconds(nbf) > now + context.clockSkew) issues += error(Codes.NOT_YET_VALID, requirement, "nbf is in the future")
        }
        if (leaf != null && (now < leaf.notBefore || now > leaf.notAfter)) {
            issues += error(Codes.SIGNER_VALIDITY, requirement, "The signer certificate is not valid at $now")
        }
        return if (issues.size == before) WrpEvaluationStatus.PASSED else WrpEvaluationStatus.FAILED
    }

    /**
     * rb-ebwoid chapter 8: the revocation mechanism is not fixed yet; issuers SHOULD use the OAuth Token Status List.
     * A Token Status List reference is resolved. The interim `status-list` shape of section 3.2.1 names no defined
     * retrieval, so it is NOT_EVALUATED. A short-lived EBWOID without status needs no check (section 9.1 step 3).
     */
    private suspend fun ebwoidStatus(
        payload: JsonObject,
        context: WrpVerificationContext,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val status = payload["status"] as? JsonObject
        if (status == null) {
            if (shortLived(payload)) {
                issues += warning(Codes.STATUS_NOT_REQUIRED, "rb-ebwoid 9.1", "Short-lived EBWOID without status; no revocation check is required")
                return WrpEvaluationStatus.PASSED
            }
            return WrpEvaluationStatus.NOT_EVALUATED
        }
        val reference = statusListReference(status)
        if (reference == null) {
            issues += warning(Codes.STATUS_MECHANISM_UNSPECIFIED, "rb-ebwoid 8", "The EBWOID status has no Token Status List reference; its retrieval is not specified")
            return WrpEvaluationStatus.NOT_EVALUATED
        }
        return resolveStatus(reference, context, "rb-ebwoid 8", issues)
    }

    /** CS-05 sections 7.2 and 8.2: `client_status.status` is a Token Status List reference kept up to `client_status.exp`. */
    private suspend fun walletUnitStatus(
        payload: JsonObject,
        context: WrpVerificationContext,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val clientStatus = payload["client_status"] as? JsonObject ?: return WrpEvaluationStatus.NOT_EVALUATED
        val reference = (clientStatus["status"] as? JsonObject)?.let(::statusListReference) ?: return WrpEvaluationStatus.NOT_EVALUATED
        val maintainedUntil = clientStatus.long("exp")
        if (maintainedUntil != null && Instant.fromEpochSeconds(maintainedUntil) < context.now) {
            issues += warning(Codes.STATUS_NOT_MAINTAINED, "CS-05 7.2", "client_status.exp has passed; the status is no longer maintained")
            return WrpEvaluationStatus.NOT_EVALUATED
        }
        return resolveStatus(reference, context, "CS-05 8.2", issues)
    }

    private suspend fun resolveStatus(
        reference: WrpStatusListReference,
        context: WrpVerificationContext,
        requirement: String,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val result =
            try {
                statusResolver.resolve(reference, context).status
            } catch (e: Exception) {
                if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                WrpEvaluationStatus.NOT_EVALUATED
            }
        when (result) {
            WrpEvaluationStatus.PASSED -> Unit
            WrpEvaluationStatus.FAILED -> issues += error(Codes.STATUS_FAILED, requirement, "The status list marks the attestation as not valid")
            WrpEvaluationStatus.NOT_EVALUATED -> issues += warning(Codes.STATUS_FAILED, requirement, "The status could not be determined")
        }
        return result
    }

    /** RFC 9901 section 4.3 with the binding of ADR Decision 1 item 2 (`nonce`, `aud` = request `client_id`). */
    private suspend fun checkKeyBinding(
        presentation: String,
        compact: String,
        issuerPayload: JsonObject,
        binding: WrpPresentationBinding,
        context: WrpVerificationContext,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpEvaluationStatus {
        val requirement = "ADR Decision 1"
        if (compact.isBlank()) {
            issues += error(Codes.KB_MISSING, requirement, "The Key Binding JWT is missing")
            return WrpEvaluationStatus.FAILED
        }
        val kb = decodeJws(compact)
        if (kb == null) {
            issues += error(Codes.KB_UNREADABLE, requirement, "The Key Binding JWT cannot be decoded")
            return WrpEvaluationStatus.FAILED
        }
        val before = issues.size
        if (kb.header.string("typ") != Formats.KEY_BINDING_JWT_TYP) issues += error(Codes.KB_TYP, "RFC 9901 4.3", "The Key Binding JWT typ must be '${Formats.KEY_BINDING_JWT_TYP}'")

        val holderJwk =
            ((issuerPayload["cnf"] as? JsonObject)?.get("jwk") as? JsonObject)?.let {
                try {
                    Jwk.fromJsonObject(it)
                } catch (e: Exception) {
                    if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                    null
                }
            }
        val alg = kb.header.string("alg")
        if (holderJwk == null) {
            issues += error(Codes.KB_KEY_MISSING, "RFC 9901 4.3", "The issuer-signed JWT has no usable cnf.jwk")
        } else if (alg == null || alg !in WrpSignatures.SUPPORTED_ALGORITHMS || !WrpSignatures.verify(alg, holderJwk, kb.signingInput, kb.signature)) {
            issues += error(Codes.KB_SIGNATURE, "RFC 9901 4.3", "The Key Binding JWT does not verify with the cnf key")
        }

        val payload = kb.payload
        val expectedNonce = binding.nonce
        val expectedAudience = binding.clientId
        if (expectedNonce == null || payload.string("nonce") != expectedNonce) {
            issues += error(Codes.KB_NONCE, requirement, "The Key Binding JWT nonce does not equal the request nonce")
        }
        val audience =
            when (val aud = payload["aud"]) {
                is JsonArray -> aud.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                is JsonPrimitive -> listOfNotNull(aud.contentOrNull)
                else -> emptyList()
            }
        if (expectedAudience == null || expectedAudience !in audience) {
            issues += error(Codes.KB_AUDIENCE, requirement, "The Key Binding JWT aud does not name the request client_id")
        }
        val iat = payload.long("iat")
        if (iat == null) {
            issues += error(Codes.KB_IAT, "RFC 9901 4.3", "The Key Binding JWT iat is missing")
        } else {
            val issuedAt = Instant.fromEpochSeconds(iat)
            if (issuedAt > context.now + context.clockSkew || issuedAt < context.now - binding.keyBindingMaxAge - context.clockSkew) {
                issues += error(Codes.KB_IAT, "RFC 9901 4.3", "The Key Binding JWT iat $issuedAt is outside the accepted window")
            }
        }
        val expectedSdHash = sdHash(presentation.substring(0, presentation.lastIndexOf(SEPARATOR) + 1), issuerPayload)
        if (expectedSdHash == null || payload.string("sd_hash") != expectedSdHash) {
            issues += error(Codes.KB_SD_HASH, "RFC 9901 4.3", "The Key Binding JWT sd_hash does not match the presentation")
        }
        return if (issues.size == before) WrpEvaluationStatus.PASSED else WrpEvaluationStatus.FAILED
    }

    private suspend fun evaluateTrust(
        chain: List<Certificate>,
        context: WrpVerificationContext,
        signerTrust: WrpSignerTrustEvaluator?,
        issues: MutableList<WrpVerificationIssue>,
    ): WrpSignerTrustResult {
        val result =
            when {
                signerTrust == null -> WrpSignerTrustResult(WrpEvaluationStatus.NOT_EVALUATED, "No trust usage is configured for this element")
                chain.isEmpty() -> WrpSignerTrustResult(WrpEvaluationStatus.NOT_EVALUATED, "No signer chain")
                else ->
                    try {
                        signerTrust.evaluate(chain, context)
                    } catch (e: Exception) {
                        if (e is kotlin.coroutines.cancellation.CancellationException) throw e
                        WrpSignerTrustResult(WrpEvaluationStatus.NOT_EVALUATED, "The signer trust evaluation failed")
                    }
            }
        when (result.status) {
            WrpEvaluationStatus.PASSED -> Unit
            WrpEvaluationStatus.FAILED -> issues += error(Codes.TRUST_FAILED, null, "Signer chain not trusted: ${result.detail.orEmpty()}".trim())
            WrpEvaluationStatus.NOT_EVALUATED -> issues += warning(Codes.TRUST_NOT_EVALUATED, null, result.detail ?: "Signer trust not evaluated")
        }
        return result
    }

    private suspend fun sdHash(
        presentationWithoutKb: String,
        issuerPayload: JsonObject,
    ): String? {
        val digest =
            when (issuerPayload.string("_sd_alg") ?: "sha-256") {
                "sha-256" -> SHA256
                "sha-384" -> SHA384
                "sha-512" -> SHA512
                else -> return null
            }
        return CryptographyProvider.Default
            .get(digest)
            .hasher()
            .hash(presentationWithoutKb.encodeToByteArray())
            .encodeToBase64Url()
    }

    private fun statusListReference(status: JsonObject): WrpStatusListReference? =
        try {
            WrpJson.decodeFromJsonElement<WrpStatusReference>(status).statusList
        } catch (e: Exception) {
            null
        }

    private fun shortLived(payload: JsonObject): Boolean {
        val exp = payload.long("exp") ?: return false
        val start = payload.long("nbf") ?: payload.long("iat") ?: return false
        return exp - start <= MAX_BWIA_LIFETIME_SECONDS
    }

    private fun unreadable(
        format: String,
        code: String,
        message: String,
    ): WrpBusinessWalletElementVerification =
        WrpBusinessWalletElementVerification(
            format = format,
            signature = WrpEvaluationStatus.FAILED,
            content = WrpEvaluationStatus.FAILED,
            validity = WrpEvaluationStatus.NOT_EVALUATED,
            status = WrpEvaluationStatus.NOT_EVALUATED,
            keyBinding = WrpEvaluationStatus.NOT_EVALUATED,
            trust = WrpSignerTrustResult(WrpEvaluationStatus.NOT_EVALUATED, message),
            issues = listOf(error(code, "ADR Decision 1", message)),
        )

    private class DecodedJws(
        val header: JsonObject,
        val payload: JsonObject,
        val signingInput: ByteArray,
        val signature: ByteArray,
    )

    private fun decodeJws(compact: String): DecodedJws? =
        try {
            val segments = compact.split('.')
            if (segments.size != 3) {
                null
            } else {
                DecodedJws(
                    header = WrpJson.parseToJsonElement(segments[0].decodeFromBase64Url().decodeToString()).jsonObject,
                    payload = WrpJson.parseToJsonElement(segments[1].decodeFromBase64Url().decodeToString()).jsonObject,
                    signingInput = "${segments[0]}.${segments[1]}".encodeToByteArray(),
                    signature = segments[2].decodeFromBase64Url(),
                )
            }
        } catch (e: Exception) {
            null
        }

    private fun JsonObject.string(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun JsonObject.long(name: String): Long? = (this[name] as? JsonPrimitive)?.takeIf { !it.isString }?.longOrNull

    private fun JsonObject.x5c(): List<String> = (this["x5c"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()

    private fun error(
        code: String,
        requirement: String?,
        message: String,
    ) = WrpVerificationIssue(code, requirement, message)

    private fun warning(
        code: String,
        requirement: String?,
        message: String,
    ) = WrpVerificationIssue(code, requirement, message, WrpIssueSeverity.WARNING)

    private companion object {
        const val SEPARATOR = '~'
        const val SD_CLAIM = "_sd"
        val BWUA_ALGORITHMS = setOf("ES256", "ES384", "ES512")
        val MAX_BWIA_LIFETIME_SECONDS = 24.hours.inWholeSeconds
    }
}
