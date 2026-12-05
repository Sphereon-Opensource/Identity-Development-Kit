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
 *
 */

package com.sphereon.trust.etsi.ts119605

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.x509.X509VerificationProfile
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.core.resolver.ResolutionOptions
import com.sphereon.trust.core.resolver.TrustListResolver
import com.sphereon.trust.etsi.lote.model.LoTE
import com.sphereon.trust.etsi.lote.model.LoTEProcessSubStatus
import com.sphereon.trust.etsi.lote.model.TrustedEntity
import com.sphereon.trust.etsi.lote.model.TrustedEntityService
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlin.time.Instant

// --- Critical Extension Processing (ETSI TS 119 605 clause 4.6.4 PRO-4.6.4-16/17) ---

@JsExportCompat
@Serializable
enum class LoTEExtensionScope {
    SCHEME,
    TRUSTED_ENTITY,
    SERVICE,
}

data class LoTEExtensionContext(
    val scope: LoTEExtensionScope,
    val lote: LoTE,
    val trustedEntity: TrustedEntity? = null,
    val service: TrustedEntityService? = null,
    val targetCertificate: ParsedX509Certificate? = null,
)

data class LoTEExtensionHandlerResult(
    val supported: Boolean,
    val valid: Boolean = true,
    val message: String? = null,
)

/**
 * SPI for processing critical LoTE extensions across scheme, trusted entity, and service levels
 * per ETSI TS 119 605 clause 4.6.4 `PRO-4.6.4-16` and `PRO-4.6.4-17`.
 */
interface LoTECriticalExtensionHandler {
    fun canHandle(scope: LoTEExtensionScope, extension: JsonElement): Boolean

    fun process(context: LoTEExtensionContext, extension: JsonElement): LoTEExtensionHandlerResult
}

/**
 * Built-in handler for the ETSI TS 119 602 Annex C.2 Wallet `ServiceUniqueIdentifier` extension.
 */
object WalletServiceUniqueIdentifierExtensionHandler : LoTECriticalExtensionHandler {
    override fun canHandle(scope: LoTEExtensionScope, extension: JsonElement): Boolean {
        if (scope != LoTEExtensionScope.SERVICE || extension !is JsonObject) return false
        return extension.containsKey("ServiceUniqueIdentifier") ||
            extension.containsKey("serviceUniqueIdentifier") ||
            (extension["extnId"] as? JsonPrimitive)?.contentOrNull == "ServiceUniqueIdentifier"
    }

    override fun process(context: LoTEExtensionContext, extension: JsonElement): LoTEExtensionHandlerResult {
        val obj = extension as? JsonObject ?: return LoTEExtensionHandlerResult(supported = false, valid = false)
        val rawValue =
            (obj["ServiceUniqueIdentifier"] as? JsonPrimitive)?.contentOrNull
                ?: (obj["serviceUniqueIdentifier"] as? JsonPrimitive)?.contentOrNull
                ?: (obj["value"] as? JsonPrimitive)?.contentOrNull
        return if (!rawValue.isNullOrBlank()) {
            LoTEExtensionHandlerResult(supported = true, valid = true)
        } else {
            LoTEExtensionHandlerResult(
                supported = true,
                valid = false,
                message = "Wallet ServiceUniqueIdentifier critical extension has empty value",
            )
        }
    }
}

data class LoTEExtensionEvaluationSummary(
    val passed: Boolean,
    val processedCount: Int = 0,
    val criticalFailureReason: String? = null,
)

/**
 * Processes scheme, trusted entity, and service extensions according to ETSI TS 119 605
 * clause 4.6.4 `PRO-4.6.4-16` and `PRO-4.6.4-17`.
 *
 * Any critical extension that is unrecognized or fails handler validation yields
 * `CRITICAL_EXTENSION_FAILURE`. Non-critical unrecognized extensions are safely ignored.
 */
class LoTEExtensionProcessor(
    private val handlers: List<LoTECriticalExtensionHandler> = listOf(WalletServiceUniqueIdentifierExtensionHandler),
) {
    fun isCritical(extension: JsonElement): Boolean {
        val obj = extension as? JsonObject ?: return false
        val criticalField = obj["critical"] ?: obj["Critical"] ?: return false
        return (criticalField as? JsonPrimitive)?.booleanOrNull == true
    }

    fun evaluate(
        lote: LoTE,
        matchedEntries: List<Pair<TrustedEntity, TrustedEntityService>>,
        targetCertificate: ParsedX509Certificate? = null,
    ): LoTEExtensionEvaluationSummary {
        var processedCount = 0

        // 1. SchemeExtensions (TS 119 602 clause 6.3.17)
        for (ext in lote.listAndSchemeInformation.schemeExtensions) {
            val outcome = evaluateSingle(LoTEExtensionContext(LoTEExtensionScope.SCHEME, lote, targetCertificate = targetCertificate), ext)
            if (outcome != null) return LoTEExtensionEvaluationSummary(passed = false, processedCount = processedCount, criticalFailureReason = outcome)
            processedCount++
        }

        // 2. TEInformationExtensions (TS 119 602 clause 6.5.5) and ServiceInformationExtensions (clause 6.6.9)
        val seenEntities = mutableSetOf<TrustedEntity>()
        for ((entity, service) in matchedEntries) {
            if (seenEntities.add(entity)) {
                for (ext in entity.trustedEntityInformation.informationExtensions) {
                    val outcome =
                        evaluateSingle(
                            LoTEExtensionContext(
                                scope = LoTEExtensionScope.TRUSTED_ENTITY,
                                lote = lote,
                                trustedEntity = entity,
                                targetCertificate = targetCertificate,
                            ),
                            ext,
                        )
                    if (outcome != null) return LoTEExtensionEvaluationSummary(passed = false, processedCount = processedCount, criticalFailureReason = outcome)
                    processedCount++
                }
            }
            for (ext in service.serviceInformation.serviceInformationExtensions) {
                val outcome =
                    evaluateSingle(
                        LoTEExtensionContext(
                            scope = LoTEExtensionScope.SERVICE,
                            lote = lote,
                            trustedEntity = entity,
                            service = service,
                            targetCertificate = targetCertificate,
                        ),
                        ext,
                    )
                if (outcome != null) return LoTEExtensionEvaluationSummary(passed = false, processedCount = processedCount, criticalFailureReason = outcome)
                processedCount++
            }
        }

        return LoTEExtensionEvaluationSummary(passed = true, processedCount = processedCount)
    }

    private fun evaluateSingle(context: LoTEExtensionContext, extension: JsonElement): String? {
        val critical = isCritical(extension)
        val handler = handlers.firstOrNull { it.canHandle(context.scope, extension) }
        if (handler == null) {
            return if (critical) {
                "Unsupported critical ${context.scope.name} extension in LoTE: $extension"
            } else {
                null
            }
        }
        val result = handler.process(context, extension)
        return when {
            !result.supported && critical ->
                result.message ?: "Unsupported critical ${context.scope.name} extension"
            !result.valid && critical ->
                result.message ?: "Critical ${context.scope.name} extension validation failed"
            else -> null
        }
    }
}

// --- Pivot Mechanism SPI (ETSI TS 119 605 clause 4.2.4 PRO-4.2.4-03) ---

data class LoTEPivotResolution(
    val currentSigningCertificates: List<String>,
    val currentLoTELocation: String,
    val failureSubStatus: LoTEProcessSubStatus? = null,
    val message: String? = null,
)

/**
 * SPI for resolving current LoTE signing certificates and publication location
 * via the pivot mechanism when `LoTEProfileConstraints.pivotEnabled == true`
 * (ETSI TS 119 605 clause 4.2.4 `PRO-4.2.4-03`).
 */
interface LoTEPivotResolver {
    suspend fun resolvePivot(
        initialSigningCertificates: List<String>,
        initialLoTELocation: String,
    ): LoTEPivotResolution
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<LoTEPivotResolver>())
class NoOpLoTEPivotResolver : LoTEPivotResolver {
    override suspend fun resolvePivot(
        initialSigningCertificates: List<String>,
        initialLoTELocation: String,
    ): LoTEPivotResolution =
        LoTEPivotResolution(
            currentSigningCertificates = initialSigningCertificates,
            currentLoTELocation = initialLoTELocation,
        )
}

// --- Annex B.1 Validation Parameters, POE-Set, and Cert-VD ---

/**
 * Proof of Existence (POE) record per ETSI EN 319 102-1 clause 5.6.2.1 & ETSI TS 119 605 Annex B.1.
 */
@JsExportCompat
@Serializable
data class ProofOfExistence(
    /** Object identifier or SHA-256 hex digest of the validated object (certificate, CRL, OCSP response). */
    val objectIdentifier: String,
    /** Earliest proven time of existence. */
    val poeTime: Instant,
    val source: String? = null,
)

@JsExportCompat
@Serializable
data class PoeSet(
    val entries: List<ProofOfExistence> = emptyList(),
) {
    fun earliestPoeFor(objectIdentifier: String): Instant? =
        entries.filter { it.objectIdentifier == objectIdentifier }.minOfOrNull { it.poeTime }

    fun withAddedCurrentPoes(objectIdentifiers: Collection<String>, currentTime: Instant): PoeSet {
        val added = objectIdentifiers.map { ProofOfExistence(objectIdentifier = it, poeTime = currentTime, source = "PRO-B.1.4-05") }
        return PoeSet(entries = entries + added)
    }
}

@JsExportCompat
@Serializable
enum class RevocationEvidenceStatus {
    GOOD,
    REVOKED,
    UNKNOWN,
}

/**
 * Pre-collected revocation evidence for a certificate (CRL / OCSP response summary) used in `Cert-VD`.
 */
@JsExportCompat
@Serializable
data class RevocationEvidence(
    /** Lowercase hex serial number of the subject certificate. */
    val certificateSerialHex: String,
    val status: RevocationEvidenceStatus,
    val thisUpdate: Instant,
    val nextUpdate: Instant? = null,
    val revocationTime: Instant? = null,
    val issuerSubjectRfc4514: String? = null,
)

/**
 * Certificate Validation Data (`Cert-VD`) per ETSI TS 119 605 Annex B.1 (`INP-B.1.2-01` / `INP-4.6.2-02`).
 */
@JsExportCompat
@Serializable
data class CertificateValidationData(
    /** Intermediate / issuing certificates (Base64 DER) needed to build certification paths. */
    val certificates: List<String> = emptyList(),
    /** Raw DER-encoded CRLs (Base64) for historical or offline validation. */
    val crls: List<String> = emptyList(),
    /** Raw DER-encoded OCSP responses (Base64) for historical or offline validation. */
    val ocspResponses: List<String> = emptyList(),
    /** Parsed revocation evidence summaries associated with certificates in the chain. */
    val revocationEvidence: List<RevocationEvidence> = emptyList(),
)

/**
 * X.509 certificate validation parameters (`X509-Val-Params`) per ETSI TS 119 605 Annex B.1 & Annex C.
 */
@JsExportCompat
@Serializable
data class X509ValidationParams(
    val verificationProfile: X509VerificationProfile = X509VerificationProfile.RFC_5280,
    val checkRevocation: Boolean = false,
    /**
     * When `true` alongside [checkRevocation], a missing or [RevocationEvidenceStatus.UNKNOWN]
     * revocation status causes validation to fail with `TRY_LATER` instead of proceeding.
     */
    val requireRevocationStatus: Boolean = false,
    val maxChainLength: Int = 10,
    /** Explicit policy/constraint reference (e.g. ETSI TS 119 172-4 REQ-4.2-03 for Annex C). */
    val constraintReference: String = ETSI_TS_119_172_4_REQ_4_2_03,
    /** Optional explicit intermediate/CA certificates (Base64 DER) to assist path building. */
    val intermediateCertificates: List<String> = emptyList(),
) {
    companion object {
        const val ETSI_TS_119_172_4_REQ_4_2_03 = "ETSI TS 119 172-4 REQ-4.2-03"

        fun etsiAnnexCDefault(
            intermediateCertificates: List<String> = emptyList(),
            checkRevocation: Boolean = false,
            requireRevocationStatus: Boolean = false,
        ): X509ValidationParams =
            X509ValidationParams(
                verificationProfile = X509VerificationProfile.RFC_5280,
                checkRevocation = checkRevocation,
                requireRevocationStatus = requireRevocationStatus,
                constraintReference = ETSI_TS_119_172_4_REQ_4_2_03,
                intermediateCertificates = intermediateCertificates,
            )
    }
}

/**
 * SPI for live X.509 revocation checking (CRL / OCSP) when [X509ValidationParams.checkRevocation]
 * is enabled and `Cert-VD` does not already carry pre-collected [RevocationEvidence]
 * (ETSI TS 119 605 Annex B.1 / EN 319 102-1 §5.2.6).
 */
interface CertificateRevocationChecker {
    suspend fun checkRevocation(
        certificateDer: ByteArray,
        issuerCertificateDer: ByteArray?,
        at: Instant,
    ): RevocationEvidence?
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CertificateRevocationChecker>())
class NoOpCertificateRevocationChecker : CertificateRevocationChecker {
    override suspend fun checkRevocation(
        certificateDer: ByteArray,
        issuerCertificateDer: ByteArray?,
        at: Instant,
    ): RevocationEvidence? = null
}

// --- LoTE Content Fetcher (HTTP/HTTPS dereferencing for Clauses 4.2 & 4.3) ---

data class FetchedLoTEContent(
    val bytes: ByteArray,
    val contentType: String? = null,
    val sourceLocation: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FetchedLoTEContent) return false
        return bytes.contentEquals(other.bytes) && contentType == other.contentType && sourceLocation == other.sourceLocation
    }

    override fun hashCode(): Int {
        var result = bytes.contentHashCode()
        result = 31 * result + (contentType?.hashCode() ?: 0)
        result = 31 * result + sourceLocation.hashCode()
        return result
    }
}

interface LoTEContentFetcher {
    suspend fun fetch(location: String): FetchedLoTEContent?
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<LoTEContentFetcher>())
class DefaultLoTEContentFetcher(
    private val resolvers: Set<TrustListResolver>,
) : LoTEContentFetcher {
    override suspend fun fetch(location: String): FetchedLoTEContent? {
        val resolver = resolvers.firstOrNull { it.supports(location) } ?: return null
        return runCatching {
            val resolved =
                resolver.resolve(
                    location,
                    ResolutionOptions(
                        useCache = false,
                        verifySignature = false,
                    ),
                )
            FetchedLoTEContent(
                bytes = resolved.data,
                contentType = resolved.contentType,
                sourceLocation = resolved.sourceUri,
            )
        }.getOrNull()
    }
}
