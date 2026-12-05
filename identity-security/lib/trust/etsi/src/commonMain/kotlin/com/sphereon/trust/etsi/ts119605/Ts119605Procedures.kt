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

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.encodeTo
import com.sphereon.core.compat.LocalDateTimeKMP
import com.sphereon.crypto.core.x509.X509VerificationRequest
import com.sphereon.crypto.core.x509.X509VerifyService
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.core.TrustDiagnosticReasonCodes
import com.sphereon.trust.etsi.lote.model.EudiWalletLoTEProfileConstraints
import com.sphereon.trust.etsi.lote.model.LoTE
import com.sphereon.trust.etsi.lote.model.LoTEEntityComponent
import com.sphereon.trust.etsi.lote.model.LoTEMimeType
import com.sphereon.trust.etsi.lote.model.LoTEProcessStatus
import com.sphereon.trust.etsi.lote.model.LoTEProcessSubStatus
import com.sphereon.trust.etsi.lote.model.LoTEProfileConstraints
import com.sphereon.trust.etsi.lote.model.LoTEScopeResult
import com.sphereon.trust.etsi.lote.model.LoTEServiceType
import com.sphereon.trust.etsi.lote.model.LoTEStatusDeterminationUri
import com.sphereon.trust.etsi.lote.model.PidProviderResult
import com.sphereon.trust.etsi.lote.model.SdiCertificateFieldKind
import com.sphereon.trust.etsi.lote.model.SdiMatchingRule
import com.sphereon.trust.etsi.lote.model.TrustedEntity
import com.sphereon.trust.etsi.lote.model.TrustedEntityService
import com.sphereon.trust.etsi.lote.model.WalletProviderResult
import com.sphereon.trust.etsi.lote.model.WrpacProviderResult
import com.sphereon.trust.etsi.lote.model.WrprcProviderResult
import com.sphereon.trust.etsi.lote.serialization.LoTEJson
import com.sphereon.trust.etsi.lote.serialization.LoTEXml
import com.sphereon.trust.etsi.signature.XmlSignatureVerificationOptions
import com.sphereon.trust.etsi.signature.XmlSignatureVerifier
import com.sphereon.trust.etsi.signature.jades.JAdESValidationOptions
import com.sphereon.trust.etsi.signature.jades.JAdESValidator
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlin.time.Clock
import kotlin.time.Instant

// =============================================================================
// Clause 4.2 — Process for Authenticating a List of Trusted Entities
// =============================================================================

data class LoTEAuthenticationInput(
    val loTESigningCertificates: List<String>,
    val loTELocation: String,
    val pivotEnabled: Boolean = false,
    /** Optional pre-fetched signed LoTE bytes (e.g. after caller-side egress policy enforcement). */
    val preFetchedBytes: ByteArray? = null,
    /** Optional HTTP Content-Type / MIME type of [preFetchedBytes]. */
    val preFetchedMimeType: String? = null,
    val now: Instant = Clock.System.now(),
)

data class LoTEAuthenticationOutput(
    val status: LoTEProcessStatus,
    val subStatus: LoTEProcessSubStatus? = null,
    val authenticatedLoTE: LoTE? = null,
    val detectedMimeType: String? = null,
    val signingCertificateDer: ByteArray? = null,
    val signingTime: Instant? = null,
    val details: String? = null,
)

/**
 * ETSI TS 119 605 V1.1.1 Clause 4.2 — Authenticating a List of Trusted Entities (`PRO-4.2.4-01..09`).
 */
@Inject
@SingleIn(SessionScope::class)
class LoTEAuthenticationProcedure(
    private val contentFetcher: LoTEContentFetcher,
    private val jadesValidator: JAdESValidator,
    private val xmlSignatureVerifier: XmlSignatureVerifier,
    private val pivotResolver: LoTEPivotResolver,
) {
    suspend fun authenticate(input: LoTEAuthenticationInput): LoTEAuthenticationOutput {
        // PRO-4.2.4-01 & PRO-4.2.4-02
        var currentCerts = input.loTESigningCertificates
        var currentLocation = input.loTELocation

        // PRO-4.2.4-03: Pivot mechanism
        if (input.pivotEnabled) {
            val pivot = pivotResolver.resolvePivot(currentCerts, currentLocation)
            if (pivot.failureSubStatus != null) {
                return LoTEAuthenticationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = pivot.failureSubStatus,
                    details = pivot.message ?: "LoTE pivot resolution failed",
                )
            }
            currentCerts = pivot.currentSigningCertificates
            currentLocation = pivot.currentLoTELocation
        }

        // PRO-4.2.4-04: Dereference HTTP(S) URI when bytes were not pre-fetched
        val rawBytes: ByteArray
        val contentTypeHint: String?
        if (input.preFetchedBytes != null) {
            rawBytes = input.preFetchedBytes
            contentTypeHint = input.preFetchedMimeType
        } else {
            val fetched = contentFetcher.fetch(currentLocation)
                ?: return LoTEAuthenticationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.TRY_LATER,
                    details = "Unable to dereference LoTE from $currentLocation",
                )
            rawBytes = fetched.bytes
            contentTypeHint = fetched.contentType
        }

        val trustedSigningCertsDer =
            currentCerts.mapNotNull { runCatching { decodeCertBase64OrPem(it) }.getOrNull() }

        val detectedMime = detectMimeType(rawBytes, contentTypeHint)
        return when (detectedMime) {
            LoTEMimeType.JOSE -> authenticateJwsLoTE(rawBytes, trustedSigningCertsDer, input.now)
            LoTEMimeType.XML -> authenticateXmlLoTE(rawBytes, trustedSigningCertsDer, input.now)
            else ->
                LoTEAuthenticationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                    detectedMimeType = detectedMime,
                    details = "Unsupported or unsigned LoTE representation ($detectedMime)",
                )
        }
    }

    private suspend fun authenticateJwsLoTE(
        rawBytes: ByteArray,
        trustedSigningCertsDer: List<ByteArray>,
        now: Instant,
    ): LoTEAuthenticationOutput {
        // PRO-4.2.4-05..07: Identify signing certificate, verify membership, verify signature
        val jadesResult =
            jadesValidator.validate(
                jwsData = rawBytes,
                options =
                    JAdESValidationOptions(
                        validateSigningCertificate = true,
                        validateCertificateChain = false,
                        requireEtsiHeaders = false,
                    ),
            )

        val signingCert = jadesResult.signingCertificate
        if (signingCert == null) {
            val isSerializationFailure =
                TrustDiagnosticReasonCodes.SERIALIZATION_NOT_LOSSLESS in jadesResult.reasonCodes ||
                    jadesResult.errors.any { it.contains("parse", ignoreCase = true) || it.contains("lossless", ignoreCase = true) }
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = if (isSerializationFailure) LoTEProcessSubStatus.FORMAT_FAILURE else LoTEProcessSubStatus.NO_SIGNING_CERTIFICATE_FOUND,
                detectedMimeType = LoTEMimeType.JOSE,
                details = jadesResult.errors.joinToString("; ").ifBlank { "No signing certificate found in JWS header" },
            )
        }

        // PRO-4.2.4-06: Exact match against Current-LoTE-Certs-Set
        if (trustedSigningCertsDer.none { it.contentEquals(signingCert) }) {
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.LOTE_SIGNER_NOT_AUTHENTICATED,
                detectedMimeType = LoTEMimeType.JOSE,
                signingCertificateDer = signingCert,
                signingTime = jadesResult.signingTime,
                details = "LoTE signing certificate is not in Current-LoTE-Certs-Set",
            )
        }

        // PRO-4.2.4-07: Cryptographic signature verification
        if (!jadesResult.signatureValid) {
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.SIG_CRYPTO_FAILURE,
                detectedMimeType = LoTEMimeType.JOSE,
                signingCertificateDer = signingCert,
                signingTime = jadesResult.signingTime,
                details = jadesResult.errors.joinToString("; ").ifBlank { "JWS cryptographic signature verification failed" },
            )
        }

        if (!jadesResult.valid) {
            val subStatus =
                if (TrustDiagnosticReasonCodes.UNSUPPORTED_CRITICAL_HEADER in jadesResult.reasonCodes) {
                    LoTEProcessSubStatus.SIG_CONSTRAINTS_FAILURE
                } else {
                    LoTEProcessSubStatus.FORMAT_FAILURE
                }
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = subStatus,
                detectedMimeType = LoTEMimeType.JOSE,
                signingCertificateDer = signingCert,
                signingTime = jadesResult.signingTime,
                details = jadesResult.errors.joinToString("; "),
            )
        }

        val payloadJson =
            extractJwsPayloadJson(rawBytes)
                ?: return LoTEAuthenticationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                    detectedMimeType = LoTEMimeType.JOSE,
                    signingCertificateDer = signingCert,
                    signingTime = jadesResult.signingTime,
                    details = "Unable to decode LoTE JSON payload from JWS",
                )

        val lote =
            runCatching { LoTEJson.parse(payloadJson) }.getOrElse { error ->
                return LoTEAuthenticationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                    detectedMimeType = LoTEMimeType.JOSE,
                    signingCertificateDer = signingCert,
                    signingTime = jadesResult.signingTime,
                    details = "Failed to parse LoTE JSON document: ${error.message}",
                )
            }

        return checkTemporalValidity(lote, LoTEMimeType.JOSE, signingCert, jadesResult.signingTime, now)
    }

    private suspend fun authenticateXmlLoTE(
        rawBytes: ByteArray,
        trustedSigningCertsDer: List<ByteArray>,
        now: Instant,
    ): LoTEAuthenticationOutput {
        val xmlResult =
            xmlSignatureVerifier.verifyFromBytes(
                rawBytes,
                XmlSignatureVerificationOptions(
                    validateCertificateChain = false,
                    checkRevocation = false,
                    requireSignature = true,
                ),
            )
        val signingCert = xmlResult.signingCertificate
        if (!xmlResult.signaturePresent || signingCert == null) {
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_SIGNING_CERTIFICATE_FOUND,
                detectedMimeType = LoTEMimeType.XML,
                details = xmlResult.errorMessage ?: "No signing certificate found in XML signature",
            )
        }

        if (trustedSigningCertsDer.none { it.contentEquals(signingCert) }) {
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.LOTE_SIGNER_NOT_AUTHENTICATED,
                detectedMimeType = LoTEMimeType.XML,
                signingCertificateDer = signingCert,
                signingTime = xmlResult.signingTime,
                details = "XML LoTE signing certificate is not in Current-LoTE-Certs-Set",
            )
        }

        if (!xmlResult.valid) {
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.SIG_CRYPTO_FAILURE,
                detectedMimeType = LoTEMimeType.XML,
                signingCertificateDer = signingCert,
                signingTime = xmlResult.signingTime,
                details = xmlResult.errorMessage ?: "XML signature cryptographic verification failed",
            )
        }

        val lote =
            runCatching { LoTEXml.parse(rawBytes) }.getOrElse { error ->
                return LoTEAuthenticationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                    detectedMimeType = LoTEMimeType.XML,
                    signingCertificateDer = signingCert,
                    signingTime = xmlResult.signingTime,
                    details = "Failed to parse LoTE XML document: ${error.message}",
                )
            }

        return checkTemporalValidity(lote, LoTEMimeType.XML, signingCert, xmlResult.signingTime, now)
    }

    private fun checkTemporalValidity(
        lote: LoTE,
        mimeType: String,
        signingCert: ByteArray,
        signingTime: Instant?,
        now: Instant,
    ): LoTEAuthenticationOutput {
        val info = lote.listAndSchemeInformation

        // PRO-4.2.4-08: NextUpdate passed -> LOTE_EXPIRED (null = final LoTE instance, never expires)
        val nextUpdate = info.nextUpdate
        if (nextUpdate != null && now >= nextUpdate) {
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.LOTE_EXPIRED,
                authenticatedLoTE = lote,
                detectedMimeType = mimeType,
                signingCertificateDer = signingCert,
                signingTime = signingTime,
                details = "LoTE NextUpdate ($nextUpdate) has passed (now=$now)",
            )
        }

        // PRO-4.2.4-09: ListIssueDateTime not yet passed -> LOTE_NOT_YET_VALID
        if (now < info.listIssueDateTime) {
            return LoTEAuthenticationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.LOTE_NOT_YET_VALID,
                authenticatedLoTE = lote,
                detectedMimeType = mimeType,
                signingCertificateDer = signingCert,
                signingTime = signingTime,
                details = "LoTE ListIssueDateTime (${info.listIssueDateTime}) has not yet passed (now=$now)",
            )
        }

        return LoTEAuthenticationOutput(
            status = LoTEProcessStatus.PROCESS_PASSED,
            subStatus = null,
            authenticatedLoTE = lote,
            detectedMimeType = mimeType,
            signingCertificateDer = signingCert,
            signingTime = signingTime,
        )
    }

    private fun detectMimeType(rawBytes: ByteArray, contentTypeHint: String?): String {
        val normalizedHint = contentTypeHint?.substringBefore(';')?.trim()?.lowercase()
        val text = rawBytes.decodeToString().trimStart()
        return when {
            normalizedHint == LoTEMimeType.JOSE || normalizedHint == "application/jose+json" -> LoTEMimeType.JOSE
            normalizedHint == LoTEMimeType.XML || normalizedHint == "text/xml" -> LoTEMimeType.XML
            text.startsWith("<") -> LoTEMimeType.XML
            text.startsWith("{") -> {
                val obj = runCatching { Json.parseToJsonElement(text).jsonObject }.getOrNull()
                if (obj != null && (obj.containsKey("payload") && (obj.containsKey("signature") || obj.containsKey("signatures")))) {
                    LoTEMimeType.JOSE
                } else {
                    LoTEMimeType.JSON
                }
            }
            text.count { it == '.' } == 2 -> LoTEMimeType.JOSE
            else -> normalizedHint ?: "application/octet-stream"
        }
    }

    private fun extractJwsPayloadJson(rawBytes: ByteArray): String? =
        runCatching {
            val text = rawBytes.decodeToString().trim()
            if (text.startsWith("{")) {
                val obj = Json.parseToJsonElement(text).jsonObject
                val payload = (obj["payload"] as? JsonPrimitive)?.contentOrNull ?: return null
                val protectedHeader =
                    (obj["protected"] as? JsonPrimitive)?.contentOrNull
                        ?: (obj["signatures"] as? kotlinx.serialization.json.JsonArray)
                            ?.firstOrNull()
                            ?.jsonObject
                            ?.get("protected")
                            ?.let { (it as? JsonPrimitive)?.contentOrNull }
                val b64 =
                    protectedHeader?.let { hdr ->
                        val hdrObj = Json.parseToJsonElement(hdr.decodeFrom(Encoding.BASE64URL).decodeToString()).jsonObject
                        (hdrObj["b64"] as? JsonPrimitive)?.booleanOrNull
                    }
                if (b64 == false) payload else payload.decodeFrom(Encoding.BASE64URL).decodeToString()
            } else {
                val parts = text.split('.')
                if (parts.size != 3) return null
                val hdrObj = Json.parseToJsonElement(parts[0].decodeFrom(Encoding.BASE64URL).decodeToString()).jsonObject
                val b64 = (hdrObj["b64"] as? JsonPrimitive)?.booleanOrNull
                if (b64 == false) parts[1] else parts[1].decodeFrom(Encoding.BASE64URL).decodeToString()
            }
        }.getOrNull()
}

// =============================================================================
// Clause 4.3 — Retrieving LoTE Information from a List of Lists of Trusted Entities
// =============================================================================

data class LoLoTERetrievalInput(
    val loLoTELocation: String,
    val loLoTESigningCertificates: List<String>,
    val targetLoTEType: String,
    val targetSchemeTerritory: String,
    val targetMimeType: String,
    val pivotEnabled: Boolean = false,
    val preFetchedLoLoTEBytes: ByteArray? = null,
    val preFetchedLoLoTEMimeType: String? = null,
    val now: Instant = Clock.System.now(),
)

data class LoLoTERetrievalOutput(
    val status: LoTEProcessStatus,
    val subStatus: LoTEProcessSubStatus? = null,
    val loTECertsSet: List<String> = emptyList(),
    val loTELocation: String? = null,
    val authenticatedLoLoTE: LoTE? = null,
    val details: String? = null,
)

/**
 * ETSI TS 119 605 V1.1.1 Clause 4.3 — Retrieving a LoTE pointer from a LoLoTE (`PRO-4.3.4-01..07`).
 */
@Inject
@SingleIn(SessionScope::class)
class LoLoTERetrievalProcedure(
    private val authenticationProcedure: LoTEAuthenticationProcedure,
) {
    suspend fun retrieve(input: LoLoTERetrievalInput): LoLoTERetrievalOutput {
        // PRO-4.3.4-01 & PRO-4.3.4-02: Authenticate the LoLoTE using Clause 4.2
        val auth =
            authenticationProcedure.authenticate(
                LoTEAuthenticationInput(
                    loTESigningCertificates = input.loLoTESigningCertificates,
                    loTELocation = input.loLoTELocation,
                    pivotEnabled = input.pivotEnabled,
                    preFetchedBytes = input.preFetchedLoLoTEBytes,
                    preFetchedMimeType = input.preFetchedLoLoTEMimeType,
                    now = input.now,
                ),
            )
        if (auth.status == LoTEProcessStatus.PROCESS_FAILED || auth.authenticatedLoTE == null) {
            return LoLoTERetrievalOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = auth.subStatus,
                details = auth.details,
            )
        }

        // PRO-4.3.4-03: Filter pointers matching ALL THREE qualifiers
        val lolote = auth.authenticatedLoTE
        val matchingPointers =
            lolote.listAndSchemeInformation.pointersToOtherLoTE.filter { pointer ->
                pointer.qualifiers.any { q ->
                    q.loTEType == input.targetLoTEType &&
                        q.schemeTerritory == input.targetSchemeTerritory &&
                        q.mimeType.equals(input.targetMimeType, ignoreCase = true)
                }
            }

        // PRO-4.3.4-04: Zero matches
        if (matchingPointers.isEmpty()) {
            return LoLoTERetrievalOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_LOTE_POINTER_FOUND,
                authenticatedLoLoTE = lolote,
                details =
                    "No pointer in LoLoTE matched LoTEType=${input.targetLoTEType}, " +
                        "SchemeTerritory=${input.targetSchemeTerritory}, MimeType=${input.targetMimeType}",
            )
        }

        // PRO-4.3.4-05: Duplicate pointers
        if (matchingPointers.size > 1) {
            return LoLoTERetrievalOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.LOTE_POINTER_DUPLICATION,
                authenticatedLoLoTE = lolote,
                details = "Multiple (${matchingPointers.size}) pointers in LoLoTE matched target qualifiers",
            )
        }

        // PRO-4.3.4-06 & PRO-4.3.4-07: Extract signing certificates and location
        val pointer = matchingPointers.single()
        val certs =
            pointer.serviceDigitalIdentities
                .flatMap { it.x509Certificates }
                .map { it.value }
                .distinct()

        return LoLoTERetrievalOutput(
            status = LoTEProcessStatus.PROCESS_PASSED,
            subStatus = null,
            loTECertsSet = certs,
            loTELocation = pointer.location,
            authenticatedLoLoTE = lolote,
        )
    }
}

// =============================================================================
// Clause 4.4 — Retrieving a Trusted Entity Service Entry Matching a Certificate
// =============================================================================

enum class ServiceEntryMatchMode {
    /** Clause 4.4.4 PRO-4.4.4-01 (i)(a): direct public key + associated subject name match. */
    DIRECT_PUBLIC_KEY_AND_SUBJECT,

    /** Clause 4.4.4 PRO-4.4.4-01 (i)(b): prospective certification path rooted at an SDI certificate. */
    PROSPECTIVE_CA_CHAIN,
}

data class MatchedTrustedEntityService(
    val trustedEntity: TrustedEntity,
    val service: TrustedEntityService,
    val matchMode: ServiceEntryMatchMode,
    val matchedSdiCertificates: List<ParsedX509Certificate>,
)

data class ServiceMatchingOutput(
    val status: LoTEProcessStatus,
    val subStatus: LoTEProcessSubStatus? = null,
    val matchingEntries: List<MatchedTrustedEntityService> = emptyList(),
)

/**
 * ETSI TS 119 605 V1.1.1 Clause 4.4 — Retrieving all TrustedEntityService entries
 * matching a certificate (`PRO-4.4.4-01..03`).
 */
object TrustedEntityServiceMatcher {
    fun match(
        lote: LoTE,
        certDer: ByteArray,
        targetSti: String? = null,
        candidateChainDer: List<ByteArray> = emptyList(),
    ): ServiceMatchingOutput {
        val targetCert =
            runCatching { X509DerInspector.parseDer(certDer) }.getOrNull()
                ?: return ServiceMatchingOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                )

        val intermediates =
            candidateChainDer
                .mapNotNull { runCatching { X509DerInspector.parseDer(it) }.getOrNull() }
                .filter { !it.der.contentEquals(targetCert.der) }

        val matches = mutableListOf<MatchedTrustedEntityService>()

        for (entity in lote.trustedEntitiesList) {
            for (service in entity.trustedEntityServices) {
                // PRO-4.4.4-01 (ii): If Target-Sti is present, ServiceTypeIdentifier must match
                if (targetSti != null && service.serviceInformation.serviceTypeIdentifier != targetSti) {
                    continue
                }

                val sdiCerts =
                    service.serviceInformation.serviceDigitalIdentity.x509Certificates.mapNotNull { pkiObj ->
                        runCatching { X509DerInspector.parseBase64(pkiObj.value) }.getOrNull()
                    }
                if (sdiCerts.isEmpty()) continue

                // PRO-4.4.4-01 (i)(a): Direct public key + associated subject name match (RFC 5280 §6.1.1)
                val directMatches = sdiCerts.filter { sdi -> sdi.matchesPublicKeyAndSubjectName(targetCert) }
                if (directMatches.isNotEmpty()) {
                    matches.add(
                        MatchedTrustedEntityService(
                            trustedEntity = entity,
                            service = service,
                            matchMode = ServiceEntryMatchMode.DIRECT_PUBLIC_KEY_AND_SUBJECT,
                            matchedSdiCertificates = directMatches,
                        ),
                    )
                    continue
                }

                // PRO-4.4.4-01 (i)(b): Prospective certification path from targetCert to an SDI certificate
                val chainMatches = sdiCerts.filter { sdi -> hasProspectivePathToAnchor(targetCert, intermediates, sdi) }
                if (chainMatches.isNotEmpty()) {
                    matches.add(
                        MatchedTrustedEntityService(
                            trustedEntity = entity,
                            service = service,
                            matchMode = ServiceEntryMatchMode.PROSPECTIVE_CA_CHAIN,
                            matchedSdiCertificates = chainMatches,
                        ),
                    )
                }
            }
        }

        // PRO-4.4.4-02 & PRO-4.4.4-03
        return if (matches.isEmpty()) {
            ServiceMatchingOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_MATCHING_TE_SERVICE,
                matchingEntries = emptyList(),
            )
        } else {
            ServiceMatchingOutput(
                status = LoTEProcessStatus.PROCESS_PASSED,
                subStatus = null,
                matchingEntries = matches,
            )
        }
    }

    /**
     * Determines whether a prospective certification path exists from [leaf] through zero or more
     * [intermediates] ending in [anchor] (matched by issuer->subject linkage or public-key+subject identity).
     */
    fun hasProspectivePathToAnchor(
        leaf: ParsedX509Certificate,
        intermediates: List<ParsedX509Certificate>,
        anchor: ParsedX509Certificate,
        maxDepth: Int = 10,
    ): Boolean {
        val visited = mutableSetOf<ParsedX509Certificate>()
        val queue = ArrayDeque<Pair<ParsedX509Certificate, Int>>()
        queue.add(leaf to 0)
        visited.add(leaf)

        while (queue.isNotEmpty()) {
            val (current, depth) = queue.removeFirst()
            if (depth > maxDepth) continue

            // Direct issuance by anchor (or an intermediate carrying the anchor's public key + subject)
            if (current.hasProspectiveIssuer(anchor)) {
                return true
            }
            if (depth > 0 && current.matchesPublicKeyAndSubjectName(anchor)) {
                return true
            }

            if (depth == maxDepth) continue
            for (candidate in intermediates) {
                if (candidate in visited) continue
                if (current.hasProspectiveIssuer(candidate)) {
                    if (candidate.matchesPublicKeyAndSubjectName(anchor)) {
                        return true
                    }
                    visited.add(candidate)
                    queue.add(candidate to (depth + 1))
                }
            }
        }
        return false
    }
}

// =============================================================================
// Clause 4.5 — Determining the Status Applicable to a Trusted Entity Service
// =============================================================================

data class ServiceStatusDeterminationInput(
    val matchingServices: List<TrustedEntityService>,
    val statusStartingTimePresent: Boolean,
    val supportedStatuses: List<String> = emptyList(),
    val statusCoherenceOnSti: Boolean = true,
    val historicalInformationPeriod: Int? = null,
    val dateTime: Instant? = null,
    val targetStatuses: List<String>? = null,
    val now: Instant = Clock.System.now(),
)

data class ServiceStatusDeterminationOutput(
    val status: LoTEProcessStatus,
    val subStatus: LoTEProcessSubStatus? = null,
    val teServiceStatuses: List<String> = emptyList(),
    val details: String? = null,
)

/**
 * ETSI TS 119 605 V1.1.1 Clause 4.5 — Determining the status applicable to a
 * trusted entity service or list thereof (`INP-4.5.2-01..03`, `PRO-4.5.4-01..08`).
 */
object TrustedEntityServiceStatusDeterminer {
    fun determine(input: ServiceStatusDeterminationInput): ServiceStatusDeterminationOutput {
        // INP-4.5.2-01: Date-Time shall not be a future date/time
        if (input.dateTime != null && input.dateTime > input.now) {
            return ServiceStatusDeterminationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.POLICY_PROCESSING_ERROR,
                details = "Date-Time (${input.dateTime}) must not be in the future (now=${input.now})",
            )
        }

        // PRO-4.5.4-01: Require Date-Time when StatusStartingTimePresent is TRUE
        if (input.dateTime == null && input.statusStartingTimePresent) {
            return ServiceStatusDeterminationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_REQUIRED_DATE_TIME_PROVIDED,
                details = "Date-Time is required when StatusStartingTimePresent is TRUE",
            )
        }

        // PRO-4.5.4-02: Require Target-TE-Service-Statuses when SupportedStatuses is non-empty
        if (input.targetStatuses.isNullOrEmpty() && input.supportedStatuses.isNotEmpty()) {
            return ServiceStatusDeterminationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_REQUIRED_TARGET_STATUSES_PROVIDED,
                details = "Target-TE-Service-Statuses is required when SupportedStatuses is non-empty",
            )
        }

        // PRO-4.5.4-03: Implicit status determination (no Target-TE-Service-Statuses provided)
        if (input.targetStatuses.isNullOrEmpty()) {
            val perServiceStatuses =
                input.matchingServices.map { service ->
                    val startTime = service.serviceInformation.statusStartingTime
                    val isApplicable =
                        !input.statusStartingTimePresent ||
                            (input.dateTime != null && startTime != null && input.dateTime >= startTime)
                    if (isApplicable) {
                        LoTEStatusDeterminationUri.IMPLICIT_STATUS_APPLICABLE
                    } else {
                        LoTEStatusDeterminationUri.IMPLICIT_STATUS_NOT_APPLICABLE
                    }
                }
            return evaluateServiceStatuses(
                perServiceStatuses = perServiceStatuses,
                targetStatuses = setOf(LoTEStatusDeterminationUri.IMPLICIT_STATUS_APPLICABLE),
                statusCoherenceOnSti = input.statusCoherenceOnSti,
            )
        }

        // PRO-4.5.4-04: Validate Target-TE-Service-Statuses against SupportedStatuses
        val supportedSet = input.supportedStatuses.toSet()
        if (input.targetStatuses.any { it !in supportedSet }) {
            return ServiceStatusDeterminationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.TARGET_STATUSES_NOT_SUPPORTED,
                details = "One or more target statuses (${input.targetStatuses}) are not in SupportedStatuses ($supportedSet)",
            )
        }

        // PRO-4.5.4-05: Explicit status determination (current or descending ServiceHistory)
        val perServiceStatuses =
            input.matchingServices.map { service ->
                val info = service.serviceInformation
                val startTime = info.statusStartingTime
                when {
                    !input.statusStartingTimePresent -> info.serviceStatus
                    input.dateTime != null && startTime != null && input.dateTime >= startTime -> info.serviceStatus
                    (input.historicalInformationPeriod ?: 0) > 0 && input.dateTime != null -> {
                        service.serviceHistory
                            .sortedByDescending { it.statusStartingTime }
                            .firstOrNull { input.dateTime >= it.statusStartingTime }
                            ?.serviceStatus
                    }
                    else -> null
                }
            }

        return evaluateServiceStatuses(
            perServiceStatuses = perServiceStatuses,
            targetStatuses = input.targetStatuses.toSet(),
            statusCoherenceOnSti = input.statusCoherenceOnSti,
        )
    }

    private fun evaluateServiceStatuses(
        perServiceStatuses: List<String?>,
        targetStatuses: Set<String>,
        statusCoherenceOnSti: Boolean,
    ): ServiceStatusDeterminationOutput {
        val collectedStatuses = perServiceStatuses.filterNotNull().distinct()
        if (perServiceStatuses.isEmpty()) {
            return ServiceStatusDeterminationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.STATUS_NOT_APPLICABLE,
                teServiceStatuses = emptyList(),
            )
        }

        // PRO-4.5.4-06: Single matching service entry
        if (perServiceStatuses.size == 1) {
            val determined = perServiceStatuses.single()
            return if (determined != null && determined in targetStatuses) {
                ServiceStatusDeterminationOutput(
                    status = LoTEProcessStatus.PROCESS_PASSED,
                    subStatus = null,
                    teServiceStatuses = collectedStatuses,
                )
            } else {
                ServiceStatusDeterminationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.STATUS_NOT_APPLICABLE,
                    teServiceStatuses = collectedStatuses,
                    details = "Determined status '$determined' is not in target statuses $targetStatuses",
                )
            }
        }

        // PRO-4.5.4-07 & PRO-4.5.4-08: Multiple matching service entries + StatusCoherenceOnSti
        val matchingCount = perServiceStatuses.count { it != null && it in targetStatuses }
        val nonMatchingCount = perServiceStatuses.size - matchingCount

        return when {
            matchingCount == 0 ->
                ServiceStatusDeterminationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.STATUS_NOT_APPLICABLE,
                    teServiceStatuses = collectedStatuses,
                    details = "None of the ${perServiceStatuses.size} matching services have an applicable target status",
                )
            nonMatchingCount == 0 ->
                ServiceStatusDeterminationOutput(
                    status = LoTEProcessStatus.PROCESS_PASSED,
                    subStatus =
                        if (statusCoherenceOnSti) {
                            LoTEProcessSubStatus.WARNING_TE_SERVICE_DUPLICATION
                        } else {
                            LoTEProcessSubStatus.INFO_TE_SERVICE_DUPLICATION
                        },
                    teServiceStatuses = collectedStatuses,
                    details = "All ${perServiceStatuses.size} matching services have applicable statuses",
                )
            else ->
                if (statusCoherenceOnSti) {
                    ServiceStatusDeterminationOutput(
                        status = LoTEProcessStatus.PROCESS_FAILED,
                        subStatus = LoTEProcessSubStatus.STATUS_CONFLICT,
                        teServiceStatuses = collectedStatuses,
                        details = "Conflicting statuses across ${perServiceStatuses.size} matching services with StatusCoherenceOnSti=TRUE",
                    )
                } else {
                    ServiceStatusDeterminationOutput(
                        status = LoTEProcessStatus.PROCESS_PASSED,
                        subStatus = LoTEProcessSubStatus.WARNING_STATUS_CONFLICT,
                        teServiceStatuses = collectedStatuses,
                        details = "Conflicting statuses across ${perServiceStatuses.size} matching services with StatusCoherenceOnSti=FALSE",
                    )
                }
        }
    }
}

// =============================================================================
// Clause 4.1.2 & 4.6.4 PRO-4.6.4-11 — SdiMatching Evaluator (RFC 4514 exact case)
// =============================================================================

data class SdiMatchingOutcome(
    val passed: Boolean,
    val violations: List<String> = emptyList(),
)

object SdiMatchingEvaluator {
    fun evaluate(
        rules: List<SdiMatchingRule>,
        matchedEntries: List<MatchedTrustedEntityService>,
    ): SdiMatchingOutcome {
        if (rules.isEmpty()) return SdiMatchingOutcome(passed = true)

        val violations = mutableListOf<String>()
        for (entry in matchedEntries) {
            val sdiCerts =
                entry.service.serviceInformation.serviceDigitalIdentity.x509Certificates.mapNotNull { pkiObj ->
                    runCatching { X509DerInspector.parseBase64(pkiObj.value) }.getOrNull()
                }
            if (sdiCerts.isEmpty()) {
                violations.add("Matched TrustedEntityService has no parseable X.509 SDI certificates")
                continue
            }

            // PRO-4.6.4-11: Apply SdiMatching to ALL SDI certificates of each matching TrustedEntityService
            for (cert in sdiCerts) {
                for (rule in rules) {
                    val certValues = extractCertificateFieldValues(cert, rule)
                    if (certValues.isEmpty()) {
                        if (rule.requirePresentInCertificate) {
                            violations.add(
                                "SDI certificate '${cert.subjectRfc4514}' is missing required ${rule.certificateFieldKind} attribute '${rule.attributeNameOrOid}'",
                            )
                        }
                        continue
                    }

                    val expectedLoTEValues = extractLoTEValues(entry, rule.loteComponent)
                    val matched =
                        certValues.any { certVal ->
                            expectedLoTEValues.any { loteVal ->
                                if (rule.exactCaseMatch) {
                                    certVal == loteVal
                                } else {
                                    certVal.equals(loteVal, ignoreCase = true)
                                }
                            }
                        }
                    if (!matched) {
                        violations.add(
                            "SDI attribute '${rule.attributeNameOrOid}' values $certValues did not match LoTE ${rule.loteComponent} values $expectedLoTEValues",
                        )
                    }
                }
            }
        }

        return SdiMatchingOutcome(passed = violations.isEmpty(), violations = violations)
    }

    private fun extractCertificateFieldValues(cert: ParsedX509Certificate, rule: SdiMatchingRule): List<String> =
        when (rule.certificateFieldKind) {
            SdiCertificateFieldKind.SUBJECT_RDN ->
                if (rule.attributeNameOrOid.equals("DN", ignoreCase = true) ||
                    rule.attributeNameOrOid.equals("subjectDN", ignoreCase = true)
                ) {
                    listOf(cert.subjectRfc4514)
                } else {
                    cert.subjectAttributeValues(rule.attributeNameOrOid)
                }
            SdiCertificateFieldKind.ISSUER_RDN ->
                if (rule.attributeNameOrOid.equals("DN", ignoreCase = true) ||
                    rule.attributeNameOrOid.equals("issuerDN", ignoreCase = true)
                ) {
                    listOf(cert.issuerRfc4514)
                } else {
                    cert.issuerAttributeValues(rule.attributeNameOrOid)
                }
            SdiCertificateFieldKind.SUBJECT_ALT_NAME ->
                cert.subjectAltNames
                    .filter { it.type.equals(rule.attributeNameOrOid, ignoreCase = true) || rule.attributeNameOrOid == "*" }
                    .map { it.value }
            SdiCertificateFieldKind.EXTENSION -> {
                val oid = X509DerInspector.resolveAttributeOid(rule.attributeNameOrOid)
                cert.extensions
                    .filter { it.oid == oid }
                    .map { it.value.encodeTo(Encoding.BASE64) }
            }
        }

    private fun extractLoTEValues(entry: MatchedTrustedEntityService, component: LoTEEntityComponent): List<String> =
        when (component) {
            LoTEEntityComponent.TE_NAME -> entry.trustedEntity.trustedEntityInformation.name.map { it.value }
            LoTEEntityComponent.TE_TRADE_NAME -> entry.trustedEntity.trustedEntityInformation.tradeName.map { it.value }
            LoTEEntityComponent.SERVICE_NAME -> entry.service.serviceInformation.serviceName.map { it.value }
            LoTEEntityComponent.SCHEME_OPERATOR_NAME -> emptyList()
            LoTEEntityComponent.SCHEME_TERRITORY -> emptyList()
        }
}

// =============================================================================
// Annex B.1 — Building Block for Validation of a Certificate Path
// =============================================================================

data class CertificatePathValidationInput(
    val certDer: ByteArray,
    val x509ValParams: X509ValidationParams = X509ValidationParams(),
    val trustAnchorsDer: List<ByteArray>,
    val dateTime: Instant? = null,
    val poeSet: PoeSet? = null,
    val certVd: CertificateValidationData? = null,
    val now: Instant = Clock.System.now(),
)

data class CertificatePathValidationOutput(
    val status: LoTEProcessStatus,
    val subStatus: LoTEProcessSubStatus? = null,
    val validatedAt: Instant? = null,
    val usedPastValidation: Boolean = false,
    val details: String? = null,
)

/**
 * ETSI TS 119 605 V1.1.1 Annex B.1 — Certificate Path Validation Building Block (`PRO-B.1.4-01..08`).
 */
@Inject
@SingleIn(SessionScope::class)
class CertificatePathValidationBlock(
    private val x509VerifyService: X509VerifyService,
    private val revocationChecker: CertificateRevocationChecker,
) {
    constructor(x509VerifyService: X509VerifyService) : this(x509VerifyService, NoOpCertificateRevocationChecker())
    suspend fun validate(input: CertificatePathValidationInput): CertificatePathValidationOutput {
        // PRO-B.1.4-01: Date-Time requires POE-Set and Cert-VD
        if (input.dateTime != null && (input.poeSet == null || input.certVd == null)) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_REQUIRED_POE_SET_OR_CERT_VD_PROVIDED,
                details = "POE-Set and Cert-VD are required when Date-Time is provided",
            )
        }

        val targetCert =
            runCatching { X509DerInspector.parseDer(input.certDer) }.getOrNull()
                ?: return CertificatePathValidationOutput(
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                    details = "Unable to parse target X.509 certificate",
                )

        val anchors = input.trustAnchorsDer.mapNotNull { runCatching { X509DerInspector.parseDer(it) }.getOrNull() }
        if (anchors.isEmpty()) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_CERTIFICATE_CHAIN_FOUND,
                details = "No parseable trust anchors provided",
            )
        }

        val extraCerts =
            (input.x509ValParams.intermediateCertificates + input.certVd?.certificates.orEmpty())
                .mapNotNull { runCatching { X509DerInspector.parseBase64(it) }.getOrNull() }

        // PRO-B.1.4-02 & PRO-B.1.4-03: Current certificate validation (EN 319 102-1 §5.2.6)
        val currentResult =
            validateAtInstant(
                targetCert = targetCert,
                intermediates = extraCerts,
                anchors = anchors,
                params = input.x509ValParams,
                at = input.now,
                certVd = input.certVd,
            )

        if (currentResult == null) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_PASSED,
                subStatus = null,
                validatedAt = input.now,
                usedPastValidation = false,
            )
        }

        // PRO-B.1.4-04: If INDETERMINATE and no Date-Time -> stop with PROCESS_FAILED
        if (input.dateTime == null) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = currentResult.first,
                validatedAt = input.now,
                usedPastValidation = false,
                details = currentResult.second,
            )
        }

        // PRO-B.1.4-05: Add current-time POE for all validation objects
        val validationObjectIds =
            buildSet {
                add(targetCert.serialNumberHex)
                extraCerts.forEach { add(it.serialNumberHex) }
                anchors.forEach { add(it.serialNumberHex) }
            }
        val augmentedPoeSet = input.poeSet!!.withAddedCurrentPoes(validationObjectIds, input.now)

        // PRO-B.1.4-06..08: Past certificate validation (EN 319 102-1 §5.6.2.1)
        return performPastValidation(
            targetCert = targetCert,
            intermediates = extraCerts,
            anchors = anchors,
            params = input.x509ValParams,
            targetDateTime = input.dateTime,
            poeSet = augmentedPoeSet,
            certVd = input.certVd!!,
            now = input.now,
        )
    }

    private suspend fun validateAtInstant(
        targetCert: ParsedX509Certificate,
        intermediates: List<ParsedX509Certificate>,
        anchors: List<ParsedX509Certificate>,
        params: X509ValidationParams,
        at: Instant,
        certVd: CertificateValidationData?,
    ): Pair<LoTEProcessSubStatus, String>? {
        // Direct match to trust anchor (public key + subject name per Clause 4.4 (i)(a))
        val directAnchor = anchors.firstOrNull { it.matchesPublicKeyAndSubjectName(targetCert) }
        if (directAnchor != null) {
            if (at < targetCert.notBefore) {
                return LoTEProcessSubStatus.NOT_YET_VALID to "Certificate notBefore (${targetCert.notBefore}) is after $at"
            }
            if (at > targetCert.notAfter) {
                return LoTEProcessSubStatus.EXPIRED to "Certificate notAfter (${targetCert.notAfter}) is before $at"
            }
            val revCheck = checkRevocationEvidence(targetCert, issuerCert = null, certVd = certVd, params = params, at = at)
            if (revCheck != null) return revCheck
            return null
        }

        // Build prospective chain to a trust anchor (Clause 4.4 (i)(b))
        val chain = buildOrderedChain(targetCert, intermediates, anchors, params.maxChainLength)
            ?: return LoTEProcessSubStatus.NO_CERTIFICATE_CHAIN_FOUND to
                "No certification path found from '${targetCert.subjectRfc4514}' to any SDI trust anchor"

        // Check revocation evidence for every non-anchor cert in the chain
        for ((index, cert) in chain.withIndex()) {
            val issuerCert = chain.getOrNull(index + 1) ?: anchors.firstOrNull { cert.hasProspectiveIssuer(it) }
            val revCheck = checkRevocationEvidence(cert, issuerCert = issuerCert, certVd = certVd, params = params, at = at)
            if (revCheck != null) return revCheck
        }

        // Delegate cryptographic signature + RFC 5280 chain validation to X509VerifyService
        val chainDer = chain.map { it.der }.toTypedArray()
        val anchorPems = anchors.map { derToPem(it.der) }.toTypedArray()
        val verificationTime = instantToLocalDateTimeUtc(at)

        val verifyResult =
            x509VerifyService.verifyCertificateChain(
                X509VerificationRequest(
                    chainDER = chainDer,
                    trustedCerts = anchorPems,
                    verificationProfile = params.verificationProfile,
                    verificationTime = verificationTime,
                ),
            )

        if (!verifyResult.error) {
            return null
        }

        // Classify error into EN 319 102-1 §5.1.3 sub-indication
        val msg = verifyResult.message ?: "Certificate chain verification failed"
        val subStatus =
            when {
                at < targetCert.notBefore || msg.contains("not yet valid", ignoreCase = true) ->
                    LoTEProcessSubStatus.NOT_YET_VALID
                at > targetCert.notAfter || msg.contains("expired", ignoreCase = true) ->
                    LoTEProcessSubStatus.EXPIRED
                msg.contains("revoked", ignoreCase = true) ->
                    LoTEProcessSubStatus.REVOKED
                msg.contains("signature", ignoreCase = true) ->
                    LoTEProcessSubStatus.SIG_CRYPTO_FAILURE
                msg.contains("constraint", ignoreCase = true) || msg.contains("basic", ignoreCase = true) || msg.contains("key usage", ignoreCase = true) ->
                    LoTEProcessSubStatus.CHAIN_CONSTRAINTS_FAILURE
                else -> LoTEProcessSubStatus.CERTIFICATE_CHAIN_GENERAL_FAILURE
            }
        return subStatus to msg
    }

    private suspend fun performPastValidation(
        targetCert: ParsedX509Certificate,
        intermediates: List<ParsedX509Certificate>,
        anchors: List<ParsedX509Certificate>,
        params: X509ValidationParams,
        targetDateTime: Instant,
        poeSet: PoeSet,
        certVd: CertificateValidationData,
        now: Instant,
    ): CertificatePathValidationOutput {
        // Determine effective chain to compute latest valid time window
        val isDirectAnchor = anchors.any { it.matchesPublicKeyAndSubjectName(targetCert) }
        val chain =
            if (isDirectAnchor) {
                listOf(targetCert)
            } else {
                buildOrderedChain(targetCert, intermediates, anchors, params.maxChainLength)
                    ?: return CertificatePathValidationOutput(
                        status = LoTEProcessStatus.PROCESS_FAILED,
                        subStatus = LoTEProcessSubStatus.NO_CERTIFICATE_CHAIN_FOUND,
                        usedPastValidation = true,
                        details = "No certification path found during past validation",
                    )
            }

        // Compute the best past validation time (earliest of now, all chain notAfter, and any revocation times)
        var latestValidTime = minOf(now, chain.minOf { it.notAfter })
        for (cert in chain) {
            val rev = certVd.revocationEvidence.firstOrNull { it.certificateSerialHex.equals(cert.serialNumberHex, ignoreCase = true) }
            if (rev != null && rev.status == RevocationEvidenceStatus.REVOKED) {
                val revTime = rev.revocationTime ?: rev.thisUpdate
                if (revTime <= targetDateTime) {
                    return CertificatePathValidationOutput(
                        status = LoTEProcessStatus.PROCESS_FAILED,
                        subStatus = if (cert == targetCert) LoTEProcessSubStatus.REVOKED_NO_POE else LoTEProcessSubStatus.REVOKED_CA_NO_POE,
                        validatedAt = revTime,
                        usedPastValidation = true,
                        details = "Certificate ${cert.serialNumberHex} was revoked at $revTime (<= Date-Time $targetDateTime)",
                    )
                }
                if (revTime < latestValidTime) {
                    latestValidTime = revTime
                }
            }
        }

        // PRO-B.1.4-08: Compare validation time with Date-Time
        if (latestValidTime < targetDateTime) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.CERT_CHAIN_NOT_VALID_AT_DATE_TIME,
                validatedAt = latestValidTime,
                usedPastValidation = true,
                details = "Certificate chain was only valid until $latestValidTime, strictly before Date-Time $targetDateTime",
            )
        }

        // Check earliest validity bound at targetDateTime
        val earliestNotBefore = chain.maxOf { it.notBefore }
        if (targetDateTime < earliestNotBefore) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.OUT_OF_BOUNDS_NO_POE,
                validatedAt = targetDateTime,
                usedPastValidation = true,
                details = "Certificate chain was not yet valid at Date-Time $targetDateTime (notBefore=$earliestNotBefore)",
            )
        }

        // Ensure POE exists for the target certificate (PRO-B.1.4-05 guarantees at least current-time POE)
        if (poeSet.earliestPoeFor(targetCert.serialNumberHex) == null && poeSet.entries.isEmpty()) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_POE,
                usedPastValidation = true,
                details = "No Proof of Existence found for certificate ${targetCert.serialNumberHex}",
            )
        }

        // Perform cryptographic + constraint validation at targetDateTime
        val pastCheck =
            validateAtInstant(
                targetCert = targetCert,
                intermediates = intermediates,
                anchors = anchors,
                params = params,
                at = targetDateTime,
                certVd = certVd,
            )

        if (pastCheck != null) {
            return CertificatePathValidationOutput(
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = pastCheck.first,
                validatedAt = targetDateTime,
                usedPastValidation = true,
                details = pastCheck.second,
            )
        }

        return CertificatePathValidationOutput(
            status = LoTEProcessStatus.PROCESS_PASSED,
            subStatus = null,
            validatedAt = targetDateTime,
            usedPastValidation = true,
        )
    }

    private suspend fun checkRevocationEvidence(
        cert: ParsedX509Certificate,
        issuerCert: ParsedX509Certificate?,
        certVd: CertificateValidationData?,
        params: X509ValidationParams,
        at: Instant,
    ): Pair<LoTEProcessSubStatus, String>? {
        val preCollected =
            certVd?.revocationEvidence
                ?.firstOrNull { it.certificateSerialHex.equals(cert.serialNumberHex, ignoreCase = true) }
        val evidence =
            preCollected
                ?: if (params.checkRevocation) {
                    runCatching { revocationChecker.checkRevocation(cert.der, issuerCert?.der, at) }.getOrNull()
                } else {
                    null
                }
        if (evidence == null) {
            return if (params.checkRevocation && params.requireRevocationStatus) {
                LoTEProcessSubStatus.TRY_LATER to "Revocation status unavailable for certificate ${cert.serialNumberHex}"
            } else {
                null
            }
        }
        return when (evidence.status) {
            RevocationEvidenceStatus.REVOKED -> {
                val revTime = evidence.revocationTime ?: evidence.thisUpdate
                if (revTime <= at) {
                    LoTEProcessSubStatus.REVOKED to "Certificate ${cert.serialNumberHex} revoked at $revTime"
                } else {
                    null
                }
            }
            RevocationEvidenceStatus.UNKNOWN -> {
                if (params.checkRevocation && params.requireRevocationStatus) {
                    LoTEProcessSubStatus.TRY_LATER to "Revocation status unknown for certificate ${cert.serialNumberHex}"
                } else {
                    null
                }
            }
            RevocationEvidenceStatus.GOOD -> null
        }
    }

    private fun buildOrderedChain(
        leaf: ParsedX509Certificate,
        intermediates: List<ParsedX509Certificate>,
        anchors: List<ParsedX509Certificate>,
        maxDepth: Int,
    ): List<ParsedX509Certificate>? {
        val path = mutableListOf(leaf)
        val used = mutableSetOf(leaf)

        fun dfs(current: ParsedX509Certificate, depth: Int): Boolean {
            if (anchors.any { current.hasProspectiveIssuer(it) }) {
                return true
            }
            if (depth >= maxDepth) return false
            for (candidate in intermediates) {
                if (candidate in used) continue
                if (current.hasProspectiveIssuer(candidate)) {
                    if (anchors.any { candidate.matchesPublicKeyAndSubjectName(it) }) {
                        return true
                    }
                    used.add(candidate)
                    path.add(candidate)
                    if (dfs(candidate, depth + 1)) return true
                    path.removeAt(path.lastIndex)
                    used.remove(candidate)
                }
            }
            return false
        }

        return if (dfs(leaf, 0)) path else null
    }
}

// =============================================================================
// Clause 4.6 — Confirming that a Certificate Belongs to a Trusted Entity with a Given Scope
// =============================================================================

data class LoTEScopeConfirmationInput(
    val certDer: ByteArray,
    val targetSti: String? = null,
    val targetStatuses: List<String>? = null,
    val loTEConstraints: LoTEProfileConstraints,
    val loLoTEConstraints: LoTEProfileConstraints? = null,
    val dateTime: Instant? = null,
    val x509ValParams: X509ValidationParams = X509ValidationParams(),
    val poeSet: PoeSet? = null,
    val certVd: CertificateValidationData? = null,
    /** Pre-authenticated LoTE instance (for historical validation or governed local snapshot evaluation). */
    val authenticatedPastLoTE: LoTE? = null,
    /** Optional MIME type of [authenticatedPastLoTE] if known. */
    val authenticatedLoTEMimeType: String? = null,
    /** Optional pre-fetched signed LoTE bytes when authenticating live via Clause 4.2. */
    val preFetchedLoTEBytes: ByteArray? = null,
    val preFetchedLoTEMimeType: String? = null,
    /** Optional pre-fetched signed LoLoTE bytes when retrieving pointer via Clause 4.3. */
    val preFetchedLoLoTEBytes: ByteArray? = null,
    val preFetchedLoLoTEMimeType: String? = null,
    val now: Instant = Clock.System.now(),
)

data class LoTEScopeConfirmationOutput(
    val scopeResult: LoTEScopeResult,
    val teServiceStatuses: List<String> = emptyList(),
    val status: LoTEProcessStatus,
    val subStatus: LoTEProcessSubStatus? = null,
    val matchedEntries: List<MatchedTrustedEntityService> = emptyList(),
    val authenticatedLoTE: LoTE? = null,
    val details: String? = null,
)

/**
 * ETSI TS 119 605 V1.1.1 Clause 4.6 — Scope confirmation service (`PRO-4.6.4-01..18`).
 */
interface LoTEScopeConfirmationService {
    suspend fun confirmScope(input: LoTEScopeConfirmationInput): LoTEScopeConfirmationOutput
}

@ContributesTo(SessionScope::class)
interface LoTEScopeConfirmationGraph {
    val loTEScopeConfirmationService: LoTEScopeConfirmationService
    val loTEAuthenticationProcedure: LoTEAuthenticationProcedure
    val loLoTERetrievalProcedure: LoLoTERetrievalProcedure
    val eudiWalletLoTEInterpreter: EudiWalletLoTEInterpreter
    val x509VerifyService: X509VerifyService
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<LoTEScopeConfirmationService>())
class LoTEScopeConfirmationServiceImpl(
    private val authenticationProcedure: LoTEAuthenticationProcedure,
    private val loLoTERetrievalProcedure: LoLoTERetrievalProcedure,
    private val pathValidationBlock: CertificatePathValidationBlock,
) : LoTEScopeConfirmationService {
    private val extensionProcessor = LoTEExtensionProcessor()

    override suspend fun confirmScope(input: LoTEScopeConfirmationInput): LoTEScopeConfirmationOutput {
        // PRO-4.6.4-01: Date-Time requires POE-Set and Cert-VD
        if (input.dateTime != null && (input.poeSet == null || input.certVd == null)) {
            return LoTEScopeConfirmationOutput(
                scopeResult = LoTEScopeResult.INDETERMINATE,
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.NO_REQUIRED_POE_SET_OR_CERT_VD_PROVIDED,
                details = "POE-Set and Cert-VD are required when Date-Time is provided",
            )
        }

        val effectiveLoTE: LoTE
        // PRO-4.6.4-02: If Authenticated-past-LoTE-Instance is provided, jump to PRO-4.6.4-09
        if (input.authenticatedPastLoTE != null) {
            effectiveLoTE = input.authenticatedPastLoTE
        } else {
            // PRO-4.6.4-03 & PRO-4.6.4-04: Optional LoLoTE pointer retrieval
            val effectiveLocation: String
            val effectiveSigningCerts: List<String>
            val effectivePivotEnabled: Boolean

            if (input.loLoTEConstraints != null) {
                val loloteResult =
                    loLoTERetrievalProcedure.retrieve(
                        LoLoTERetrievalInput(
                            loLoTELocation = input.loLoTEConstraints.loTELocation,
                            loLoTESigningCertificates = input.loLoTEConstraints.loTESigningCertificates,
                            targetLoTEType = input.loTEConstraints.loTEType,
                            targetSchemeTerritory = input.loTEConstraints.schemeTerritory,
                            targetMimeType = input.loTEConstraints.loTEMimeType,
                            pivotEnabled = input.loLoTEConstraints.pivotEnabled,
                            preFetchedLoLoTEBytes = input.preFetchedLoLoTEBytes,
                            preFetchedLoLoTEMimeType = input.preFetchedLoLoTEMimeType,
                            now = input.now,
                        ),
                    )
                if (loloteResult.status == LoTEProcessStatus.PROCESS_FAILED || loloteResult.loTELocation == null) {
                    return LoTEScopeConfirmationOutput(
                        scopeResult = LoTEScopeResult.INDETERMINATE,
                        status = LoTEProcessStatus.PROCESS_FAILED,
                        subStatus = loloteResult.subStatus?.toLoLoTESubStatus(),
                        details = loloteResult.details,
                    )
                }
                effectiveLocation = loloteResult.loTELocation
                effectiveSigningCerts = loloteResult.loTECertsSet
                effectivePivotEnabled = false
            } else {
                effectiveLocation = input.loTEConstraints.loTELocation
                effectiveSigningCerts = input.loTEConstraints.loTESigningCertificates
                effectivePivotEnabled = input.loTEConstraints.pivotEnabled
            }

            // PRO-4.6.4-05 & PRO-4.6.4-06: Authenticate LoTE (Clause 4.2)
            val authResult =
                authenticationProcedure.authenticate(
                    LoTEAuthenticationInput(
                        loTESigningCertificates = effectiveSigningCerts,
                        loTELocation = effectiveLocation,
                        pivotEnabled = effectivePivotEnabled,
                        preFetchedBytes = input.preFetchedLoTEBytes,
                        preFetchedMimeType = input.preFetchedLoTEMimeType,
                        now = input.now,
                    ),
                )
            if (authResult.status == LoTEProcessStatus.PROCESS_FAILED || authResult.authenticatedLoTE == null) {
                return LoTEScopeConfirmationOutput(
                    scopeResult = LoTEScopeResult.INDETERMINATE,
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = authResult.subStatus,
                    authenticatedLoTE = authResult.authenticatedLoTE,
                    details = authResult.details,
                )
            }
            effectiveLoTE = authResult.authenticatedLoTE

            // PRO-4.6.4-07: Check LoTEType, SchemeTerritory, LoTEMimeType constraints
            val info = effectiveLoTE.listAndSchemeInformation
            if (info.type != input.loTEConstraints.loTEType) {
                return LoTEScopeConfirmationOutput(
                    scopeResult = LoTEScopeResult.INDETERMINATE,
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.LOTE_TYPE_FAILURE,
                    authenticatedLoTE = effectiveLoTE,
                    details = "Expected LoTEType '${input.loTEConstraints.loTEType}', found '${info.type}'",
                )
            }
            if (info.schemeTerritory != input.loTEConstraints.schemeTerritory) {
                return LoTEScopeConfirmationOutput(
                    scopeResult = LoTEScopeResult.INDETERMINATE,
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.LOTE_SCHEME_TERRITORY_FAILURE,
                    authenticatedLoTE = effectiveLoTE,
                    details = "Expected SchemeTerritory '${input.loTEConstraints.schemeTerritory}', found '${info.schemeTerritory}'",
                )
            }
            val actualMime = authResult.detectedMimeType
            if (actualMime != null && !actualMime.equals(input.loTEConstraints.loTEMimeType, ignoreCase = true)) {
                return LoTEScopeConfirmationOutput(
                    scopeResult = LoTEScopeResult.INDETERMINATE,
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.LOTE_MIMETYPE_FAILURE,
                    authenticatedLoTE = effectiveLoTE,
                    details = "Expected LoTEMimeType '${input.loTEConstraints.loTEMimeType}', found '$actualMime'",
                )
            }

            // PRO-4.6.4-08: Verify Target-Sti is in SupportedSti
            if (input.targetSti != null &&
                input.loTEConstraints.supportedSti.isNotEmpty() &&
                input.targetSti !in input.loTEConstraints.supportedSti
            ) {
                return LoTEScopeConfirmationOutput(
                    scopeResult = LoTEScopeResult.INDETERMINATE,
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.TARGET_STI_NOT_SUPPORTED,
                    authenticatedLoTE = effectiveLoTE,
                    details = "Target-Sti '${input.targetSti}' is not in SupportedSti ${input.loTEConstraints.supportedSti}",
                )
            }
        }

        // PRO-4.6.4-09 & PRO-4.6.4-10: Clause 4.4 matching service entries
        val candidateChainDer =
            (input.x509ValParams.intermediateCertificates + input.certVd?.certificates.orEmpty())
                .mapNotNull { runCatching { decodeCertBase64OrPem(it) }.getOrNull() }
        val matchResult =
            TrustedEntityServiceMatcher.match(
                lote = effectiveLoTE,
                certDer = input.certDer,
                targetSti = input.targetSti,
                candidateChainDer = candidateChainDer,
            )
        if (matchResult.status == LoTEProcessStatus.PROCESS_FAILED) {
            return LoTEScopeConfirmationOutput(
                scopeResult = LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE,
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = matchResult.subStatus,
                authenticatedLoTE = effectiveLoTE,
                details = "No TrustedEntityService matched the certificate",
            )
        }

        // PRO-4.6.4-11: Evaluate SdiMatching constraint across all SDI certificates of matching entries
        if (input.loTEConstraints.sdiMatching.isNotEmpty()) {
            val sdiOutcome = SdiMatchingEvaluator.evaluate(input.loTEConstraints.sdiMatching, matchResult.matchingEntries)
            if (!sdiOutcome.passed) {
                return LoTEScopeConfirmationOutput(
                    scopeResult = LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE,
                    status = LoTEProcessStatus.PROCESS_FAILED,
                    subStatus = LoTEProcessSubStatus.SDI_CONSTRAINT_FAILURE,
                    matchedEntries = matchResult.matchingEntries,
                    authenticatedLoTE = effectiveLoTE,
                    details = sdiOutcome.violations.joinToString("; "),
                )
            }
        }

        // PRO-4.6.4-12 & PRO-4.6.4-13: Annex B.1 certificate path validation anchored on SDI certificates
        val sdiTrustAnchorsDer =
            matchResult.matchingEntries
                .flatMap { it.service.serviceInformation.serviceDigitalIdentity.x509Certificates }
                .mapNotNull { runCatching { decodeCertBase64OrPem(it.value) }.getOrNull() }
        val pathResult =
            pathValidationBlock.validate(
                CertificatePathValidationInput(
                    certDer = input.certDer,
                    x509ValParams = input.x509ValParams,
                    trustAnchorsDer = sdiTrustAnchorsDer,
                    dateTime = input.dateTime,
                    poeSet = input.poeSet,
                    certVd = input.certVd,
                    now = input.now,
                ),
            )
        if (pathResult.status == LoTEProcessStatus.PROCESS_FAILED) {
            return LoTEScopeConfirmationOutput(
                scopeResult = LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE,
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = pathResult.subStatus,
                matchedEntries = matchResult.matchingEntries,
                authenticatedLoTE = effectiveLoTE,
                details = pathResult.details,
            )
        }

        // PRO-4.6.4-14 & PRO-4.6.4-15: Clause 4.5 status determination
        val statusResult =
            TrustedEntityServiceStatusDeterminer.determine(
                ServiceStatusDeterminationInput(
                    matchingServices = matchResult.matchingEntries.map { it.service },
                    statusStartingTimePresent = input.loTEConstraints.statusStartingTimePresent,
                    supportedStatuses = input.loTEConstraints.supportedStatuses,
                    statusCoherenceOnSti = input.loTEConstraints.isStatusCoherentFor(input.targetSti),
                    historicalInformationPeriod = effectiveLoTE.listAndSchemeInformation.historicalInformationPeriod,
                    dateTime = input.dateTime,
                    targetStatuses = input.targetStatuses,
                    now = input.now,
                ),
            )
        if (statusResult.status == LoTEProcessStatus.PROCESS_FAILED) {
            val scopeResult =
                if (statusResult.subStatus == LoTEProcessSubStatus.STATUS_NOT_APPLICABLE) {
                    LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE
                } else {
                    LoTEScopeResult.INDETERMINATE
                }
            return LoTEScopeConfirmationOutput(
                scopeResult = scopeResult,
                teServiceStatuses = statusResult.teServiceStatuses,
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = statusResult.subStatus,
                matchedEntries = matchResult.matchingEntries,
                authenticatedLoTE = effectiveLoTE,
                details = statusResult.details,
            )
        }

        // PRO-4.6.4-16 & PRO-4.6.4-17: Critical extensions check across scheme, TE, and service levels
        val targetParsed = runCatching { X509DerInspector.parseDer(input.certDer) }.getOrNull()
        val extSummary =
            extensionProcessor.evaluate(
                lote = effectiveLoTE,
                matchedEntries = matchResult.matchingEntries.map { it.trustedEntity to it.service },
                targetCertificate = targetParsed,
            )
        if (!extSummary.passed) {
            return LoTEScopeConfirmationOutput(
                scopeResult = LoTEScopeResult.INDETERMINATE,
                teServiceStatuses = statusResult.teServiceStatuses,
                status = LoTEProcessStatus.PROCESS_FAILED,
                subStatus = LoTEProcessSubStatus.CRITICAL_EXTENSION_FAILURE,
                matchedEntries = matchResult.matchingEntries,
                authenticatedLoTE = effectiveLoTE,
                details = extSummary.criticalFailureReason,
            )
        }

        // PRO-4.6.4-18: Confirmed in scope (preserve any non-failure warning/info sub-status from Clause 4.5)
        return LoTEScopeConfirmationOutput(
            scopeResult = LoTEScopeResult.CONFIRMED_IN_SCOPE,
            teServiceStatuses = statusResult.teServiceStatuses,
            status = LoTEProcessStatus.PROCESS_PASSED,
            subStatus = statusResult.subStatus,
            matchedEntries = matchResult.matchingEntries,
            authenticatedLoTE = effectiveLoTE,
            details = statusResult.details,
        )
    }
}

// =============================================================================
// Annex C.1–C.4 — EUDI Wallet List Interpreters
// =============================================================================

data class EudiProviderInterpretation<Verdict>(
    val verdict: Verdict,
    val scopeConfirmation: LoTEScopeConfirmationOutput,
)

/**
 * ETSI TS 119 605 V1.1.1 Annex C.1–C.4 — Normative EUDI Wallet LoTE interpreters for:
 * - C.1: PID Providers (`PID_Provider` | `Not_PID_Provider` | `Indeterminate`)
 * - C.2: Wallet Providers (`Wallet_Provider` | `Not_Wallet_Provider` | `Indeterminate`)
 * - C.3: WRPRC Providers (`WRPRC_Provider` | `Not_WRPRC_Provider` | `Indeterminate`)
 * - C.4: WRPAC Providers (`WRPAC_Provider` | `Not_WRPAC_Provider` | `Indeterminate`)
 */
@Inject
@SingleIn(SessionScope::class)
class EudiWalletLoTEInterpreter(
    private val scopeConfirmationService: LoTEScopeConfirmationService,
) {
    /** Annex C.1 — Using the EU list of PID providers. */
    suspend fun evaluatePidProvider(
        certDer: ByteArray,
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        authenticatedPastLoTE: LoTE? = null,
        preFetchedLoTEBytes: ByteArray? = null,
        dateTime: Instant? = null,
        x509ValParams: X509ValidationParams = X509ValidationParams.etsiAnnexCDefault(),
        poeSet: PoeSet? = null,
        certVd: CertificateValidationData? = null,
        schemeTerritory: String = EudiWalletLoTEProfileConstraints.EU_SCHEME_TERRITORY,
        now: Instant = Clock.System.now(),
    ): EudiProviderInterpretation<PidProviderResult> {
        val output =
            scopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = certDer,
                    targetSti = LoTEServiceType.PID_ISSUANCE,
                    loTEConstraints =
                        EudiWalletLoTEProfileConstraints.pidProviders(
                            loTELocation = loTELocation,
                            loTESigningCertificates = loTESigningCertificates,
                            schemeTerritory = schemeTerritory,
                        ),
                    dateTime = dateTime,
                    x509ValParams = x509ValParams,
                    poeSet = poeSet,
                    certVd = certVd,
                    authenticatedPastLoTE = authenticatedPastLoTE,
                    preFetchedLoTEBytes = preFetchedLoTEBytes,
                    now = now,
                ),
            )
        val verdict =
            when (output.scopeResult) {
                LoTEScopeResult.CONFIRMED_IN_SCOPE -> PidProviderResult.PID_PROVIDER
                LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE -> PidProviderResult.NOT_PID_PROVIDER
                LoTEScopeResult.INDETERMINATE -> PidProviderResult.INDETERMINATE
            }
        return EudiProviderInterpretation(verdict = verdict, scopeConfirmation = output)
    }

    /** Annex C.2 — Using the EU list of Wallet providers. */
    suspend fun evaluateWalletProvider(
        certDer: ByteArray,
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        authenticatedPastLoTE: LoTE? = null,
        preFetchedLoTEBytes: ByteArray? = null,
        dateTime: Instant? = null,
        x509ValParams: X509ValidationParams = X509ValidationParams.etsiAnnexCDefault(),
        poeSet: PoeSet? = null,
        certVd: CertificateValidationData? = null,
        schemeTerritory: String = EudiWalletLoTEProfileConstraints.EU_SCHEME_TERRITORY,
        now: Instant = Clock.System.now(),
    ): EudiProviderInterpretation<WalletProviderResult> {
        val output =
            scopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = certDer,
                    targetSti = LoTEServiceType.WALLET_ISSUANCE,
                    loTEConstraints =
                        EudiWalletLoTEProfileConstraints.walletProviders(
                            loTELocation = loTELocation,
                            loTESigningCertificates = loTESigningCertificates,
                            schemeTerritory = schemeTerritory,
                        ),
                    dateTime = dateTime,
                    x509ValParams = x509ValParams,
                    poeSet = poeSet,
                    certVd = certVd,
                    authenticatedPastLoTE = authenticatedPastLoTE,
                    preFetchedLoTEBytes = preFetchedLoTEBytes,
                    now = now,
                ),
            )
        val verdict =
            when (output.scopeResult) {
                LoTEScopeResult.CONFIRMED_IN_SCOPE -> WalletProviderResult.WALLET_PROVIDER
                LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE -> WalletProviderResult.NOT_WALLET_PROVIDER
                LoTEScopeResult.INDETERMINATE -> WalletProviderResult.INDETERMINATE
            }
        return EudiProviderInterpretation(verdict = verdict, scopeConfirmation = output)
    }

    /** Annex C.3 — Using the EU list of providers of Wallet Relying Party Registration Certificates (WRPRCs). */
    suspend fun evaluateWrprcProvider(
        certDer: ByteArray,
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        authenticatedPastLoTE: LoTE? = null,
        preFetchedLoTEBytes: ByteArray? = null,
        dateTime: Instant? = null,
        x509ValParams: X509ValidationParams = X509ValidationParams.etsiAnnexCDefault(),
        poeSet: PoeSet? = null,
        certVd: CertificateValidationData? = null,
        schemeTerritory: String = EudiWalletLoTEProfileConstraints.EU_SCHEME_TERRITORY,
        now: Instant = Clock.System.now(),
    ): EudiProviderInterpretation<WrprcProviderResult> {
        val output =
            scopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = certDer,
                    targetSti = LoTEServiceType.WRPRC_ISSUANCE,
                    loTEConstraints =
                        EudiWalletLoTEProfileConstraints.wrprcProviders(
                            loTELocation = loTELocation,
                            loTESigningCertificates = loTESigningCertificates,
                            schemeTerritory = schemeTerritory,
                        ),
                    dateTime = dateTime,
                    x509ValParams = x509ValParams,
                    poeSet = poeSet,
                    certVd = certVd,
                    authenticatedPastLoTE = authenticatedPastLoTE,
                    preFetchedLoTEBytes = preFetchedLoTEBytes,
                    now = now,
                ),
            )
        val verdict =
            when (output.scopeResult) {
                LoTEScopeResult.CONFIRMED_IN_SCOPE -> WrprcProviderResult.WRPRC_PROVIDER
                LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE -> WrprcProviderResult.NOT_WRPRC_PROVIDER
                LoTEScopeResult.INDETERMINATE -> WrprcProviderResult.INDETERMINATE
            }
        return EudiProviderInterpretation(verdict = verdict, scopeConfirmation = output)
    }

    /** Annex C.4 — Using the EU list of providers of Wallet Relying Party Access Certificates (WRPACs). */
    suspend fun evaluateWrpacProvider(
        certDer: ByteArray,
        loTELocation: String = "",
        loTESigningCertificates: List<String> = emptyList(),
        authenticatedPastLoTE: LoTE? = null,
        preFetchedLoTEBytes: ByteArray? = null,
        dateTime: Instant? = null,
        x509ValParams: X509ValidationParams = X509ValidationParams.etsiAnnexCDefault(),
        poeSet: PoeSet? = null,
        certVd: CertificateValidationData? = null,
        schemeTerritory: String = EudiWalletLoTEProfileConstraints.EU_SCHEME_TERRITORY,
        now: Instant = Clock.System.now(),
    ): EudiProviderInterpretation<WrpacProviderResult> {
        val output =
            scopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = certDer,
                    targetSti = LoTEServiceType.WRPAC_ISSUANCE,
                    loTEConstraints =
                        EudiWalletLoTEProfileConstraints.wrpacProviders(
                            loTELocation = loTELocation,
                            loTESigningCertificates = loTESigningCertificates,
                            schemeTerritory = schemeTerritory,
                        ),
                    dateTime = dateTime,
                    x509ValParams = x509ValParams,
                    poeSet = poeSet,
                    certVd = certVd,
                    authenticatedPastLoTE = authenticatedPastLoTE,
                    preFetchedLoTEBytes = preFetchedLoTEBytes,
                    now = now,
                ),
            )
        val verdict =
            when (output.scopeResult) {
                LoTEScopeResult.CONFIRMED_IN_SCOPE -> WrpacProviderResult.WRPAC_PROVIDER
                LoTEScopeResult.CONFIRMED_NOT_IN_SCOPE -> WrpacProviderResult.NOT_WRPAC_PROVIDER
                LoTEScopeResult.INDETERMINATE -> WrpacProviderResult.INDETERMINATE
            }
        return EudiProviderInterpretation(verdict = verdict, scopeConfirmation = output)
    }
}

// --- Shared internal helpers ---

fun decodeCertBase64OrPem(certBase64OrPem: String): ByteArray {
    val cleaned =
        certBase64OrPem
            .replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "")
            .replace("\r", "")
            .replace("\n", "")
            .trim()
    return cleaned.decodeFrom(Encoding.BASE64)
}

internal fun derToPem(der: ByteArray): String {
    val b64 = der.encodeTo(Encoding.BASE64)
    val chunked = b64.chunked(64).joinToString("\n")
    return "-----BEGIN CERTIFICATE-----\n$chunked\n-----END CERTIFICATE-----"
}

internal fun instantToLocalDateTimeUtc(instant: Instant): LocalDateTimeKMP =
    LocalDateTimeKMP.fromString(instant.toLocalDateTime(TimeZone.UTC).toString())
