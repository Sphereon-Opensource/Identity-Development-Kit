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

@file:OptIn(ExperimentalStdlibApi::class)

package com.sphereon.crypto.core.agility

import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.pki.X509Certificate
import at.asitplus.awesn1.serialization.DER
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.log.Log
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.ManagedKeyReferenceType
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.toJwk
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.x509.certificateFromDer
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.decodeFromByteArray
import kotlin.time.Instant

/**
 * Default [AlgorithmPolicyAuditSink] that logs structured warnings for deprecated algorithm usage
 * and policy refusals. Downstream modules can replace this binding with an audit-log sink.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<AlgorithmPolicyAuditSink>())
class LoggingAlgorithmPolicyAuditSink : AlgorithmPolicyAuditSink {
    private val log = Log.app().withTag("AlgorithmPolicy")

    override suspend fun recordDeprecatedUse(
        request: AlgorithmPolicyEvaluationRequest,
        decision: AlgorithmPolicyDecision,
    ) {
        log.warn(
            "CRYPTO_ALGORITHM_DEPRECATED tenant=${request.tenantId} purpose=${request.purpose} " +
                "algorithm=${decision.algorithmId} operation=${request.operation ?: "unknown"} " +
                "provider=${request.providerId ?: "default"} keyAlias=${request.keyAlias ?: "none"} " +
                "sunsetDate=${decision.sunsetDate ?: "unset"} reason=${decision.reason ?: "deprecated"}",
        )
    }

    override suspend fun recordPolicyRefusal(
        request: AlgorithmPolicyEvaluationRequest,
        decision: AlgorithmPolicyDecision,
        errorCode: String,
    ) {
        log.warn(
            "CRYPTO_ALGORITHM_REFUSED code=$errorCode tenant=${request.tenantId} purpose=${request.purpose} " +
                "algorithm=${decision.algorithmId} operation=${request.operation ?: "unknown"} " +
                "provider=${request.providerId ?: "default"} keyAlias=${request.keyAlias ?: "none"} " +
                "actualKeySizeBits=${decision.actualKeySizeBits ?: -1} minKeySizeBits=${decision.minKeySizeBits ?: -1} " +
                "reason=${decision.reason ?: "forbidden"}",
        )
    }
}

/**
 * Default permissive [AlgorithmPolicyService] binding so IDK remains usable without an external
 * policy store. Enterprise deployments replace this binding via Metro.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<AlgorithmPolicyService>())
class PermissiveAlgorithmPolicyService(
    private val auditSink: AlgorithmPolicyAuditSink,
) : AlgorithmPolicyService {
    constructor() : this(LoggingAlgorithmPolicyAuditSink())

    override suspend fun getPolicy(tenantId: String): IdkResult<AlgorithmPolicy, IdkError> =
        Ok(AlgorithmPolicy.permissive(tenantId))

    override suspend fun evaluate(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError> {
        val policy = AlgorithmPolicy.permissive(request.tenantId)
        return Ok(AlgorithmPolicyEvaluator.evaluate(policy, request))
    }

    override suspend fun enforce(request: AlgorithmPolicyEvaluationRequest): IdkResult<AlgorithmPolicyDecision, IdkError> {
        val policy = AlgorithmPolicy.permissive(request.tenantId)
        val decision = AlgorithmPolicyEvaluator.evaluate(policy, request)
        return enforceDecision(request, decision, auditSink)
    }
}

/**
 * Default [AlgorithmPolicyManagementService] when no durable policy store is installed.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<AlgorithmPolicyManagementService>())
class UnsupportedAlgorithmPolicyManagementService : AlgorithmPolicyManagementService {
    override suspend fun getPolicy(tenantId: String): IdkResult<AlgorithmPolicy, IdkError> =
        Ok(AlgorithmPolicy.permissive(tenantId))

    override suspend fun putPolicy(
        tenantId: String,
        policy: AlgorithmPolicy,
    ): IdkResult<AlgorithmPolicy, IdkError> =
        Err(
            IdkError.UNSUPPORTED_OPERATION_ERROR(
                operation = "algorithm_policy.put",
                reason = "No durable algorithm policy store is configured in this deployment",
            ),
        )

    override suspend fun deletePolicy(tenantId: String): IdkResult<Boolean, IdkError> =
        Err(
            IdkError.UNSUPPORTED_OPERATION_ERROR(
                operation = "algorithm_policy.delete",
                reason = "No durable algorithm policy store is configured in this deployment",
            ),
        )
}

/** Default empty [TrustedCertificateInventorySource] when no external trust store bridge is present. */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<TrustedCertificateInventorySource>())
class EmptyTrustedCertificateInventorySource : TrustedCertificateInventorySource {
    override suspend fun listTrustedCertificates(tenantId: String): IdkResult<List<TrustedCertificateAsset>, IdkError> =
        Ok(emptyList())
}

/** Shared enforcement helper honoring forbidden refusals and deprecated warnings/audits. */
suspend fun enforceDecision(
    request: AlgorithmPolicyEvaluationRequest,
    decision: AlgorithmPolicyDecision,
    auditSink: AlgorithmPolicyAuditSink,
): IdkResult<AlgorithmPolicyDecision, IdkError> =
    when (decision.status) {
        AlgorithmPolicyStatus.ALLOWED -> Ok(decision)
        AlgorithmPolicyStatus.DEPRECATED -> {
            auditSink.recordDeprecatedUse(request, decision)
            Ok(decision)
        }
        AlgorithmPolicyStatus.FORBIDDEN -> {
            val error = AlgorithmPolicyEvaluator.toRefusalError(decision)
            auditSink.recordPolicyRefusal(request, decision, error.code)
            Err(error)
        }
    }

/** Parsed algorithm metadata extracted from a JWK, key info, SPKI, or X.509 certificate. */
data class InspectedCryptoMaterial(
    val algorithmId: String?,
    val descriptor: AlgorithmDescriptor?,
    val keySizeBits: Int?,
    val subjectDn: String? = null,
    val notAfter: Instant? = null,
)

/** CommonMultiplatform crypto material inspection helpers for policy enforcement and inventory. */
object CryptoAssetInspector {
    fun algorithmIdForKeyInfo(
        keyInfo: KeyInfoType<*>,
        explicitAlgorithm: SignatureAlgorithm? = null,
    ): String? = inspectKeyInfo(keyInfo, explicitAlgorithm).algorithmId

    fun keySizeBitsForKeyInfo(
        keyInfo: KeyInfoType<*>,
        explicitAlgorithm: SignatureAlgorithm? = null,
    ): Int? = inspectKeyInfo(keyInfo, explicitAlgorithm).keySizeBits

    fun inspectKeyInfo(
        keyInfo: KeyInfoType<*>,
        explicitAlgorithm: SignatureAlgorithm? = null,
    ): InspectedCryptoMaterial {
        val rawKey = if (keyInfo is ManagedKeyReferenceType) null else keyInfo.key
        val jwk =
            rawKey?.let { key ->
                runCatching { CoseJoseKeyMappingService.toJoseJwk(key) }.getOrNull()
            }
        val sigAlg = explicitAlgorithm ?: keyInfo.signatureAlgorithm ?: rawKey?.getSignatureAlgorithm()
        val descriptor =
            sigAlg?.descriptor
                ?: jwk?.let { resolveDescriptorFromJwk(it) }
                ?: keyInfo.keyType?.let { AlgorithmCatalog.resolve(it.serialName) }
        val keySizeBits = jwk?.let { extractKeySizeBitsFromJwk(it) } ?: descriptor?.keySizeBits
        return InspectedCryptoMaterial(
            algorithmId = descriptor?.id ?: sigAlg?.serialName ?: jwk?.alg?.value ?: jwk?.kty?.value,
            descriptor = descriptor,
            keySizeBits = keySizeBits,
        )
    }

    fun inspectJwk(jwk: Jwk): InspectedCryptoMaterial {
        val descriptor = resolveDescriptorFromJwk(jwk)
        val keySizeBits = extractKeySizeBitsFromJwk(jwk) ?: descriptor?.keySizeBits
        return InspectedCryptoMaterial(
            algorithmId = descriptor?.id ?: jwk.alg?.value ?: jwk.crv?.value ?: jwk.kty.value,
            descriptor = descriptor,
            keySizeBits = keySizeBits,
        )
    }

    fun inspectSubjectPublicKeyInfo(spki: SubjectPublicKeyInfo): InspectedCryptoMaterial {
        val oid = spki.algorithmOid.toString()
        val directDescriptor = AlgorithmCatalog.byX509Oid(oid).firstOrNull()
        val jwk = runCatching { spki.toJwk() }.getOrNull()
        val descriptor =
            jwk?.let { resolveDescriptorFromJwk(it) }
                ?: directDescriptor
        val keySizeBits = jwk?.let { extractKeySizeBitsFromJwk(it) } ?: descriptor?.keySizeBits
        return InspectedCryptoMaterial(
            algorithmId = descriptor?.id ?: oid,
            descriptor = descriptor,
            keySizeBits = keySizeBits,
        )
    }

    fun inspectCertificateDer(der: ByteArray): InspectedCryptoMaterial {
        val parsed = runCatching { DER.decodeFromByteArray<X509Certificate>(der) }.getOrNull()
            ?: return InspectedCryptoMaterial(algorithmId = null, descriptor = null, keySizeBits = null)
        val certModel = runCatching { certificateFromDer(der) }.getOrNull()

        val sigOid = parsed.signatureAlgorithm.oid.toString()
        val spki = parsed.tbsCertificate.subjectPublicKeyInfo
        val spkiInspection = inspectSubjectPublicKeyInfo(spki)
        val sigDescriptor = AlgorithmCatalog.byX509Oid(sigOid).firstOrNull()
        // Prefer the public key descriptor when it is more specific (e.g. EC curve or PQC SPKI),
        // falling back to the certificate signature algorithm OID.
        val chosenDescriptor = spkiInspection.descriptor ?: sigDescriptor
        val keySizeBits = spkiInspection.keySizeBits ?: chosenDescriptor?.keySizeBits
        val subjectDn =
            certModel?.subjectDN ?: runCatching {
                parsed.tbsCertificate.subjectName.joinToString(", ") { rdn ->
                    rdn.attrsAndValues.joinToString("+") { tv -> "${tv.oid}=${tv.value}" }
                }
            }.getOrNull()
        val notAfter = certModel?.notAfter

        return InspectedCryptoMaterial(
            algorithmId = chosenDescriptor?.id ?: sigOid,
            descriptor = chosenDescriptor,
            keySizeBits = keySizeBits,
            subjectDn = subjectDn,
            notAfter = notAfter,
        )
    }

    fun extractKeySizeBitsFromJwk(jwk: Jwk): Int? =
        when (jwk.kty) {
            JwaKeyType.RSA -> {
                val modulusBytes = jwk.n?.let { runCatching { it.decodeFrom(Encoding.BASE64URL) }.getOrNull() }
                modulusBytes?.let { unsignedBitLength(it) }
            }
            JwaKeyType.EC ->
                when (jwk.crv) {
                    JwaCurve.P_256, JwaCurve.Secp256k1 -> 256
                    JwaCurve.P_384 -> 384
                    JwaCurve.P_521 -> 521
                    else -> null
                }
            JwaKeyType.OKP ->
                when (jwk.crv) {
                    JwaCurve.Ed25519, JwaCurve.X25519 -> 256
                    JwaCurve.Ed448, JwaCurve.X448 -> 448
                    else -> null
                }
            JwaKeyType.oct -> {
                val keyBytes = jwk.k?.let { runCatching { it.decodeFrom(Encoding.BASE64URL) }.getOrNull() }
                keyBytes?.let { it.size * 8 }
            }
            JwaKeyType.AKP -> {
                jwk.alg?.descriptor?.keySizeBits ?: resolveDescriptorFromJwk(jwk)?.keySizeBits
            }
        }

    fun resolveDescriptorFromJwk(jwk: Jwk): AlgorithmDescriptor? {
        jwk.alg?.let { alg ->
            if (alg.value.equals("EdDSA", ignoreCase = true)) {
                return when (jwk.crv) {
                    JwaCurve.Ed448 -> AlgorithmCatalog.byId("Ed448")
                    else -> AlgorithmCatalog.byId("Ed25519")
                }
            }
            AlgorithmCatalog.resolve(alg.value)?.let { return it }
        }
        return when (jwk.kty) {
            JwaKeyType.EC ->
                when (jwk.crv) {
                    JwaCurve.P_256 -> AlgorithmCatalog.byId("ES256")
                    JwaCurve.P_384 -> AlgorithmCatalog.byId("ES384")
                    JwaCurve.P_521 -> AlgorithmCatalog.byId("ES512")
                    JwaCurve.Secp256k1 -> AlgorithmCatalog.byId("ES256K")
                    else -> null
                }
            JwaKeyType.OKP ->
                when (jwk.crv) {
                    JwaCurve.Ed25519 -> AlgorithmCatalog.byId("Ed25519")
                    JwaCurve.Ed448 -> AlgorithmCatalog.byId("Ed448")
                    JwaCurve.X25519 -> AlgorithmCatalog.byId("X25519")
                    JwaCurve.X448 -> AlgorithmCatalog.byId("X448")
                    else -> null
                }
            JwaKeyType.RSA -> AlgorithmCatalog.byId("RS256")
            JwaKeyType.oct -> {
                val bits = extractKeySizeBitsFromJwk(jwk)
                when (bits) {
                    128 -> AlgorithmCatalog.byId("A128GCM")
                    192 -> AlgorithmCatalog.byId("A192GCM")
                    256 -> AlgorithmCatalog.byId("A256GCM")
                    384 -> AlgorithmCatalog.byId("HS384")
                    512 -> AlgorithmCatalog.byId("HS512")
                    else -> null
                }
            }
            JwaKeyType.AKP -> {
                jwk.alg?.descriptor?.let { return it }
                val pubSize = jwk.pub?.let { runCatching { it.decodeFrom(Encoding.BASE64URL).size }.getOrNull() }
                when (pubSize) {
                    800 -> AlgorithmCatalog.byId("ML-KEM-512")
                    1184 -> AlgorithmCatalog.byId("ML-KEM-768")
                    1568 -> AlgorithmCatalog.byId("ML-KEM-1024")
                    1249 -> AlgorithmCatalog.byId("MLKEM768-P256")
                    1665 -> AlgorithmCatalog.byId("MLKEM1024-P384")
                    1216 -> AlgorithmCatalog.byId("MLKEM768-X25519")
                    1312 -> AlgorithmCatalog.byId("ML-DSA-44")
                    1952 -> AlgorithmCatalog.byId("ML-DSA-65")
                    2592 -> AlgorithmCatalog.byId("ML-DSA-87")
                    1377 -> AlgorithmCatalog.byId("ML-DSA-44-ES256")
                    2017 -> AlgorithmCatalog.byId("ML-DSA-65-ES256")
                    2049 -> AlgorithmCatalog.byId("ML-DSA-65-ES384")
                    2689 -> AlgorithmCatalog.byId("ML-DSA-87-ES384")
                    1344 -> AlgorithmCatalog.byId("ML-DSA-44-Ed25519")
                    else -> null
                }
            }
        }
    }

    private fun unsignedBitLength(bytes: ByteArray): Int {
        var idx = 0
        while (idx < bytes.size && bytes[idx].toInt() == 0) {
            idx++
        }
        if (idx >= bytes.size) return 0
        val leadingByte = bytes[idx].toInt() and 0xFF
        val leadingBits = 32 - leadingByte.countLeadingZeroBits()
        return (bytes.size - idx - 1) * 8 + leadingBits
    }
}
