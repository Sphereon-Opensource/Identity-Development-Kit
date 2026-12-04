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

@file:Suppress("TooGenericExceptionCaught")

package com.sphereon.crypto.core.agility

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.certificate.persistence.CertificateReferenceKind
import com.sphereon.crypto.certificate.persistence.CertificateReferenceRecord
import com.sphereon.crypto.certificate.persistence.CertificateReferenceStore
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.json.CryptoJsonSupport
import com.sphereon.crypto.core.kms.IssuedCertificateRecord
import com.sphereon.crypto.core.kms.IssuedCertificateStore
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.KeyReferenceStore
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ExposeImplBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.time.Clock

/**
 * Implementation of [GetCryptoInventoryCommand] collecting per-tenant key references, issued CA
 * certificates, registered certificates, and trusted certificates with policy and quantum-readiness
 * verdicts.
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
@ContributesBinding(SessionScope::class, binding = binding<GetCryptoInventoryCommand>())
class GetCryptoInventoryCommandImpl(
    execution: SessionExecution,
    private val keyReferenceStore: KeyReferenceStore,
    private val certificateReferenceStore: CertificateReferenceStore,
    private val issuedCertificateStore: IssuedCertificateStore,
    private val trustedCertificateSource: TrustedCertificateInventorySource,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : TypedServiceCommandAdapter<GetCryptoInventoryArgs, CryptoInventoryReport, IdkError>(
        commandId = GetCryptoInventoryCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<GetCryptoInventoryArgs>(),
        outputTypeToken = typeToken<CryptoInventoryReport>(),
    ),
    GetCryptoInventoryCommand {
    override val commandId: String get() = GetCryptoInventoryCommand.COMMAND_ID

    override suspend fun doExecute(
        args: GetCryptoInventoryArgs,
        applyDuring: (GetCryptoInventoryArgs) -> GetCryptoInventoryArgs,
    ): IdkResult<CryptoInventoryReport, IdkError> {
        val appliedArgs = applyDuring(args)
        val tenantId = execution.sessionContext.context.tenant.tenantId
        val ruleset = QuantumReadinessRuleset.CURRENT
        val policy = algorithmPolicyService.getPolicy(tenantId).getOrElse { return Err(it) }

        val items = mutableListOf<CryptoInventoryItem>()

        // 1. Tenant key references
        if (appliedArgs.assetKind == null || appliedArgs.assetKind == CryptoInventoryAssetKind.KEY_REFERENCE) {
            val keys = keyReferenceStore.findAll(tenantId, null).getOrElse { return Err(it) }
            for (record in keys) {
                if (appliedArgs.providerId != null && record.providerId != appliedArgs.providerId) continue
                items += buildKeyInventoryItem(record, policy, ruleset)
            }
        }

        // 2. Issued CA certificates
        if (appliedArgs.assetKind == null || appliedArgs.assetKind == CryptoInventoryAssetKind.ISSUED_CERTIFICATE) {
            val issuedCerts = issuedCertificateStore.listByTenant(tenantId).getOrElse { return Err(it) }
            for (record in issuedCerts) {
                if (appliedArgs.providerId != null && record.authority.providerId != appliedArgs.providerId) continue
                items += buildIssuedCertificateItem(record, policy, ruleset)
            }
        }

        // 3. Registered & trusted certificate references
        if (appliedArgs.assetKind == null ||
            appliedArgs.assetKind == CryptoInventoryAssetKind.REGISTERED_CERTIFICATE ||
            appliedArgs.assetKind == CryptoInventoryAssetKind.TRUSTED_CERTIFICATE
        ) {
            val certRefs =
                certificateReferenceStore
                    .findAll(tenantId = tenantId, providerId = appliedArgs.providerId)
                    .getOrElse { return Err(it) }
            for (record in certRefs) {
                val itemKind =
                    when (record.kind) {
                        CertificateReferenceKind.TRUSTED_CERTIFICATE -> CryptoInventoryAssetKind.TRUSTED_CERTIFICATE
                        CertificateReferenceKind.KEY_CERTIFICATE_CHAIN -> CryptoInventoryAssetKind.REGISTERED_CERTIFICATE
                    }
                if (appliedArgs.assetKind != null && appliedArgs.assetKind != itemKind) continue
                items += buildCertificateReferenceItem(record, itemKind, policy, ruleset)
            }
        }

        // 4. External trusted certificates (e.g. Trust Domain anchors)
        if (appliedArgs.assetKind == null || appliedArgs.assetKind == CryptoInventoryAssetKind.TRUSTED_CERTIFICATE) {
            val trusted = trustedCertificateSource.listTrustedCertificates(tenantId).getOrElse { return Err(it) }
            for (asset in trusted) {
                if (appliedArgs.providerId != null && asset.providerId != appliedArgs.providerId) continue
                items += buildTrustedCertificateItem(asset, policy, ruleset)
            }
        }

        val filtered =
            items.filter { item ->
                (appliedArgs.quantumReadiness == null || item.quantumReadiness == appliedArgs.quantumReadiness) &&
                    (appliedArgs.policyStatus == null || item.policyStatus == appliedArgs.policyStatus)
            }

        val summary =
            CryptoInventorySummary(
                totalAssets = filtered.size,
                keyCount = filtered.count { it.assetKind == CryptoInventoryAssetKind.KEY_REFERENCE },
                issuedCertificateCount = filtered.count { it.assetKind == CryptoInventoryAssetKind.ISSUED_CERTIFICATE },
                registeredCertificateCount = filtered.count { it.assetKind == CryptoInventoryAssetKind.REGISTERED_CERTIFICATE },
                trustedCertificateCount = filtered.count { it.assetKind == CryptoInventoryAssetKind.TRUSTED_CERTIFICATE },
                readyCount = filtered.count { it.quantumReadiness == QuantumReadinessVerdict.READY },
                notReadyCount = filtered.count { it.quantumReadiness == QuantumReadinessVerdict.NOT_READY },
                notApplicableCount = filtered.count { it.quantumReadiness == QuantumReadinessVerdict.NOT_APPLICABLE },
                unknownCount = filtered.count { it.quantumReadiness == QuantumReadinessVerdict.UNKNOWN },
                allowedCount = filtered.count { it.policyStatus == AlgorithmPolicyStatus.ALLOWED },
                deprecatedCount = filtered.count { it.policyStatus == AlgorithmPolicyStatus.DEPRECATED },
                forbiddenCount = filtered.count { it.policyStatus == AlgorithmPolicyStatus.FORBIDDEN },
            )

        return Ok(
            CryptoInventoryReport(
                tenantId = tenantId,
                rulesetVersion = ruleset.version,
                generatedAt = Clock.System.now(),
                summary = summary,
                items = filtered,
            ),
        )
    }

    override suspend fun supports(args: Any): Boolean = args is GetCryptoInventoryArgs

    private fun buildKeyInventoryItem(
        record: KeyReferenceRecord,
        policy: AlgorithmPolicy,
        ruleset: QuantumReadinessRuleset,
    ): CryptoInventoryItem {
        val jwk: Jwk? =
            record.publicKeyJwk?.let { raw ->
                runCatching { CryptoJsonSupport.serializer.decodeFromString(Jwk.serializer(), raw) }.getOrNull()
            }
        val rawJwkAlg: String? =
            if (jwk != null) {
                jwk.alg?.value
            } else {
                record.publicKeyJwk?.let { raw ->
                    runCatching {
                        CryptoJsonSupport.serializer.parseToJsonElement(raw).jsonObject["alg"]?.jsonPrimitive?.contentOrNull
                    }.getOrNull()
                }
            }
        val descriptor =
            record.signatureAlgorithm?.descriptor
                ?: jwk?.let { CryptoAssetInspector.resolveDescriptorFromJwk(it) }
                ?: rawJwkAlg?.let { AlgorithmCatalog.resolve(it) }
                ?: record.keyType?.let { AlgorithmCatalog.resolve(it.serialName) }
        val keySizeBits = jwk?.let { CryptoAssetInspector.extractKeySizeBitsFromJwk(it) } ?: descriptor?.keySizeBits
        val purpose =
            record.bindings.firstOrNull { !it.purpose.isNullOrBlank() }?.purpose
                ?: record.bindings.firstOrNull()?.scope?.value
                ?: AlgorithmPurposes.SIGN
        val algorithmId = descriptor?.id ?: record.signatureAlgorithm?.serialName ?: rawJwkAlg ?: record.keyType?.serialName

        val policyDecision =
            if (algorithmId != null) {
                AlgorithmPolicyEvaluator.evaluate(
                    policy,
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = record.tenantId,
                        purpose = purpose,
                        secondaryPurpose = if (purpose != AlgorithmPurposes.SIGN) AlgorithmPurposes.SIGN else null,
                        algorithmId = algorithmId,
                        keySizeBits = keySizeBits,
                        providerId = record.providerId,
                        keyAlias = record.alias,
                    ),
                )
            } else {
                AlgorithmPolicyDecision(
                    status = policy.defaultStatus,
                    algorithmId = "unknown",
                    purpose = purpose,
                )
            }
        val readiness = ruleset.evaluate(descriptor, keySizeBits)

        return CryptoInventoryItem(
            assetKind = CryptoInventoryAssetKind.KEY_REFERENCE,
            assetId = record.id,
            alias = record.alias,
            providerId = record.providerId,
            algorithmId = algorithmId,
            algorithmFamily = descriptor?.family,
            parameterSet = descriptor?.parameterSet,
            keySizeBits = keySizeBits,
            purpose = purpose,
            policyStatus = policyDecision.status,
            policySunsetDate = policyDecision.sunsetDate,
            quantumReadiness = readiness.verdict,
            quantumReadinessReason = readiness.reason,
            source = record.origin.name.lowercase(),
        )
    }

    private fun buildIssuedCertificateItem(
        record: IssuedCertificateRecord,
        policy: AlgorithmPolicy,
        ruleset: QuantumReadinessRuleset,
    ): CryptoInventoryItem {
        val inspected = CryptoAssetInspector.inspectCertificateDer(record.certificateDer)
        val purpose = AlgorithmPurposes.CERTIFICATE_ISSUANCE
        val policyDecision =
            if (inspected.algorithmId != null) {
                AlgorithmPolicyEvaluator.evaluate(
                    policy,
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = record.authority.tenantId,
                        purpose = purpose,
                        algorithmId = inspected.algorithmId,
                        keySizeBits = inspected.keySizeBits,
                        providerId = record.authority.providerId,
                        keyAlias = record.authority.keyAlias,
                    ),
                )
            } else {
                AlgorithmPolicyDecision(status = policy.defaultStatus, algorithmId = "unknown", purpose = purpose)
            }
        val readiness = ruleset.evaluate(inspected.descriptor, inspected.keySizeBits)

        return CryptoInventoryItem(
            assetKind = CryptoInventoryAssetKind.ISSUED_CERTIFICATE,
            assetId = "${record.authority.id}:${record.serialNumberHex}",
            alias = record.authority.keyAlias,
            providerId = record.authority.providerId,
            algorithmId = inspected.algorithmId,
            algorithmFamily = inspected.descriptor?.family,
            parameterSet = inspected.descriptor?.parameterSet,
            keySizeBits = inspected.keySizeBits,
            purpose = purpose,
            policyStatus = policyDecision.status,
            policySunsetDate = policyDecision.sunsetDate,
            quantumReadiness = readiness.verdict,
            quantumReadinessReason = readiness.reason,
            subjectDn = record.subjectDn,
            notAfter = record.notAfter,
            revoked = record.revoked,
            source = "ca_issued",
        )
    }

    private fun buildCertificateReferenceItem(
        record: CertificateReferenceRecord,
        itemKind: CryptoInventoryAssetKind,
        policy: AlgorithmPolicy,
        ruleset: QuantumReadinessRuleset,
    ): CryptoInventoryItem {
        val leafDer =
            record.certificateChainDer?.let { encoded ->
                runCatching { CertificateReferenceRecord.decodeCertificateChain(encoded).firstOrNull() }.getOrNull()
            }
        val inspected = leafDer?.let { CryptoAssetInspector.inspectCertificateDer(it) }
        val purpose =
            if (itemKind == CryptoInventoryAssetKind.TRUSTED_CERTIFICATE) {
                AlgorithmPurposes.VERIFY
            } else {
                AlgorithmPurposes.CERTIFICATE_ISSUANCE
            }
        val policyDecision =
            if (inspected?.algorithmId != null) {
                AlgorithmPolicyEvaluator.evaluate(
                    policy,
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = record.tenantId,
                        purpose = purpose,
                        algorithmId = inspected.algorithmId,
                        keySizeBits = inspected.keySizeBits,
                        providerId = record.providerId,
                        keyAlias = record.alias,
                    ),
                )
            } else {
                AlgorithmPolicyDecision(
                    status = if (purpose == AlgorithmPurposes.VERIFY) policy.defaultVerifyStatus else policy.defaultStatus,
                    algorithmId = "unknown",
                    purpose = purpose,
                )
            }
        val readiness = ruleset.evaluate(inspected?.descriptor, inspected?.keySizeBits)

        return CryptoInventoryItem(
            assetKind = itemKind,
            assetId = record.id,
            alias = record.alias,
            providerId = record.providerId,
            algorithmId = inspected?.algorithmId,
            algorithmFamily = inspected?.descriptor?.family,
            parameterSet = inspected?.descriptor?.parameterSet,
            keySizeBits = inspected?.keySizeBits,
            purpose = purpose,
            policyStatus = policyDecision.status,
            policySunsetDate = policyDecision.sunsetDate,
            quantumReadiness = readiness.verdict,
            quantumReadinessReason = readiness.reason,
            subjectDn = inspected?.subjectDn,
            notAfter = inspected?.notAfter,
            source = record.source.toStorageValue(),
        )
    }

    private fun buildTrustedCertificateItem(
        asset: TrustedCertificateAsset,
        policy: AlgorithmPolicy,
        ruleset: QuantumReadinessRuleset,
    ): CryptoInventoryItem {
        val inspected = CryptoAssetInspector.inspectCertificateDer(asset.certificateDer)
        val policyDecision =
            if (inspected.algorithmId != null) {
                AlgorithmPolicyEvaluator.evaluate(
                    policy,
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = policy.tenantId,
                        purpose = AlgorithmPurposes.VERIFY,
                        algorithmId = inspected.algorithmId,
                        keySizeBits = inspected.keySizeBits,
                        providerId = asset.providerId,
                        keyAlias = asset.alias,
                    ),
                )
            } else {
                AlgorithmPolicyDecision(
                    status = policy.defaultVerifyStatus,
                    algorithmId = "unknown",
                    purpose = AlgorithmPurposes.VERIFY,
                )
            }
        val readiness = ruleset.evaluate(inspected.descriptor, inspected.keySizeBits)

        return CryptoInventoryItem(
            assetKind = CryptoInventoryAssetKind.TRUSTED_CERTIFICATE,
            assetId = asset.assetId,
            alias = asset.alias,
            providerId = asset.providerId,
            algorithmId = inspected.algorithmId,
            algorithmFamily = inspected.descriptor?.family,
            parameterSet = inspected.descriptor?.parameterSet,
            keySizeBits = inspected.keySizeBits,
            purpose = asset.purpose,
            policyStatus = policyDecision.status,
            policySunsetDate = policyDecision.sunsetDate,
            quantumReadiness = readiness.verdict,
            quantumReadinessReason = readiness.reason,
            subjectDn = inspected.subjectDn,
            notAfter = inspected.notAfter,
            source = asset.source ?: "trust_anchor",
        )
    }
}
