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

package com.sphereon.crypto.core.agility

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.PublicApiCommand
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.compat.JsExportCompat
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import kotlinx.serialization.Serializable
import kotlin.experimental.ExperimentalObjCName
import kotlin.jvm.JvmOverloads
import kotlin.native.ObjCName
import kotlin.time.Instant

/** Kind of cryptographic asset reported in a tenant inventory. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CryptoInventoryAssetKind", exact = true)
enum class CryptoInventoryAssetKind {
    KEY_REFERENCE,
    ISSUED_CERTIFICATE,
    REGISTERED_CERTIFICATE,
    TRUSTED_CERTIFICATE,
}

/** Single key or certificate record in a tenant cryptographic inventory report. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CryptoInventoryItem", exact = true)
data class CryptoInventoryItem
    @JvmOverloads
    constructor(
        val assetKind: CryptoInventoryAssetKind,
        val assetId: String,
        val alias: String? = null,
        val providerId: String? = null,
        val algorithmId: String? = null,
        val algorithmFamily: AlgorithmFamily? = null,
        val parameterSet: String? = null,
        val keySizeBits: Int? = null,
        val purpose: String,
        val policyStatus: AlgorithmPolicyStatus,
        val policySunsetDate: String? = null,
        val quantumReadiness: QuantumReadinessVerdict,
        val quantumReadinessReason: String? = null,
        val subjectDn: String? = null,
        val notAfter: Instant? = null,
        val revoked: Boolean? = null,
        val source: String? = null,
    )

/** Aggregate counts for a tenant cryptographic inventory report. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CryptoInventorySummary", exact = true)
data class CryptoInventorySummary
    @JvmOverloads
    constructor(
        val totalAssets: Int = 0,
        val keyCount: Int = 0,
        val issuedCertificateCount: Int = 0,
        val registeredCertificateCount: Int = 0,
        val trustedCertificateCount: Int = 0,
        val readyCount: Int = 0,
        val notReadyCount: Int = 0,
        val notApplicableCount: Int = 0,
        val unknownCount: Int = 0,
        val allowedCount: Int = 0,
        val deprecatedCount: Int = 0,
        val forbiddenCount: Int = 0,
    )

/** Full cryptographic inventory report for a single tenant. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("CryptoInventoryReport", exact = true)
data class CryptoInventoryReport
    @JvmOverloads
    constructor(
        val tenantId: String,
        val rulesetVersion: String,
        val generatedAt: Instant,
        val summary: CryptoInventorySummary,
        val items: List<CryptoInventoryItem> = emptyList(),
    )

/**
 * Optional SPI contributing additional trusted certificates (for example from external trust
 * domain stores) to the tenant cryptographic inventory.
 */
data class TrustedCertificateAsset
    @JvmOverloads
    constructor(
        val assetId: String,
        val alias: String? = null,
        val providerId: String? = null,
        val purpose: String = "trust_anchor",
        val certificateDer: ByteArray,
        val source: String? = null,
    ) {
        override fun equals(other: Any?): Boolean =
            this === other ||
                (other is TrustedCertificateAsset &&
                    assetId == other.assetId &&
                    alias == other.alias &&
                    providerId == other.providerId &&
                    purpose == other.purpose &&
                    certificateDer.contentEquals(other.certificateDer) &&
                    source == other.source)

        override fun hashCode(): Int {
            var result = assetId.hashCode()
            result = 31 * result + (alias?.hashCode() ?: 0)
            result = 31 * result + (providerId?.hashCode() ?: 0)
            result = 31 * result + purpose.hashCode()
            result = 31 * result + certificateDer.contentHashCode()
            result = 31 * result + (source?.hashCode() ?: 0)
            return result
        }
    }

interface TrustedCertificateInventorySource {
    suspend fun listTrustedCertificates(tenantId: String): IdkResult<List<TrustedCertificateAsset>, IdkError>

    @ContributesTo(AppScope::class)
    interface Graph {
        val trustedCertificateInventorySource: TrustedCertificateInventorySource
    }
}

/** Filter arguments for [GetCryptoInventoryCommand]. */
@JsExportCompat
@Serializable
@OptIn(ExperimentalObjCName::class)
@ObjCName("GetCryptoInventoryArgs", exact = true)
data class GetCryptoInventoryArgs
    @JvmOverloads
    constructor(
        val providerId: String? = null,
        val assetKind: CryptoInventoryAssetKind? = null,
        val quantumReadiness: QuantumReadinessVerdict? = null,
        val policyStatus: AlgorithmPolicyStatus? = null,
    )

/** Command that lists every key reference and certificate for the active tenant with policy and quantum-readiness verdicts. */
@JsExportCompat
interface GetCryptoInventoryCommand :
    ServiceCommand<GetCryptoInventoryArgs, CryptoInventoryReport, IdkError>,
    PublicApiCommand {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.LIST
    override val httpEndpoint: HttpEndpointDescriptor get() = ENDPOINT

    companion object {
        const val COMMAND_ID: String = "kms.inventory.get"
        val ENDPOINT: HttpEndpointDescriptor =
            HttpEndpointDescriptor(
                method = HttpMethod.GET,
                pathPattern = "/inventory",
                produces = setOf(MediaType.ApplicationJson),
                operationId = "getCryptoInventory",
                commandId = COMMAND_ID,
                handlerCommandId = COMMAND_ID,
                tags = setOf("Inventory"),
                summary = "List tenant cryptographic inventory with policy and quantum-readiness verdicts",
            )
    }
}
