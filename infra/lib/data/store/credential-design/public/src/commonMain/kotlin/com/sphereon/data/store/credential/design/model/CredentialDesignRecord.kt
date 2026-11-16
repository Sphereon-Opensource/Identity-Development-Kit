@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

/*
 * Copyright 2023-2026 Sphereon International B.V.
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

package com.sphereon.data.store.credential.design.model

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlin.jvm.JvmOverloads
import kotlin.time.Instant
import kotlin.uuid.Uuid

@JsExportCompat
@Serializable
data class LocalizedCredentialDisplay
    @JvmOverloads
    constructor(
        val locale: String,
        val name: String,
        val description: String? = null,
        val issuerNameOverride: String? = null,
        val preferredRenderVariantIds: List<Uuid> = emptyList(),
    )

@JsExportCompat
@Serializable
data class CredentialDesignRecord
    @JvmOverloads
    constructor(
        val id: Uuid,
        val tenantId: String,
        val alias: String? = null,
        val hostingMode: DesignHostingMode,
        val bindings: List<DesignBinding>,
        val credentialTemplateId: Uuid? = null,
        val issuerDesignId: Uuid? = null,
        val displays: List<LocalizedCredentialDisplay>,
        val claims: List<ClaimPresentation> = emptyList(),
        val renderVariantIds: List<Uuid> = emptyList(),
        val derivedRenderHintsId: Uuid? = null,
        val sourceSnapshotIds: List<Uuid> = emptyList(),
        val contentHash: String? = null,
        /** Optional OCA semantic attribute set this design draws from. When present, the OCA-backed
         *  credential-design resolution derives selective-disclosure and mandatory flags from it. */
        val semanticAttributeSetRef: SemanticAttributeSetRef? = null,
        /** Optional attribute-profile this design draws from. When present, credential-design
         *  resolution derives selective-disclosure and mandatory flags from the profile's resolved
         *  effective projection in preference to [semanticAttributeSetRef]. The id and pinned
         *  version are held as primitives so this IDK contract stays free of the EDK profile types. */
        val attributeProfileId: Uuid? = null,
        val attributeProfileVersion: Long? = null,
        val createdAt: Instant,
        val updatedAt: Instant,
        val credentialType: CredentialTypeDescriptor? = null,
        /**
         * Config-level default deferred-issuance policy for credentials built from this design.
         * Lowest-precedence layer of the config < template < offer merge resolved by
         * `com.sphereon.credential.issuance.pipeline.DeferralPolicyResolver`. Null means this
         * design sets no default (falls through entirely to the template/offer levels).
         */
        val deferral: CredentialDesignDeferralPolicy? = null,
        /**
         * Issuer or vendor extension members this platform does not interpret, kept exactly as supplied through save,
         * reopen, appearance edits and raw copies. Never an identity, lineage or conformance claim; see
         * [com.sphereon.data.store.credential.design.validation.CredentialDesignExtensions] for the bounds. Never encoded
         * while absent, so records without extensions keep their existing serialized form and content hash.
         */
        @EncodeDefault(EncodeDefault.Mode.NEVER)
        val extensions: JsonObject? = null,
    )
