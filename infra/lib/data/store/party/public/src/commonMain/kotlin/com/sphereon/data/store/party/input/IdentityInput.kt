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

@file:OptIn(ExperimentalUuidApi::class)

package com.sphereon.data.store.party.input

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.data.store.party.model.IdentityPrivacyMode
import com.sphereon.data.store.party.model.IdentityRole
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmOverloads
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * Input for creating a new identity.
 *
 * The [id] is optional - if not provided, the system will generate one.
 */
@JsExportCompat
@Serializable
data class IdentityCreateInput
    @JvmOverloads
    constructor(
        /** Optional ID - if null, system generates one */
        @SerialName("partyId")
        val id: Uuid? = null,
        /** The role of this identity in the credential ecosystem */
        @SerialName("identityRole")
        val identityRole: IdentityRole,
        /** Whether this is the default identity for the owning party */
        @SerialName("isDefault")
        val isDefault: Boolean = false,
        /** The owning person/org party (null = unowned) */
        @SerialName("ownerId")
        val ownerId: Uuid? = null,
        /** Controls whether readable profile data may exist on bound Party records. */
        @SerialName("privacyMode")
        val privacyMode: IdentityPrivacyMode = IdentityPrivacyMode.PARTY_PROFILED,
        /**
         * The specialization this identity serves when it is intrinsically role-scoped
         * (null = party-global, fan-out-then-filter applies at login).
         */
        @SerialName("specializationSubtype")
        val specializationSubtype: String? = null,
    )

/**
 * Input for updating an existing identity.
 *
 * The [id] is required to identify which identity to update.
 * All other fields are optional - only non-null values will be updated.
 */
@JsExportCompat
@Serializable
data class IdentityUpdateInput
    @JvmOverloads
    constructor(
        /** Required - the identity to update */
        @SerialName("partyId")
        val id: Uuid,
        /** New identity role (null = keep current) */
        @SerialName("identityRole")
        val identityRole: IdentityRole? = null,
        /** New default flag (null = keep current) */
        @SerialName("isDefault")
        val isDefault: Boolean? = null,
        /** New privacy mode (null = keep current) */
        @SerialName("privacyMode")
        val privacyMode: IdentityPrivacyMode? = null,
        /**
         * New owning person/org party (null = keep current). Attaches an identity that was first
         * recorded without an owner, for example on a first encounter, to the party it belongs to.
         */
        @SerialName("ownerId")
        val ownerId: Uuid? = null,
    )
