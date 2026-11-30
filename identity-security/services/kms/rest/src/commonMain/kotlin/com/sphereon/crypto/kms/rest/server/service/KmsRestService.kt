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

package com.sphereon.crypto.kms.rest.server.service

import com.sphereon.crypto.core.KeyBindingScope
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.ManagedKeyReference
import com.sphereon.crypto.core.ManagedKeyReferenceFilter
import com.sphereon.crypto.core.hasBindingCriteria
import com.sphereon.crypto.core.matchesBindings
import com.sphereon.crypto.core.RegisteredManagedKeyInfo
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.ManagedKeyPair
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwkUse
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@OptIn(ExperimentalObjCName::class)
@ObjCName("KmsRestService", exact = true)
interface KmsRestService {
    suspend fun getKey(
        aliasOrKid: String,
        providerId: String? = null,
    ): ManagedKeyInfoType<*>

    /**
     * Returns persisted lifecycle metadata for a registered key when it exists.
     * Provider inventory without a persisted provenance record returns null.
     */
    suspend fun getKeyReference(
        aliasOrKid: String,
        providerId: String? = null,
    ): ManagedKeyReference? = null

    suspend fun listKeys(providerId: String? = null): Array<ManagedKeyReference>

    /**
     * Lists keys that match binding criteria. The criteria are applied here, on the server, so a
     * caller that passes a scope never receives a key outside it.
     *
     * - [bindingScope] keeps keys bound to that protocol role.
     * - [bindingResourceId] narrows that to one owning resource and requires [bindingScope].
     * - [bound] `false` keeps only general tenant keys, `true` only bound keys.
     *
     * The default implementation lists by provider and filters the references it gets back. A
     * listing whose references carry no bindings (provider iteration without a key reference
     * store) therefore returns no key for a scope filter, which is the closed outcome, and every
     * key for `bound = false`. Without any criterion it is exactly [listKeys].
     *
     * @throws IllegalArgumentException when [bindingResourceId] is given without [bindingScope]
     */
    suspend fun listKeysByBinding(
        providerId: String?,
        bindingScope: KeyBindingScope?,
        bindingResourceId: String?,
        bound: Boolean?,
    ): Array<ManagedKeyReference> {
        val filter = keyBindingFilter(providerId, bindingScope, bindingResourceId, bound)
        val keys = listKeys(providerId)
        return if (filter.hasBindingCriteria) keys.filter { filter.matchesBindings(it.bindings) }.toTypedArray() else keys
    }

    suspend fun storeKey(
        keyInfo: ResolvedKeyInfoType<*>,
        certChain: Array<String>? = null,
    ): ManagedKeyInfoType<*>

    suspend fun generateKey(
        alias: String? = null,
        use: JwkUse? = null,
        keyOperations: Array<KeyOperations>? = null,
        alg: SignatureAlgorithm? = null,
        providerId: String? = null,
    ): ManagedKeyPair

    suspend fun deleteKey(
        aliasOrKid: String,
        providerId: String? = null,
    ): Boolean
}

/**
 * A canonical stored alias can reuse the reference its key resolution already read.
 * Kid-based and provider-synthetic results still perform the normal lifecycle lookup.
 */
internal suspend fun KmsRestService.resolveKeyReference(
    aliasOrKid: String,
    key: ManagedKeyInfoType<*>,
): ManagedKeyReference? =
    (key as? RegisteredManagedKeyInfo<*>)?.registeredReference
        ?.takeIf { it.providerId == key.providerId && it.alias == aliasOrKid }
        ?: getKeyReference(aliasOrKid, key.providerId)

/**
 * Builds the reference filter for binding criteria and rejects the combination that has no
 * meaning: a resource identifier without the scope it belongs to.
 *
 * @throws IllegalArgumentException when [bindingResourceId] is given without [bindingScope], or
 *   when [bindingResourceId] is blank
 */
fun keyBindingFilter(
    providerId: String?,
    bindingScope: KeyBindingScope?,
    bindingResourceId: String?,
    bound: Boolean?,
): ManagedKeyReferenceFilter {
    require(bindingResourceId == null || bindingScope != null) { "bindingResourceId requires bindingScope" }
    require(bindingResourceId == null || bindingResourceId.isNotBlank()) { "bindingResourceId must not be blank" }
    return ManagedKeyReferenceFilter(
        providerId = providerId,
        bindingScope = bindingScope,
        bindingResourceId = bindingResourceId,
        bound = bound,
    )
}
