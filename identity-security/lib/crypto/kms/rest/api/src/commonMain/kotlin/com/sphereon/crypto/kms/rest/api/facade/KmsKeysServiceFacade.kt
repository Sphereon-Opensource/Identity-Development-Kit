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

package com.sphereon.crypto.kms.rest.api.facade

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceFacade
import com.sphereon.crypto.core.KeyBinding
import com.sphereon.crypto.core.KeyBindingScope
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyOutput
import com.sphereon.crypto.kms.rest.api.generated.models.KeyBindingsResponse
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceResponse
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyGlobal
import com.sphereon.crypto.kms.rest.api.generated.models.GenerateKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.GetKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ListKeysResponse
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKey
import com.sphereon.crypto.kms.rest.api.generated.models.ImportKeyResponse
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/**
 * Service facade for KMS Keys operations.
 *
 * Provides a convenient API for key management operations while delegating
 * to individual ServiceCommand implementations for transport routing,
 * policy enforcement, and audit logging.
 *
 * **Usage:**
 * ```kotlin
 * // Inject the facade
 * @Inject
 * class MyService(private val kmsFacade: KmsKeysServiceFacade) {
 *     suspend fun getKey(aliasOrKid: String): KeyInfo? {
 *         return kmsFacade.getKey(aliasOrKid).getOrNull()?.keyInfo
 *     }
 * }
 * ```
 *
 * **Benefits over direct service injection:**
 * - Policy enforcement via command execution pipeline
 * - Audit logging for all operations
 * - Transport-agnostic (local, HTTP, gRPC)
 * - Consistent error handling via IdkResult
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("KmsKeysServiceFacade", exact = true)
interface KmsKeysServiceFacade : ServiceFacade {
    override val serviceId: String get() = "kms.keys"

    /**
     * Gets a key by alias or kid.
     *
     * @param aliasOrKid Key alias or kid
     * @param providerId Optional provider ID to scope the lookup
     * @return The key info wrapped in GetKeyResponse
     */
    suspend fun getKey(
        aliasOrKid: String,
        providerId: String? = null,
    ): IdkResult<GetKeyResponse, IdkError>

    /**
     * Lists all keys.
     *
     * @param providerId Optional provider ID to filter keys
     * @return List of key infos wrapped in ListKeysResponse
     */
    suspend fun listKeys(providerId: String? = null): IdkResult<ListKeysResponse, IdkError>

    /**
     * Imports externally supplied key material.
     *
     * @param importKey Key import request
     * @return The imported key info wrapped in ImportKeyResponse
     */
    suspend fun importKey(importKey: ImportKey): IdkResult<ImportKeyResponse, IdkError>

    /**
     * Generates a new key.
     *
     * @param generateKey Key generation request
     * @return The generated key pair wrapped in GenerateKeyResponse
     */
    suspend fun generateKey(generateKey: GenerateKeyGlobal): IdkResult<GenerateKeyResponse, IdkError>

    /**
     * Deletes a key.
     *
     * @param aliasOrKid Key alias or kid to delete
     * @param providerId Optional provider ID to scope the deletion
     * @return Deletion result
     */
    suspend fun deleteKey(
        aliasOrKid: String,
        providerId: String? = null,
    ): IdkResult<DeleteKeyOutput, IdkError>

    /**
     * Registers an existing provider key for platform use.
     *
     * @param providerId The provider that holds the key
     * @param alias Alias to register the key under
     * @param kid Optional kid for the key
     * @param binding Optional binding of the key to the protocol role it is registered for
     * @return Registration result
     */
    suspend fun registerKeyReference(
        providerId: String,
        alias: String,
        kid: String? = null,
        binding: KeyBinding? = null,
    ): IdkResult<RegisterKeyReferenceResponse, IdkError>

    /**
     * Lists keys by binding. The criteria are applied by the server.
     *
     * @param bindingScope Keep only keys bound to this protocol role
     * @param bindingResourceId Keep only keys bound to this owning resource; requires [bindingScope]
     * @param bound `false` keeps only general tenant keys, `true` only bound keys
     * @param providerId Optional provider ID to filter keys
     */
    suspend fun listKeysByBinding(
        bindingScope: KeyBindingScope?,
        bindingResourceId: String? = null,
        bound: Boolean? = null,
        providerId: String? = null,
    ): IdkResult<ListKeysResponse, IdkError>

    /**
     * Binds a key to a protocol role and, optionally, its owning resource. Adding a binding the key
     * already has changes nothing.
     */
    suspend fun bindKey(
        aliasOrKid: String,
        binding: KeyBinding,
        providerId: String? = null,
    ): IdkResult<KeyBindingsResponse, IdkError>

    /** Removes one binding from a key. The key itself is never deleted. */
    suspend fun unbindKey(
        aliasOrKid: String,
        binding: KeyBinding,
        providerId: String? = null,
    ): IdkResult<KeyBindingsResponse, IdkError>
}
