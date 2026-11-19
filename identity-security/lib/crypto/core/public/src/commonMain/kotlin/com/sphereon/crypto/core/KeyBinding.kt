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

package com.sphereon.crypto.core

import com.sphereon.core.compat.JsExportCompat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic

/**
 * The protocol role a managed key is bound to.
 *
 * A binding is optional. A key without any binding is a general tenant key. A bound key belongs
 * to one area and lets that area list its own keys without seeing the rest.
 *
 * The binding is a statement about use. It is independent of where the key lives (the provider),
 * of who controls its lifecycle ([ResourceControlMode]) and of how it became known
 * ([com.sphereon.core.api.model.Origin]); none of those may be derived from it or the reverse.
 *
 * @property value The stable storage and wire value.
 * @property exclusive When true, a key bound to this scope carries exactly one binding. A
 *   federation entity key signs federation statements only, so it can never also be an issuer,
 *   verifier, wallet or authorization server key.
 */
@Serializable
@JsExportCompat
enum class KeyBindingScope(
    val value: String,
    val exclusive: Boolean,
) {
    /** Keys of an OAuth 2.0 / OpenID Connect authorization server. */
    @SerialName("authorization_server")
    AUTHORIZATION_SERVER("authorization_server", false),

    /** Keys of a credential issuer: metadata, credential, status list and request decryption keys. */
    @SerialName("credential_issuer")
    CREDENTIAL_ISSUER("credential_issuer", false),

    /** Keys of a verifier: request object signing, client identification and response decryption keys. */
    @SerialName("verifier")
    VERIFIER("verifier", false),

    /** Keys held for a wallet: holder proof, client authentication and attestation keys. */
    @SerialName("wallet")
    WALLET("wallet", false),

    /** Federation Entity Keys. They sign federation statements and nothing else. */
    @SerialName("openid_federation")
    OPENID_FEDERATION("openid_federation", true),
    ;

    companion object {
        /** Parses a stored or wire value. Throws on a value this version does not know. */
        @JvmStatic
        fun fromValue(value: String): KeyBindingScope =
            entries.firstOrNull { it.value == value }
                ?: throw IllegalArgumentException("Unknown key binding scope: $value")

        /** Parses a stored or wire value, or returns null when it is not known. */
        @JvmStatic
        fun fromValueOrNull(value: String?): KeyBindingScope? = entries.firstOrNull { it.value == value }
    }
}

/**
 * Binds a managed key to a protocol role and, when known, to the resource that owns it.
 *
 * @property scope The role the key is used for.
 * @property resourceId The owning resource within the scope: the authorization server, issuer,
 *   verifier, wallet unit or federation entity identifier. Null binds the key to the scope as a
 *   whole. Never blank.
 * @property purpose What the key does for that resource, for example `metadata-signing`. Free
 *   form, set by the path that created the key. Never blank.
 */
@Serializable
@JsExportCompat
data class
KeyBinding
    @JvmOverloads
    constructor(
        val scope: KeyBindingScope,
        val resourceId: String? = null,
        val purpose: String? = null,
    ) {
        init {
            require(resourceId == null || resourceId.isNotBlank()) { "Key binding resourceId must not be blank" }
            require(purpose == null || purpose.isNotBlank()) { "Key binding purpose must not be blank" }
        }

        /**
         * A deterministic identity for this binding on one key. Two bindings with the same identity
         * are the same binding, so stores use it to make adding a binding idempotent. The resource
         * identifier is length prefixed, so no two different bindings share an identity.
         */
        fun identity(): String {
            val resource = resourceId.orEmpty()
            return "${scope.value}/${resource.length}:$resource/${purpose.orEmpty()}"
        }
    }

/** Error codes of key binding operations. */
object KeyBindingErrorCodes {
    /** The requested binding cannot be combined with the bindings the key already has. */
    const val CONFLICT = "KMS_KEY_BINDING_CONFLICT"

    /** The key reference store in use does not persist bindings. */
    const val UNSUPPORTED = "KMS_KEY_BINDING_UNSUPPORTED"

    /** No active key reference matches the request. */
    const val KEY_NOT_FOUND = "KMS_KEY_BINDING_KEY_NOT_FOUND"
}

/**
 * The rules every store applies before it adds a binding.
 */
object KeyBindingRules {
    /**
     * Returns null when [candidate] may be added to a key that already carries [existing], or the
     * reason it may not.
     *
     * A key may carry several bindings, because one key can legitimately serve more than one
     * resource (an issuer key that also signs that issuer's status lists, a key behind a DID that an
     * issuer and a verifier share). An exclusive scope is the exception: such a key has exactly one
     * binding.
     */
    @JvmStatic
    fun conflict(
        existing: List<KeyBinding>,
        candidate: KeyBinding,
    ): String? {
        if (existing.any { it.identity() == candidate.identity() }) return null
        if (existing.isEmpty()) return null
        if (candidate.scope.exclusive) {
            return "A key bound to ${candidate.scope.value} cannot carry any other binding"
        }
        val exclusive = existing.firstOrNull { it.scope.exclusive }
        if (exclusive != null) {
            return "The key is bound to ${exclusive.scope.value} and cannot carry any other binding"
        }
        return null
    }

    /** Returns the first conflict found when adding [candidates] in order, or null. */
    @JvmStatic
    fun conflict(candidates: List<KeyBinding>): String? {
        val accepted = mutableListOf<KeyBinding>()
        for (candidate in candidates) {
            conflict(accepted, candidate)?.let { return it }
            if (accepted.none { it.identity() == candidate.identity() }) accepted += candidate
        }
        return null
    }
}

/**
 * Whether a key with these [bindings] passes the binding criteria of [filter].
 *
 * Stores call this so that every dialect applies the same rules:
 * - `bound = false` keeps only general tenant keys, `bound = true` only bound keys.
 * - `bindingScope` keeps keys with a binding in that scope.
 * - `bindingResourceId` narrows that to one owning resource. It only applies together with a
 *   scope, because a resource identifier has no meaning outside its scope; without a scope the
 *   filter matches nothing.
 */
fun ManagedKeyReferenceFilter.matchesBindings(bindings: List<KeyBinding>): Boolean {
    bound?.let { expected -> if (bindings.isNotEmpty() != expected) return false }
    val scope = bindingScope
    val resourceId = bindingResourceId
    if (scope == null) return resourceId == null
    return bindings.any { it.scope == scope && (resourceId == null || it.resourceId == resourceId) }
}

/** Whether this filter has any binding criterion. */
val ManagedKeyReferenceFilter.hasBindingCriteria: Boolean
    get() = bound != null || bindingScope != null || bindingResourceId != null
