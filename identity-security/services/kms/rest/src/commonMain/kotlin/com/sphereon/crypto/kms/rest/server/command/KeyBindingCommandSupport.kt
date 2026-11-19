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

package com.sphereon.crypto.kms.rest.server.command

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.KeyBinding
import com.sphereon.crypto.core.KeyBindingErrorCodes
import com.sphereon.crypto.core.KeyBindingScope
import com.sphereon.crypto.core.generic.ManagedKeyPair
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.impl.ManagedKeyReferenceRegistrar
import com.sphereon.crypto.kms.rest.api.command.ListKeysInput
import com.sphereon.crypto.kms.rest.api.generated.models.KeyBindingsResponse
import com.sphereon.crypto.kms.rest.api.mapper.toRest
import com.sphereon.crypto.kms.rest.api.mapper.toSdk
import com.sphereon.crypto.kms.rest.api.generated.models.KeyBinding as KeyBindingRest

/** The validated binding criteria of a key listing. */
internal data class KeyBindingCriteria(
    val scope: KeyBindingScope?,
    val resourceId: String?,
    val bound: Boolean?,
)

/**
 * Validates the binding criteria of [ListKeysInput]. An unknown scope, or a resource identifier
 * without the scope it belongs to, is an illegal argument.
 */
internal fun ListKeysInput.bindingCriteria(): IdkResult<KeyBindingCriteria, IdkError> {
    val scope =
        bindingScope?.let { value ->
            KeyBindingScope.fromValueOrNull(value)
                ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Unknown bindingScope: $value"))
        }
    if (bindingResourceId != null && scope == null) {
        return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "bindingResourceId requires bindingScope"))
    }
    if (bindingResourceId?.isBlank() == true) {
        return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "bindingResourceId must not be blank"))
    }
    return Ok(KeyBindingCriteria(scope = scope, resourceId = bindingResourceId, bound = bound))
}

/**
 * Builds a binding, reporting a blank resource identifier or purpose as an illegal argument
 * instead of throwing.
 */
internal fun keyBindingOf(
    scope: KeyBindingScope,
    resourceId: String?,
    purpose: String?,
): IdkResult<KeyBinding, IdkError> =
    try {
        Ok(KeyBinding(scope = scope, resourceId = resourceId, purpose = purpose))
    } catch (expected: IllegalArgumentException) {
        Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = expected.message ?: "Invalid key binding", throwable = expected))
    }

/** Maps a wire binding to the SDK model, reporting invalid values as an illegal argument. */
internal fun KeyBindingRest.toSdkResult(): IdkResult<KeyBinding, IdkError> =
    try {
        Ok(toSdk())
    } catch (expected: IllegalArgumentException) {
        Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = expected.message ?: "Invalid key binding", throwable = expected))
    }

internal fun KeyReferenceRecord.toKeyBindingsResponse(): KeyBindingsResponse =
    KeyBindingsResponse(
        alias = alias,
        providerId = providerId,
        kid = kid,
        bindings = bindings.toRest(),
    )

/**
 * Generates a key and binds it when the request asks for a binding. The binding is validated
 * before anything is generated, so an invalid binding never leaves a key behind. A binding that
 * cannot be recorded after generation is returned as the error of the whole operation; the key
 * then exists as a general tenant key.
 *
 * Exceptions thrown by [generate] are not caught, so every caller keeps its own mapping of
 * generation failures.
 */
internal suspend fun generateKeyWithBinding(
    registrar: ManagedKeyReferenceRegistrar,
    binding: KeyBindingRest?,
    generate: suspend () -> ManagedKeyPair,
): IdkResult<ManagedKeyPair, IdkError> {
    val keyBinding = binding?.let { it.toSdkResult().getOrElse { error -> return Err(error) } }
    val keyPair = generate()
    if (keyBinding != null) {
        registrar.addBinding(keyPair.alias, keyPair.providerId, keyBinding).getOrElse { error -> return Err(error) }
    }
    return Ok(keyPair)
}

/** The HTTP status of a key binding error. Domain errors carry no status; this is the one mapping. */
internal fun keyBindingHttpStatus(error: IdkError): Int =
    when (error.code) {
        "ILLEGAL_ARGUMENT_ERROR" -> 400
        "NOT_FOUND_ERROR",
        KeyBindingErrorCodes.KEY_NOT_FOUND,
        -> 404
        KeyBindingErrorCodes.CONFLICT -> 409
        KeyBindingErrorCodes.UNSUPPORTED -> 501
        else -> 500
    }

/** Says why a binding operation failed. Only messages written by the binding code are passed on. */
internal fun keyBindingErrorMessage(error: IdkError): String =
    when (error.code) {
        "ILLEGAL_ARGUMENT_ERROR",
        KeyBindingErrorCodes.CONFLICT,
        KeyBindingErrorCodes.KEY_NOT_FOUND,
        KeyBindingErrorCodes.UNSUPPORTED,
        -> error.message.defaultMessage?.takeIf { it.isNotBlank() } ?: KEY_BINDING_FAILED
        "NOT_FOUND_ERROR" -> "Key not found"
        else -> KEY_BINDING_FAILED
    }

private const val KEY_BINDING_FAILED = "Key binding failed"
