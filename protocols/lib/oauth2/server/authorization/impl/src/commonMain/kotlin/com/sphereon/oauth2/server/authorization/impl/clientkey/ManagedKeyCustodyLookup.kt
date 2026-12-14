/*
 * Copyright 2026 Sphereon International B.V.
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

package com.sphereon.oauth2.server.authorization.impl.clientkey

import com.sphereon.core.api.model.Origin
import com.sphereon.crypto.core.ResourceControlMode
import com.sphereon.crypto.core.kms.HardwareSigningKeyCustodyProvider
import com.sphereon.crypto.core.kms.KmsProviderCapabilities
import com.sphereon.crypto.core.kms.KmsProviderRegistry
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.KeyReferenceStore
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.coroutines.cancellation.CancellationException

/** A tenant key reference together with the capabilities of the KMS provider that holds the key. */
data class ManagedKeyCustody(
    val record: KeyReferenceRecord,
    val providerCapabilities: KmsProviderCapabilities,
    val nonExportableHardwareSigningKey: Boolean? = null,
)

/** Reads a tenant's key reference and the capabilities of its KMS provider. */
interface ManagedKeyCustodyLookup {
    /** Null when the reference or its provider cannot be read; the caller then refuses custody. */
    suspend fun lookup(
        tenantId: String,
        keyReferenceId: String,
    ): ManagedKeyCustody?
}

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<ManagedKeyCustodyLookup>())
class KmsManagedKeyCustodyLookup(
    private val keyReferenceStore: KeyReferenceStore,
    private val kmsProviderRegistry: KmsProviderRegistry,
) : ManagedKeyCustodyLookup {
    override suspend fun lookup(
        tenantId: String,
        keyReferenceId: String,
    ): ManagedKeyCustody? {
        val record = keyReferenceStore.findById(tenantId, keyReferenceId).getOrNull() ?: return null
        if (record.tenantId != tenantId || record.deletedAt != null ||
            record.origin != Origin.MANAGED || record.controlMode != ResourceControlMode.PLATFORM_MANAGED
        ) return null
        return try {
            val provider = kmsProviderRegistry.getProviderById(record.providerId)
            val keyCustody = (provider as? HardwareSigningKeyCustodyProvider)?.let { custodyProvider ->
                record.kid?.let { custodyProvider.isNonExportableHardwareSigningKey(it) } ?: false
            }
            ManagedKeyCustody(record, provider.getCapabilities(), keyCustody)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null
        }
    }
}
