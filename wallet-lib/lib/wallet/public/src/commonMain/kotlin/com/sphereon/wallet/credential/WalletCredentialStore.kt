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

package com.sphereon.wallet.credential

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Err
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.wallet.credential.store.WalletCredentialProtectedDocumentRole
import kotlinx.serialization.Serializable

/**
 * Wallet credential persistence rooted in the platform blob/vault architecture.
 *
 * Implementations store credential bodies separately from [CredentialMetadata] sidecars.
 * Metadata APIs must not open or decrypt credential bodies.
 */
interface WalletCredentialStore {
    suspend fun putCredential(
        walletUnitId: String,
        record: CredentialRecord,
    ): IdkResult<CredentialRecord, IdkError>

    suspend fun getCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialRecord?, IdkError>

    /**
     * The record without its credential bodies. Adding an instance to a record or changing an
     * instance's lifecycle needs the record but none of the bodies, and opening a protected body
     * needs the holder's authorization, which a receive does not carry.
     */
    suspend fun getCredentialEnvelope(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialRecord?, IdkError> =
        getCredential(walletUnitId, credentialRecordId).map { record ->
            record?.copy(instances = record.instances.map { it.withoutRaw() })
        }

    /**
     * The record with the body of one instance only: the instance [credentialInstanceId] names, or
     * the record's first instance when no id is given or the record holds no instance with that id
     * (see [CredentialRecord.instanceForBody]). Every other instance is returned without its body.
     * A caller that reads one stored copy of a credential uses this instead of [getCredential], so a
     * store that opens each body separately opens only the one that is needed. The opened body goes
     * through the same checks [getCredential] applies to it.
     */
    suspend fun getCredentialWithInstanceBody(
        walletUnitId: String,
        credentialRecordId: String,
        credentialInstanceId: String?,
    ): IdkResult<CredentialRecord?, IdkError> =
        getCredential(walletUnitId, credentialRecordId).map { record -> record?.keepingOnlyBodyOf(credentialInstanceId) }

    /**
     * [getCredentialWithInstanceBody] with every integrity check the store has, for the record and
     * the one copy it opens.
     *
     * A stored credential is checked in full at two moments only: right before a copy is presented,
     * for that copy, and when the holder opens one credential in full detail, for the copy shown.
     * Callers at those two moments use this read; the decision belongs to the code that presents or
     * shows the credential, never to a value from a request. Every other read method of this
     * interface is an ordinary read: a store may leave out checks there that it applies here (a
     * store whose content is integrity-protected under a separate key, for example, checks that
     * protection here only), while the content is still authenticated when it is decrypted.
     *
     * A store with a single read level reads as [getCredentialWithInstanceBody]; that is the default.
     * A store that forwards to another store must forward this read as well.
     */
    suspend fun getVerifiedCredentialWithInstanceBody(
        walletUnitId: String,
        credentialRecordId: String,
        credentialInstanceId: String?,
    ): IdkResult<CredentialRecord?, IdkError> =
        getCredentialWithInstanceBody(walletUnitId, credentialRecordId, credentialInstanceId)

    /**
     * Updates presentation-history metadata without requiring callers to open credential bodies.
     * The transform may be retried by stores that use optimistic concurrency and therefore must
     * be deterministic and side-effect free. Implementations without an envelope-write primitive
     * retain the existing read/put authorization path by using the hydrated record fallback.
     */
    suspend fun updateCredentialEnvelope(
        walletUnitId: String,
        credentialRecordId: String,
        transform: (CredentialRecord) -> CredentialRecord,
    ): IdkResult<CredentialRecord?, IdkError> {
        val record = getCredential(walletUnitId, credentialRecordId).getOrElse { return Err(it) } ?: return Ok(null)
        val envelope = record.copy(instances = record.instances.map { it.withoutRaw() })
        val updated = transform(envelope)
        if (
            updated.id != envelope.id ||
            updated.walletUnitId != envelope.walletUnitId ||
            updated.instances.size != envelope.instances.size ||
            updated.instances.map { it.id }.toSet() != envelope.instances.map { it.id }.toSet() ||
            updated.instances.any { it.raw != null } ||
            updated.instances.any { updatedInstance ->
                envelope.instances.first { it.id == updatedInstance.id }.bodyStorageRef != updatedInstance.bodyStorageRef
            } ||
            updated.copy(
                updatedAt = envelope.updatedAt,
                syncState = updated.syncState.copy(localRevision = envelope.syncState.localRevision),
                instances =
                    updated.instances.map { updatedInstance ->
                        val original = envelope.instances.first { it.id == updatedInstance.id }
                        updatedInstance.copy(bindingRefs = original.bindingRefs, updatedAt = original.updatedAt)
                    },
            ) != envelope
        ) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Credential envelope updates may only change presentation history and update timestamps"))
        }
        if (updated == envelope) return Ok(envelope)
        val originalById = record.instances.associateBy { it.id }
        val hydratedUpdate =
            updated.copy(
                instances =
                    updated.instances.map { updatedInstance ->
                        val original = requireNotNull(originalById[updatedInstance.id])
                        updatedInstance.copy(raw = original.raw, bodyStorageRef = original.bodyStorageRef)
                    },
            )
        return putCredential(walletUnitId, hydratedUpdate).map { it.copy(instances = it.instances.map { instance -> instance.withoutRaw() }) }
    }

    suspend fun getMetadata(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<CredentialMetadata?, IdkError>

    suspend fun listMetadata(
        walletUnitId: String,
        filter: CredentialMetadataFilter = CredentialMetadataFilter(),
    ): IdkResult<List<CredentialMetadata>, IdkError>

    suspend fun findByCredentialTypeRef(
        walletUnitId: String,
        ref: CredentialTypeRef,
    ): IdkResult<List<CredentialMetadata>, IdkError>

    suspend fun deleteCredential(
        walletUnitId: String,
        credentialRecordId: String,
    ): IdkResult<Boolean, IdkError>
}

/**
 * The instance whose body [WalletCredentialStore.getCredentialWithInstanceBody] opens: the instance
 * [credentialInstanceId] names, or the first instance when no id is given or none has that id.
 */
fun CredentialRecord.instanceForBody(credentialInstanceId: String?): CredentialInstance? =
    credentialInstanceId?.let { id -> instances.firstOrNull { it.id == id } } ?: instances.firstOrNull()

/** This record with only the body of [CredentialRecord.instanceForBody] kept; the other instances lose theirs. */
fun CredentialRecord.keepingOnlyBodyOf(credentialInstanceId: String?): CredentialRecord {
    val selectedId = instanceForBody(credentialInstanceId)?.id
    return copy(instances = instances.map { if (it.id == selectedId) it else it.withoutRaw() })
}

/**
 * Local credential-store delegate backed by the platform blob abstraction.
 */
interface LocalWalletCredentialStore : WalletCredentialStore

/**
 * Remote credential-store delegate backed by the platform vault abstraction.
 */
interface RemoteWalletCredentialStore : WalletCredentialStore

/**
 * Opaque, already unit-protected credential material produced by a wallet app or
 * a dedicated WSCD-confined ingress. The remote store can validate bindings and
 * persist these bytes without ever receiving a credential record in plaintext.
 */
@Serializable
data class ProtectedWalletCredentialDocument(
    val credentialInstanceId: String,
    val documentRole: WalletCredentialProtectedDocumentRole,
    val protectedBody: ByteArray,
) {
    init {
        require(credentialInstanceId.isNotBlank() && protectedBody.isNotEmpty()) {
            "protected_wallet_credential_document_invalid"
        }
    }
}

@Serializable
data class ProtectedWalletCredentialIngestion(
    val walletUnitId: String,
    val credentialRecordId: String,
    val protectedRecordEnvelope: ByteArray,
    val protectedInstanceBodies: List<ProtectedWalletCredentialDocument>,
) {
    init {
        require(walletUnitId.isNotBlank() && credentialRecordId.isNotBlank() && protectedRecordEnvelope.isNotEmpty()) {
            "protected_wallet_credential_ingestion_invalid"
        }
        require(protectedInstanceBodies.map { it.credentialInstanceId }.toSet().size == protectedInstanceBodies.size) {
            "protected_wallet_credential_instance_duplicate"
        }
        require(protectedInstanceBodies.all { it.documentRole == WalletCredentialProtectedDocumentRole.CREDENTIAL_INSTANCE_BODY }) {
            "protected_wallet_credential_document_role_invalid"
        }
    }
}

interface ProtectedRemoteWalletCredentialStore {
    suspend fun putProtectedCredential(
        ingestion: ProtectedWalletCredentialIngestion,
    ): IdkResult<Unit, IdkError>
}

/**
 * Hybrid credential-store delegate that composes local blob and remote vault delegates.
 */
interface HybridWalletCredentialStoreDelegate : WalletCredentialStore
