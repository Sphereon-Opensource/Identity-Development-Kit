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

package com.sphereon.wallet.credential.store

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.blob.BlobStoreIdResolver
import com.sphereon.data.store.blob.MetadataSearchQuery
import com.sphereon.di.session.SessionScope
import com.sphereon.wallet.credential.WalletOperation
import com.sphereon.wallet.credential.WalletOperationQueue
import com.sphereon.wallet.credential.walletPathSegment
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

private val operationJson = Json { ignoreUnknownKeys = true }

private const val OPERATION_CONTENT_TYPE = "application/vnd.sphereon.wallet.operation+json"
private const val META_WALLET_UNIT_ID = "walletUnitId"
private const val META_OPERATION_ID = "operationId"
private const val META_CREDENTIAL_RECORD_ID = "credentialRecordId"
private const val META_OPERATION_TYPE = "operationType"

/**
 * Blob-backed per-wallet operation queue used by hybrid local-first storage.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<WalletOperationQueue>())
class BlobWalletOperationQueue(
    private val blobService: BlobService,
    private val storeIds: BlobStoreIdResolver,
) : WalletOperationQueue {
    private fun walletStoreId(): String = storeIds.requireStoreId(WALLET_STORE_ID_KEY)

    override suspend fun enqueue(
        walletUnitId: String,
        operation: WalletOperation,
    ): IdkResult<WalletOperation, IdkError> {
        if (operation.walletUnitId != walletUnitId) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "operation.walletUnitId must match walletUnitId"))
        }

        val result =
            blobService.storeBlob(
                target =
                    BlobInfo(
                        storeId = walletStoreId(),
                        path = operationPath(walletUnitId, operation.id),
                        contentType = OPERATION_CONTENT_TYPE,
                        metadata = operationIndex(operation),
                    ),
                data = operationJson.encodeToString(operation).encodeToByteArray(),
            )
        return if (result.isOk) Ok(operation) else Err(result.error)
    }

    override suspend fun listPending(walletUnitId: String): IdkResult<List<WalletOperation>, IdkError> {
        val findResult =
            blobService.findByMetadata(
                info = BlobInfo(storeId = walletStoreId()),
                query =
                    MetadataSearchQuery(
                        pathPrefix = operationPrefix(walletUnitId),
                        customMetadata = mapOf(META_WALLET_UNIT_ID to walletUnitId),
                        maxResults = 1000,
                    ),
            )
        if (findResult.isErr) return Err(findResult.error)

        val operations = mutableListOf<WalletOperation>()
        for (descriptor in findResult.value) {
            val getResult = blobService.getBlob(BlobInfo(path = descriptor.path, storeId = descriptor.storeId))
            if (getResult.isOk) {
                val operation = operationJson.decodeFromString<WalletOperation>(getResult.value.data.decodeToString())
                if (operation.walletUnitId == walletUnitId) operations += operation
            }
        }
        return Ok(operations.sortedBy { it.createdAt })
    }

    override suspend fun remove(
        walletUnitId: String,
        operationId: String,
    ): IdkResult<Boolean, IdkError> {
        val result = blobService.deleteBlob(BlobInfo(storeId = walletStoreId(), path = operationPath(walletUnitId, operationId)))
        return if (result.isOk) Ok(result.value) else Err(result.error)
    }

    private fun operationIndex(operation: WalletOperation): Map<String, String> =
        buildMap {
            put(META_WALLET_UNIT_ID, operation.walletUnitId)
            put(META_OPERATION_ID, operation.id)
            put(META_OPERATION_TYPE, operation.operationType.name)
            operation.credentialRecordId?.let { put(META_CREDENTIAL_RECORD_ID, it) }
        }
}

internal fun operationPrefix(walletUnitId: String): String = "wallet-units/${walletPathSegment(walletUnitId, "walletUnitId")}/ops/"

internal fun operationPath(
    walletUnitId: String,
    operationId: String,
): String = operationPrefix(walletUnitId) + walletPathSegment(operationId, "operationId")
