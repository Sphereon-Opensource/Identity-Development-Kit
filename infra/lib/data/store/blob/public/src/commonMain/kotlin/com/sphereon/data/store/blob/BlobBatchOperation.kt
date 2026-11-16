/* Copyright 2026 Sphereon International B.V. Licensed under Apache-2.0. */
package com.sphereon.data.store.blob

/**
 * A conditional mutation in one prepared store and tenant. Only authoritative blob values and
 * revisions participate; metadata indexes and events are outside the transaction. Non-empty
 * custom metadata, backend options and digest requests are unsupported and rejected beforehand.
 * Every condition is checked in the same transaction as the mutations; any conflict or write
 * failure rolls the whole transaction back. Results contain put descriptors in operation order.
 */
sealed interface BlobBatchOperation {
    val target: BlobInfo
    data class Put(override val target: BlobInfo, val data: ByteArray, val options: PutOptions = PutOptions.DEFAULT) : BlobBatchOperation
    data class Delete(override val target: BlobInfo, val options: DeleteOptions) : BlobBatchOperation
}
