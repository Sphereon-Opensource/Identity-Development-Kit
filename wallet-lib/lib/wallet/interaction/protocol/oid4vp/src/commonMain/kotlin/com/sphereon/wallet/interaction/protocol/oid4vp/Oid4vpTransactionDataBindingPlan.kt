/* Copyright 2026 Sphereon International B.V. SPDX-License-Identifier: Apache-2.0 */
package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.openid.oid4vp.common.CredentialFormat
import com.sphereon.openid.oid4vp.common.TransactionDataHashAlgorithm
import com.sphereon.openid.oid4vp.holder.SelectedCredential

internal data class TransactionCredentialId(val queryId: String, val credentialId: String)
internal data class SdJwtTransactionBinding(val hashes: List<String>, val algorithm: String)

internal fun SelectedCredential.transactionCredentialId() = TransactionCredentialId(credentialQueryId, credentialId)

/**
 * Chooses exactly one selected credential for each transaction before any WSCA operation.
 * A single KB-JWT can use only one transaction hash algorithm. Search the whole assignment,
 * so choosing an early alternative cannot make a later, otherwise feasible request fail.
 * Stable DCQL order and credential IDs make preparation and submission independent of the
 * credential resolver's list ordering. Hash output retains the original transaction order.
 */
internal fun prepareTransactionDataBindings(
    request: Oid4vpSdJwtHolderBindingRequest,
): IdkResult<Map<TransactionCredentialId, SdJwtTransactionBinding>, IdkError> {
    val entries = request.request.transactionData ?: return Ok(emptyMap())
    if (entries.isEmpty()) return transactionError("Transaction data must be a non-empty array")
    if (entries.size > MAX_TRANSACTION_ENTRIES || request.selectedCredentials.size > MAX_SELECTED_CREDENTIALS ||
        entries.any { it.transactionData.credentialIds.size > MAX_SELECTED_CREDENTIALS || it.transactionData.transactionDataHashesAlg.orEmpty().size > MAX_SELECTED_CREDENTIALS } ||
        entries.sumOf { it.encoded.length.toLong() } > MAX_ENCODED_TRANSACTION_CHARACTERS
    ) return transactionLimitError()
    if (request.request.request.nonce.isNullOrBlank()) return transactionError("Transaction data requires a holder-binding nonce")
    val queries = request.request.dcqlQuery?.credentials
        ?: return transactionError("Transaction data requires a DCQL credential query")
    val queriesById = queries.associateBy { it.id }
    if (queriesById.size != queries.size) return transactionError("Transaction data requires unique DCQL query identifiers")
    for (entry in entries) {
        if (entry.encoded.isBlank() || entry.transactionData.credentialIds.isEmpty()) return transactionError("Transaction data entry is empty or has no credential binding")
        for (id in entry.transactionData.credentialIds) {
            val query = queriesById[id] ?: return transactionError("Transaction data references an unknown credential query")
            if (!query.require_cryptographic_holder_binding) return transactionError("Transaction data requires cryptographic holder binding")
        }
    }
    val candidates = request.selectedCredentials
        .filter { credential ->
            credential.credentialFormat.isSdJwt && !credential.holderKeyRef.isNullOrBlank() &&
                queriesById[credential.credentialQueryId]?.let { query -> CredentialFormat.fromValueLenient(query.format) == credential.credentialFormat } == true
        }
        .sortedWith(compareBy<SelectedCredential> { credential -> queries.indexOfFirst { it.id == credential.credentialQueryId } }.thenBy { it.credentialId })
    if (candidates.map { it.transactionCredentialId() }.toSet().size != candidates.size) {
        return transactionError("Transaction authorization has duplicate selected credential identities")
    }
    val supported = TransactionDataHashAlgorithm.entries.toSet()
    val allowed = entries.map { entry ->
        entry.transactionData.getAllowedHashAlgorithms().mapNotNull { TransactionDataHashAlgorithm.fromValue(it) }.toSet()
    }
    if (allowed.any { it.isEmpty() }) return transactionError("No supported transaction data hash algorithm was requested")
    val eligible = entries.map { entry -> candidates.indices.filter { candidates[it].credentialQueryId in entry.transactionData.credentialIds } }
    if (eligible.any { it.isEmpty() }) return transactionError("Transaction data has no selected credential capable of authorizing it")
    // Most constrained entries first reduces work without changing proof-array ordering.
    val order = entries.indices.sortedWith(compareBy<Int> { eligible[it].size }.thenBy { allowed[it].size }.thenBy { it })
    val assigned = IntArray(entries.size) { -1 }
    val commonAlgorithms = arrayOfNulls<Set<TransactionDataHashAlgorithm>>(candidates.size)
    var steps = 0
    var limitReached = false
    fun assign(depth: Int): Boolean {
        if (depth == order.size) return true
        val entry = order[depth]
        for (candidate in eligible[entry]) {
            if (++steps > MAX_ASSIGNMENT_STEPS) {
                limitReached = true
                return false
            }
            val before = commonAlgorithms[candidate]
            val intersection = (before ?: supported).intersect(allowed[entry])
            if (intersection.isEmpty()) continue
            commonAlgorithms[candidate] = intersection
            assigned[entry] = candidate
            if (assign(depth + 1)) return true
            commonAlgorithms[candidate] = before
            assigned[entry] = -1
            if (limitReached) return false
        }
        return false
    }
    if (!assign(0)) {
        return if (limitReached) transactionLimitError() else transactionError("No credential assignment has a common supported transaction data hash algorithm")
    }
    val result = linkedMapOf<TransactionCredentialId, SdJwtTransactionBinding>()
    for (candidate in candidates.indices) {
        val indexes = entries.indices.filter { assigned[it] == candidate }
        if (indexes.isEmpty()) continue
        // Registry order prefers mandatory SHA-256 when it is allowed by every assigned entry.
        val algorithm = TransactionDataHashAlgorithm.entries.first { it in commonAlgorithms[candidate]!! }
        val digest = when (algorithm) {
            TransactionDataHashAlgorithm.SHA_256 -> DigestAlg.SHA256
            TransactionDataHashAlgorithm.SHA_384 -> DigestAlg.SHA384
            TransactionDataHashAlgorithm.SHA_512 -> DigestAlg.SHA512
        }
        result[candidates[candidate].transactionCredentialId()] = SdJwtTransactionBinding(
            hashes = indexes.map { hash(entries[it].encoded.encodeToByteArray(), digest).encodeToBase64Url() },
            algorithm = algorithm.value,
        )
    }
    return Ok(result.toMap())
}

private fun transactionError(message: String): IdkResult<Nothing, IdkError> =
    Err(IdkError.fromString(code = "oid4vp.transaction_data_binding_failed", message = message))

private fun transactionLimitError(): IdkResult<Nothing, IdkError> =
    Err(IdkError.fromString(code = "oid4vp.transaction_data_limit_exceeded", message = "Transaction data negotiation exceeds supported resource limits"))

// Resource bounds protect both recursion depth and candidate-search work, independently of
// whether a counterparty supplied a satisfiable request. Exceeding them never starts WSCA.
private const val MAX_TRANSACTION_ENTRIES = 256
private const val MAX_SELECTED_CREDENTIALS = 256
private const val MAX_ASSIGNMENT_STEPS = 16_384
private const val MAX_ENCODED_TRANSACTION_CHARACTERS = 1_048_576L
