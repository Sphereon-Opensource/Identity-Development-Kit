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

package com.sphereon.openid.oid4vp.common.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.hash
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vp.common.CredentialTransactionHashes
import com.sphereon.openid.oid4vp.common.ParseTransactionDataArgs
import com.sphereon.openid.oid4vp.common.ParseTransactionDataCommand
import com.sphereon.openid.oid4vp.common.TransactionDataEntry
import com.sphereon.openid.oid4vp.common.TransactionDataError
import com.sphereon.openid.oid4vp.common.TransactionDataHashAlgorithm
import com.sphereon.openid.oid4vp.common.VerifiedTransactionDataEntry
import com.sphereon.openid.oid4vp.common.VerifiedTransactionDataPresentation
import com.sphereon.openid.oid4vp.common.VerifyTransactionDataArgs
import com.sphereon.openid.oid4vp.common.VerifyTransactionDataCommand
import com.sphereon.openid.oid4vp.common.VerifyTransactionDataCommandService
import com.sphereon.openid.oid4vp.common.VerifyTransactionDataResult
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn

import dev.zacsweers.metro.ExposeImplBinding
/**
 * Implementation of VerifyTransactionDataCommand.
 *
 * Verifies transaction data against presentation hashes.
 *
 * OpenID4VP 1.0 Final Section 8.4 and Appendix B.3.3.1:
 * "If transaction_data was sent in the Authorization Request, the Verifier MUST
 * verify that the Wallet has correctly included transaction_data_hashes in the
 * presentation."
 *
 * Verification process:
 * 1. Parse all transaction data entries
 * 2. For each entry:
 *    a. Find credentials that match the entry's credential_ids
 *    b. Compute hash of the original encoded transaction data
 *    c. Verify hash exists in the credential's transaction_data_hashes
 * 3. Require exactly one authorizing credential alternative per entry (Section 5.1)
 * 4. Return verification result with matched entries
 */
@Inject
@SingleIn(SessionScope::class)
@ExposeImplBinding
class VerifyTransactionDataCommandImpl(
    private val parseTransactionDataCommand: ParseTransactionDataCommand,
    execution: SessionExecution,
) : TypedServiceCommandAdapter<VerifyTransactionDataArgs, VerifyTransactionDataResult, IdkError>(
        commandId = VerifyTransactionDataCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<VerifyTransactionDataArgs>(),
        outputTypeToken = typeToken<VerifyTransactionDataResult>(),
    ),
    VerifyTransactionDataCommand,
    VerifyTransactionDataCommandService {
    override val commandId: String get() = VerifyTransactionDataCommand.COMMAND_ID

    override suspend fun supports(args: Any): Boolean = args is VerifyTransactionDataArgs

    override suspend fun verifyTransactionData(
        transactionData: List<String>,
        credentials: CredentialTransactionHashes,
    ): IdkResult<VerifyTransactionDataResult, IdkError> = execute(VerifyTransactionDataArgs(transactionData, credentials))

    override suspend fun doExecute(
        args: VerifyTransactionDataArgs,
        applyDuring: (VerifyTransactionDataArgs) -> VerifyTransactionDataArgs,
    ): IdkResult<VerifyTransactionDataResult, IdkError> {
        val processedArgs = applyDuring(args)
        val transactionData = processedArgs.transactionData
        val credentials = processedArgs.credentials

        if (transactionData.isEmpty()) {
            return Ok(
                VerifyTransactionDataResult(
                    verified = true,
                    verifiedEntries = emptyList(),
                ),
            )
        }

        // 1. Parse all transaction data entries
        val parseResult =
            parseTransactionDataCommand
                .execute(ParseTransactionDataArgs(transactionData))
                .getOrElse { return Err(it) }

        val parsedEntries = parseResult.entries
        val verifiedEntries = mutableListOf<VerifiedTransactionDataEntry>()
        val errors = mutableListOf<TransactionDataError>()

        // 2. Verify each transaction data entry
        for (parsedEntry in parsedEntries) {
            val verificationResult =
                verifyEntry(
                    parsedEntry.transactionData,
                    parsedEntry.transactionDataIndex,
                    parsedEntry.encoded,
                    credentials,
                )

            when (verificationResult) {
                is VerifyEntryResult.Success -> {
                    verifiedEntries.add(
                        VerifiedTransactionDataEntry(
                            transactionDataEntry = parsedEntry,
                            credentialId = verificationResult.credentialId,
                            presentations = verificationResult.presentations,
                        ),
                    )
                }

                is VerifyEntryResult.Error -> {
                    errors.add(verificationResult.error)
                }
            }
        }

        val allVerified = errors.isEmpty() && verifiedEntries.size == parsedEntries.size

        if (allVerified) {
            log.info("Successfully verified ${verifiedEntries.size} transaction data entries")
        } else {
            log.warn("Transaction data verification failed: ${errors.size} errors")
        }

        return Ok(
            VerifyTransactionDataResult(
                verified = allVerified,
                verifiedEntries = verifiedEntries,
                errors = errors,
            ),
        )
    }

    /**
     * Verify a single transaction data entry against credentials.
     */
    private fun verifyEntry(
        entry: TransactionDataEntry,
        index: Int,
        encoded: String,
        credentials: CredentialTransactionHashes,
    ): VerifyEntryResult {
        val allowedAlgs = entry.getAllowedHashAlgorithms()

        // Compute hashes for all allowed algorithms
        val hashes = mutableMapOf<String, String>()
        for (algString in allowedAlgs) {
            val alg = TransactionDataHashAlgorithm.fromValue(algString) ?: continue
            val hashBytes = computeHash(encoded, alg)
            hashes[algString] = hashBytes.encodeToBase64Url()
        }

        // credential_ids are alternatives: Section 5.1 requires the Wallet to use
        // only one referenced credential for each transaction. Try every candidate,
        // including later candidates when an earlier credential did not authorize it.
        val matches = mutableListOf<VerifyEntryResult.Success>()
        var candidateError: TransactionDataError? = null
        for (credentialId in entry.credentialIds.distinct()) {
            val credentialHashes = credentials[credentialId] ?: continue
            val presentations = mutableListOf<VerifiedTransactionDataPresentation>()
            for ((presentationIndex, hashesFromPresentation) in credentialHashes.withIndex()) {
                val algorithm = hashesFromPresentation.transactionDataHashesAlg
                val computedHash = hashes[algorithm]
                if (algorithm !in allowedAlgs || computedHash == null) {
                    candidateError = TransactionDataError.UnsupportedHashAlgorithmError(
                        message = "Transaction data entry at index $index for credential '$credentialId' uses unsupported or unrequested algorithm '$algorithm'",
                        algorithm = algorithm,
                    )
                    continue
                }
                val hashIndex = hashesFromPresentation.transactionDataHashes.indexOf(computedHash)
                if (hashIndex < 0) {
                    candidateError = TransactionDataError.HashMismatchError(
                        message = "Transaction data entry at index $index does not have a matching hash in credential '$credentialId' presentation $presentationIndex",
                        transactionDataIndex = index,
                        credentialId = credentialId,
                        presentationIndex = presentationIndex,
                        expectedHash = computedHash,
                        actualHashes = hashesFromPresentation.transactionDataHashes,
                    )
                    continue
                }
                presentations.add(
                    VerifiedTransactionDataPresentation(
                        presentationIndex = presentationIndex,
                        hash = computedHash,
                        hashAlg = algorithm,
                        credentialHashIndex = hashIndex,
                    ),
                )
            }
            if (presentations.isNotEmpty()) matches.add(VerifyEntryResult.Success(credentialId, presentations))
        }
        return when (matches.size) {
            1 -> matches.single()
            0 -> VerifyEntryResult.Error(
                candidateError ?: TransactionDataError.NoMatchingCredentialError(
                    message = "Transaction data entry at index $index does not have a matching hash in any submitted credential",
                    transactionDataIndex = index,
                    credentialIds = entry.credentialIds,
                ),
            )
            else -> VerifyEntryResult.Error(
                TransactionDataError.ValidationError(
                    message = "Transaction data entry at index $index was authorized by multiple credential alternatives; exactly one is allowed",
                    index = index,
                ),
            )
        }
    }

    /**
     * Compute hash of the encoded transaction data.
     */
    private fun computeHash(
        encoded: String,
        algorithm: TransactionDataHashAlgorithm,
    ): ByteArray {
        val data = encoded.encodeToByteArray()
        val digestAlg =
            when (algorithm) {
                TransactionDataHashAlgorithm.SHA_256 -> DigestAlg.SHA256
                TransactionDataHashAlgorithm.SHA_384 -> DigestAlg.SHA384
                TransactionDataHashAlgorithm.SHA_512 -> DigestAlg.SHA512
            }
        return hash(data, digestAlg)
    }

    /**
     * Result of verifying a single entry.
     */
    private sealed interface VerifyEntryResult {
        data class Success(
            val credentialId: String,
            val presentations: List<VerifiedTransactionDataPresentation>,
        ) : VerifyEntryResult

        data class Error(
            val error: TransactionDataError,
        ) : VerifyEntryResult
    }
}
