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

package com.sphereon.crypto.kms

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.kms.CertificateAuthorityKey
import com.sphereon.crypto.core.kms.CertificateRevocation
import com.sphereon.crypto.core.kms.IssuedCertificateRecord
import com.sphereon.crypto.core.kms.IssuedCertificateStore
import com.sphereon.crypto.core.kms.IssuedCertificateStoreErrorCodes
import com.sphereon.crypto.core.kms.IssuedCrlRecord
import com.sphereon.crypto.core.x509.CrlReason
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.atomicfu.locks.SynchronizedObject
import kotlinx.atomicfu.locks.synchronized

/**
 * Default [IssuedCertificateStore]: process memory, partitioned by [CertificateAuthorityKey]
 * (tenant, provider and key alias). Records are lost on restart, so CAs that must keep
 * revocation state replace this binding with a durable store.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class, binding = binding<IssuedCertificateStore>())
class InMemoryIssuedCertificateStore : IssuedCertificateStore {
    private val monitor = SynchronizedObject()
    private val certificates = mutableMapOf<CertificateAuthorityKey, LinkedHashMap<String, IssuedCertificateRecord>>()
    private val crlNumbers = mutableMapOf<CertificateAuthorityKey, Long>()
    private val crls = mutableMapOf<CertificateAuthorityKey, IssuedCrlRecord>()

    override suspend fun register(record: IssuedCertificateRecord): IdkResult<IssuedCertificateRecord, IdkError> =
        synchronized(monitor) {
            val issued = certificates.getOrPut(record.authority) { LinkedHashMap() }
            if (issued.containsKey(record.serialNumberHex)) {
                Err(
                    IdkError.fromString(
                        message = "The certificate authority already issued serial number ${record.serialNumberHex}",
                        code = IssuedCertificateStoreErrorCodes.SERIAL_CONFLICT,
                    ),
                )
            } else {
                issued[record.serialNumberHex] = record
                Ok(record)
            }
        }

    override suspend fun find(
        authority: CertificateAuthorityKey,
        serialNumberHex: String,
    ): IdkResult<IssuedCertificateRecord?, IdkError> = synchronized(monitor) { Ok(certificates[authority]?.get(serialNumberHex)) }

    override suspend fun list(authority: CertificateAuthorityKey): IdkResult<List<IssuedCertificateRecord>, IdkError> =
        synchronized(monitor) { Ok(certificates[authority]?.values?.reversed().orEmpty()) }

    override suspend fun listByTenant(tenantId: String): IdkResult<List<IssuedCertificateRecord>, IdkError> =
        synchronized(monitor) {
            Ok(
                certificates
                    .filterKeys { it.tenantId == tenantId }
                    .values
                    .flatMap { it.values }
                    .sortedByDescending { it.issuedAt },
            )
        }

    override suspend fun revoke(
        authority: CertificateAuthorityKey,
        serialNumberHex: String,
        revocation: CertificateRevocation,
    ): IdkResult<IssuedCertificateRecord, IdkError> =
        synchronized(monitor) {
            val issued = certificates[authority]
            val existing = issued?.get(serialNumberHex)
            when {
                existing == null ->
                    Err(IdkError.NOT_FOUND_ERROR(message = "The certificate authority did not issue serial number $serialNumberHex"))
                existing.revocation?.let { it.reason != CrlReason.CERTIFICATE_HOLD } == true ->
                    Err(
                        IdkError.fromString(
                            message = "Certificate $serialNumberHex is already revoked",
                            code = IssuedCertificateStoreErrorCodes.ALREADY_REVOKED,
                        ),
                    )
                else -> {
                    val updated = existing.copy(revocation = revocation)
                    issued[serialNumberHex] = updated
                    Ok(updated)
                }
            }
        }

    override suspend fun nextCrlNumber(authority: CertificateAuthorityKey): IdkResult<Long, IdkError> =
        synchronized(monitor) {
            val next = (crlNumbers[authority] ?: 0L) + 1
            crlNumbers[authority] = next
            Ok(next)
        }

    override suspend fun saveCrl(record: IssuedCrlRecord): IdkResult<IssuedCrlRecord, IdkError> =
        synchronized(monitor) {
            val current = crls[record.authority]
            if (current == null || current.crlNumber < record.crlNumber) crls[record.authority] = record
            Ok(record)
        }

    override suspend fun latestCrl(authority: CertificateAuthorityKey): IdkResult<IssuedCrlRecord?, IdkError> =
        synchronized(monitor) { Ok(crls[authority]) }
}
