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

package com.sphereon.crypto.core.kms

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.generic.X509DistinguishedNameElements
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.core.x509.CrlReason
import com.sphereon.crypto.core.x509.CsrExtensionMode
import com.sphereon.crypto.core.x509.X509CertificateProfile
import com.sphereon.crypto.core.x509.X509NameAttribute
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import kotlin.jvm.JvmOverloads
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * A certificate authority backed by a KMS key: issues certificates with an
 * [X509CertificateProfile], keeps a record of every issued certificate, revokes them and signs
 * X.509 v2 CRLs. The CA private key is only used through its KMS provider.
 *
 * A CA is identified by the tenant of the session, the KMS provider id and the key alias of
 * the issuer key ([CertificateAuthorityKey]).
 */
interface CertificateAuthorityService {
    /** Issues a certificate for a public key. */
    suspend fun issue(request: X509CertificateIssuanceRequest): IdkResult<X509IssuedCertificate, IdkError>

    /**
     * Issues a certificate from a PKCS#10 request. The CSR signature is verified (proof of
     * possession). The subject comes from the CSR unless [X509CsrIssuanceRequest.subject] is set.
     * Extensions requested in the CSR are only copied when [X509CsrIssuanceRequest.csrExtensionMode]
     * allows them; the profile always wins for an OID it sets.
     */
    suspend fun issueFromCsr(request: X509CsrIssuanceRequest): IdkResult<X509IssuedCertificate, IdkError>

    /** Revokes a certificate this CA issued. A certificate on hold can be revoked again with a final reason. */
    suspend fun revoke(request: X509RevocationRequest): IdkResult<IssuedCertificateRecord, IdkError>

    /** Returns the certificates this CA issued, newest first. */
    suspend fun listIssued(
        issuerKeyInfo: KeyInfoType<KeyType>,
        revokedOnly: Boolean = false,
    ): IdkResult<List<IssuedCertificateRecord>, IdkError>

    /** Signs a new CRL with the next CRL number. */
    suspend fun generateCrl(request: X509CrlRequest): IdkResult<X509CrlResult, IdkError>

    /**
     * Returns the latest CRL when it still lists the current revocations and is in the first half
     * of its validity; otherwise signs and stores a new one.
     */
    suspend fun currentCrl(request: X509CrlRequest): IdkResult<X509CrlResult, IdkError>

    @ContributesTo(SessionScope::class)
    interface Graph {
        val certificateAuthorityService: CertificateAuthorityService
    }
}

/**
 * The issuing key and how the issuer name and authority key identifier are found.
 *
 * Resolution order for the issuer name: a self-signed request uses the subject name; otherwise
 * [certificate], then [name], then the first certificate of the KMS key's certificate chain.
 * The authority key identifier is the issuer certificate's subject key identifier, or the SHA-1
 * of the issuer public key when no certificate is known.
 */
data class X509IssuerSpec
    @JvmOverloads
    constructor(
        val keyInfo: KeyInfoType<KeyType>,
        val certificate: Certificate? = null,
        val name: X509DistinguishedNameElements? = null,
        val selfSigned: Boolean = false,
    )

data class X509CertificateIssuanceRequest
    @JvmOverloads
    constructor(
        val issuer: X509IssuerSpec,
        val subjectPublicKey: ResolvedKeyInfoType<KeyType>,
        val subject: List<X509NameAttribute>,
        val notBefore: Instant,
        val notAfter: Instant,
        val profile: X509CertificateProfile = X509CertificateProfile.EMPTY,
        /** Unsigned big-endian serial number; when null a random 20 octet positive serial is allocated. */
        val serialNumber: ByteArray? = null,
    )

data class X509CsrIssuanceRequest
    @JvmOverloads
    constructor(
        val issuer: X509IssuerSpec,
        val csrDer: ByteArray,
        val notBefore: Instant,
        val notAfter: Instant,
        val profile: X509CertificateProfile = X509CertificateProfile.EMPTY,
        /** Replaces the CSR subject when set. */
        val subject: List<X509NameAttribute>? = null,
        val csrExtensionMode: CsrExtensionMode = CsrExtensionMode.IGNORE,
        val allowedCsrExtensionOids: Set<String> = emptySet(),
        val serialNumber: ByteArray? = null,
        /** When set, the CSR public key must equal this key. */
        val expectedSubjectPublicKey: ResolvedKeyInfoType<KeyType>? = null,
    )

data class X509RevocationRequest
    @JvmOverloads
    constructor(
        val issuerKeyInfo: KeyInfoType<KeyType>,
        val serialNumberHex: String,
        val reason: CrlReason = CrlReason.UNSPECIFIED,
        val revocationTime: Instant? = null,
        val invalidityDate: Instant? = null,
    )

data class X509CrlRequest
    @JvmOverloads
    constructor(
        val issuer: X509IssuerSpec,
        val validity: Duration = 7.days,
        val thisUpdate: Instant? = null,
    )

data class X509IssuedCertificate(
    val certificate: Certificate,
    val record: IssuedCertificateRecord,
) {
    val serialNumberHex: String get() = record.serialNumberHex
}

data class X509CrlResult(
    val der: ByteArray,
    val crlNumber: Long,
    val thisUpdate: Instant,
    val nextUpdate: Instant,
) {
    override fun equals(other: Any?): Boolean =
        other is X509CrlResult && der.contentEquals(other.der) && crlNumber == other.crlNumber &&
            thisUpdate == other.thisUpdate && nextUpdate == other.nextUpdate

    override fun hashCode(): Int = der.contentHashCode() * 31 + crlNumber.hashCode()
}

/**
 * Identifies a certificate authority: the tenant, the KMS provider and the issuer key alias.
 */
data class CertificateAuthorityKey(
    val tenantId: String,
    val providerId: String,
    val keyAlias: String,
) {
    val id: String get() = "$tenantId/$providerId/$keyAlias"
}

data class CertificateRevocation(
    val reason: CrlReason,
    val revokedAt: Instant,
    val invalidityDate: Instant? = null,
)

/**
 * A certificate issued by a CA. [serialNumberHex] is the lowercase hex of the serial number
 * magnitude without leading zero octets.
 */
data class IssuedCertificateRecord(
    val authority: CertificateAuthorityKey,
    val serialNumberHex: String,
    val certificateDer: ByteArray,
    val subjectDn: String,
    val notBefore: Instant,
    val notAfter: Instant,
    val issuedAt: Instant,
    val revocation: CertificateRevocation? = null,
) {
    val revoked: Boolean get() = revocation != null && revocation.reason != CrlReason.REMOVE_FROM_CRL

    override fun equals(other: Any?): Boolean =
        other is IssuedCertificateRecord && authority == other.authority && serialNumberHex == other.serialNumberHex &&
            certificateDer.contentEquals(other.certificateDer) && revocation == other.revocation

    override fun hashCode(): Int = (authority.hashCode() * 31 + serialNumberHex.hashCode()) * 31 + certificateDer.contentHashCode()
}

/** A CRL a CA signed, kept so it can be served until it needs replacing. */
data class IssuedCrlRecord(
    val authority: CertificateAuthorityKey,
    val crlNumber: Long,
    val der: ByteArray,
    val thisUpdate: Instant,
    val nextUpdate: Instant,
    /** Fingerprint of the revocations the CRL lists. */
    val revocationState: String,
) {
    override fun equals(other: Any?): Boolean =
        other is IssuedCrlRecord && authority == other.authority && crlNumber == other.crlNumber && der.contentEquals(other.der)

    override fun hashCode(): Int = (authority.hashCode() * 31 + crlNumber.hashCode()) * 31 + der.contentHashCode()
}

object IssuedCertificateStoreErrorCodes {
    const val SERIAL_CONFLICT = "KMS_CERTIFICATE_SERIAL_CONFLICT"
    const val ALREADY_REVOKED = "KMS_CERTIFICATE_ALREADY_REVOKED"
    const val NOT_FOUND = "NOT_FOUND_ERROR"
}

/**
 * Persistence for issued certificates, revocations and CRL numbers. The default binding keeps
 * everything in memory; replace it with a durable store through Metro
 * (`@ContributesBinding(AppScope::class, replaces = [...])`) for production CAs.
 */
interface IssuedCertificateStore {
    /** Stores a newly issued certificate. Fails with [IssuedCertificateStoreErrorCodes.SERIAL_CONFLICT] when the CA already used the serial. */
    suspend fun register(record: IssuedCertificateRecord): IdkResult<IssuedCertificateRecord, IdkError>

    suspend fun find(
        authority: CertificateAuthorityKey,
        serialNumberHex: String,
    ): IdkResult<IssuedCertificateRecord?, IdkError>

    suspend fun list(authority: CertificateAuthorityKey): IdkResult<List<IssuedCertificateRecord>, IdkError>

    /** Returns every certificate issued by any CA owned by [tenantId], newest first. */
    suspend fun listByTenant(tenantId: String): IdkResult<List<IssuedCertificateRecord>, IdkError> =
        com.sphereon.core.api.Ok(emptyList())

    /**
     * Marks a certificate revoked. Fails with NOT_FOUND_ERROR for an unknown serial and with
     * [IssuedCertificateStoreErrorCodes.ALREADY_REVOKED] unless the current revocation is a
     * certificateHold.
     */
    suspend fun revoke(
        authority: CertificateAuthorityKey,
        serialNumberHex: String,
        revocation: CertificateRevocation,
    ): IdkResult<IssuedCertificateRecord, IdkError>

    /** Returns the next CRL number for the CA (monotonically increasing, starting at 1). */
    suspend fun nextCrlNumber(authority: CertificateAuthorityKey): IdkResult<Long, IdkError>

    suspend fun saveCrl(record: IssuedCrlRecord): IdkResult<IssuedCrlRecord, IdkError>

    suspend fun latestCrl(authority: CertificateAuthorityKey): IdkResult<IssuedCrlRecord?, IdkError>
}
