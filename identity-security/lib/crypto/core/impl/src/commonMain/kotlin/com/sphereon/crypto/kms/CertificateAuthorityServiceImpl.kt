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

@file:OptIn(ExperimentalStdlibApi::class)

package com.sphereon.crypto.kms

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Time
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.awesn1.crypto.pki.Pkcs10CertificationRequest
import at.asitplus.awesn1.crypto.pki.X500RelativeDistinguishedName
import at.asitplus.awesn1.crypto.pki.X509Certificate
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.awesn1.crypto.pki.X509TbsCertificate
import at.asitplus.awesn1.encoding.parse
import at.asitplus.awesn1.serialization.DER
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.core.api.log.Log
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluationRequest
import com.sphereon.crypto.core.agility.AlgorithmPolicyService
import com.sphereon.crypto.core.agility.AlgorithmPurposes
import com.sphereon.crypto.core.agility.CryptoAssetInspector
import com.sphereon.crypto.core.agility.PermissiveAlgorithmPolicyService
import com.sphereon.crypto.core.generic.CryptoAlg
import com.sphereon.crypto.core.generic.Curve
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.interop.ecSignatureToX509SignatureValue
import com.sphereon.crypto.core.interop.resolveEcdsaKmpCurve
import com.sphereon.crypto.core.interop.resolveEcdsaKmpDigest
import com.sphereon.crypto.core.interop.toEdDsaPublicKey
import com.sphereon.crypto.core.interop.toEcdsaPublicKey
import com.sphereon.crypto.core.interop.toJwk
import com.sphereon.crypto.core.interop.toRsaPkcs1PublicKey
import com.sphereon.crypto.core.interop.toSignatureAlgorithm
import com.sphereon.crypto.core.interop.toSignatureAlgorithmIdentifier
import com.sphereon.crypto.core.interop.toSubjectPublicKeyInfo
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.core.kms.CertificateAuthorityKey
import com.sphereon.crypto.core.kms.CertificateAuthorityService
import com.sphereon.crypto.core.kms.CertificateRevocation
import com.sphereon.crypto.core.kms.IssuedCertificateRecord
import com.sphereon.crypto.core.kms.IssuedCertificateStore
import com.sphereon.crypto.core.kms.IssuedCertificateStoreErrorCodes
import com.sphereon.crypto.core.kms.IssuedCrlRecord
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.kms.X509CertificateIssuanceRequest
import com.sphereon.crypto.core.kms.X509CrlRequest
import com.sphereon.crypto.core.kms.X509CrlResult
import com.sphereon.crypto.core.kms.X509CsrIssuanceRequest
import com.sphereon.crypto.core.kms.X509IssuedCertificate
import com.sphereon.crypto.core.kms.X509IssuerSpec
import com.sphereon.crypto.core.kms.X509RevocationRequest
import com.sphereon.crypto.core.kms.command.CreateRawSignatureArgs
import com.sphereon.crypto.core.kms.command.CreateRawSignatureCommand
import com.sphereon.crypto.core.kms.command.SignatureEncoding
import com.sphereon.crypto.core.x509.Certificate
import com.sphereon.crypto.core.x509.CrlReason
import com.sphereon.crypto.core.x509.CsrExtensionMode
import com.sphereon.crypto.core.x509.X509CertificateProfile
import com.sphereon.crypto.core.x509.X509CrlEncoder
import com.sphereon.crypto.core.x509.X509CrlEntry
import com.sphereon.crypto.core.x509.X509ExtensionEncoder
import com.sphereon.crypto.core.x509.X509ExtensionOids
import com.sphereon.crypto.core.x509.X509NameAttribute
import com.sphereon.crypto.core.x509.X509NameEncoder
import com.sphereon.crypto.core.x509.certificateFromBase64Der
import com.sphereon.crypto.core.x509.certificateFromDer
import com.sphereon.di.session.SessionScope
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA1
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.SHA512
import dev.whyoleg.cryptography.random.CryptographyRandom
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * KMS backed [CertificateAuthorityService]. Records go to the [IssuedCertificateStore] of the
 * application, partitioned by the session tenant, the provider id and the CA key alias.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CertificateAuthorityService>())
class CertificateAuthorityServiceImpl(
    private val keyManagerService: KeyManagerService,
    private val store: IssuedCertificateStore,
    private val execution: SessionExecution,
    // The routed signature command, not the key manager service: the key manager signs in process only, while this
    // command follows the session's routing to the KMS that holds the CA key.
    private val createRawSignature: CreateRawSignatureCommand,
    private val algorithmPolicyService: AlgorithmPolicyService,
) : CertificateAuthorityService {
    constructor(
        keyManagerService: KeyManagerService,
        store: IssuedCertificateStore,
        execution: SessionExecution,
        createRawSignature: CreateRawSignatureCommand,
    ) : this(keyManagerService, store, execution, createRawSignature, PermissiveAlgorithmPolicyService())
    override suspend fun issue(request: X509CertificateIssuanceRequest): IdkResult<X509IssuedCertificate, IdkError> =
        guard {
            val subjectRdns = X509NameEncoder.toRelativeDistinguishedNames(request.subject)
            val subjectJwk = CoseJoseKeyMappingService.toJoseJwk(request.subjectPublicKey.key)
            val issuer = resolveIssuer(request.issuer)
            val selfSigned =
                request.issuer.selfSigned ||
                    (
                        request.subjectPublicKey.alias != null && request.subjectPublicKey.alias == issuer.authority.keyAlias &&
                            (request.subjectPublicKey.providerId ?: issuer.authority.providerId) == issuer.authority.providerId
                    )
            issueCertificate(
                issuer = issuer,
                selfSigned = selfSigned,
                subjectRdns = subjectRdns,
                subjectPublicKeyInfo = subjectJwk.toSubjectPublicKeyInfo(request.subjectPublicKey.signatureAlgorithm),
                subjectThumbprint = generateJwkThumbprint(subjectJwk.toPublicKey()),
                profile = request.profile,
                csrExtensions = emptyList(),
                notBefore = request.notBefore,
                notAfter = request.notAfter,
                requestedSerial = request.serialNumber,
            )
        }

    override suspend fun issueFromCsr(request: X509CsrIssuanceRequest): IdkResult<X509IssuedCertificate, IdkError> =
        guard {
            val csr = parseAndVerifyCsr(request.csrDer)
            val csrJwk = csr.certificationRequestInfo.publicKey.toJwk()
            request.expectedSubjectPublicKey?.let { expected ->
                val expectedJwk = CoseJoseKeyMappingService.toJoseJwk(expected.key).toPublicKey()
                require(generateJwkThumbprint(expectedJwk) == generateJwkThumbprint(csrJwk)) {
                    "The CSR public key does not match the supplied subject key"
                }
            }
            val subjectRdns =
                request.subject?.let { X509NameEncoder.toRelativeDistinguishedNames(it) }
                    ?: csr.certificationRequestInfo.subjectName.also {
                        require(it.isNotEmpty()) { "The CSR has an empty subject and no subject override was given" }
                    }
            issueCertificate(
                issuer = resolveIssuer(request.issuer),
                selfSigned = request.issuer.selfSigned,
                subjectRdns = subjectRdns,
                subjectPublicKeyInfo = csr.certificationRequestInfo.publicKey,
                subjectThumbprint = generateJwkThumbprint(csrJwk),
                profile = request.profile,
                csrExtensions = honouredCsrExtensions(csr, request.csrExtensionMode, request.allowedCsrExtensionOids),
                notBefore = request.notBefore,
                notAfter = request.notAfter,
                requestedSerial = request.serialNumber,
            )
        }

    override suspend fun revoke(request: X509RevocationRequest): IdkResult<IssuedCertificateRecord, IdkError> =
        guard {
            require(request.reason != CrlReason.REMOVE_FROM_CRL) { "removeFromCRL is only used in delta CRLs and cannot be a revocation reason" }
            val authority = authorityKey(request.issuerKeyInfo)
            val now = Clock.System.now()
            store.revoke(
                authority = authority,
                serialNumberHex = normalizeSerialHex(request.serialNumberHex),
                revocation =
                    CertificateRevocation(
                        reason = request.reason,
                        revokedAt = request.revocationTime ?: now,
                        invalidityDate = request.invalidityDate,
                    ),
            )
        }

    override suspend fun listIssued(
        issuerKeyInfo: KeyInfoType<KeyType>,
        revokedOnly: Boolean,
    ): IdkResult<List<IssuedCertificateRecord>, IdkError> =
        guard {
            store.list(authorityKey(issuerKeyInfo)).map { records -> if (revokedOnly) records.filter { it.revoked } else records }
        }

    override suspend fun generateCrl(request: X509CrlRequest): IdkResult<X509CrlResult, IdkError> =
        guard {
            val issuer = resolveIssuer(request.issuer)
            val records = store.list(issuer.authority).getOrElse { return@guard Err(it) }
            signCrl(issuer, request, records)
        }

    override suspend fun currentCrl(request: X509CrlRequest): IdkResult<X509CrlResult, IdkError> =
        guard {
            val authority = authorityKey(request.issuer.keyInfo)
            val records = store.list(authority).getOrElse { return@guard Err(it) }
            val latest = store.latestCrl(authority).getOrElse { return@guard Err(it) }
            val now = request.thisUpdate ?: Clock.System.now()
            if (latest != null && latest.revocationState == revocationState(records)) {
                val halfLife = latest.thisUpdate + (latest.nextUpdate - latest.thisUpdate) / 2
                if (now < halfLife) {
                    return@guard Ok(X509CrlResult(latest.der, latest.crlNumber, latest.thisUpdate, latest.nextUpdate))
                }
            }
            signCrl(resolveIssuer(request.issuer), request, records)
        }

    // ---------------------------------------------------------------------------------------------
    // Issuance
    // ---------------------------------------------------------------------------------------------

    private suspend fun issueCertificate(
        issuer: ResolvedIssuer,
        selfSigned: Boolean,
        subjectRdns: List<X500RelativeDistinguishedName>,
        subjectPublicKeyInfo: SubjectPublicKeyInfo,
        subjectThumbprint: String,
        profile: X509CertificateProfile,
        csrExtensions: List<X509CertificateExtensionSpec>,
        notBefore: Instant,
        notAfter: Instant,
        requestedSerial: ByteArray?,
    ): IdkResult<X509IssuedCertificate, IdkError> {
        require(notAfter > notBefore) { "notAfter must be after notBefore" }
        if (selfSigned) {
            require(subjectThumbprint == issuer.publicKeyThumbprint) {
                "A self-signed certificate must certify the issuer key itself"
            }
        }
        // Enforce tenant algorithm policy for both the CA signing algorithm and the subject public key.
        val issuerPolicyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = issuer.authority.tenantId,
                    purpose = AlgorithmPurposes.CERTIFICATE_ISSUANCE,
                    algorithmId = issuer.signatureAlgorithm.descriptor?.id ?: issuer.signatureAlgorithm.serialName,
                    keySizeBits = issuer.keySizeBits ?: issuer.signatureAlgorithm.descriptor?.keySizeBits,
                    operation = "kms.ca.issue.issuer",
                    providerId = issuer.authority.providerId,
                    keyAlias = issuer.authority.keyAlias,
                ),
            )
        if (issuerPolicyCheck.isErr) {
            return Err(issuerPolicyCheck.error)
        }
        val subjectInspection = CryptoAssetInspector.inspectSubjectPublicKeyInfo(subjectPublicKeyInfo)
        if (subjectInspection.algorithmId != null) {
            val subjectPolicyCheck =
                algorithmPolicyService.enforce(
                    AlgorithmPolicyEvaluationRequest(
                        tenantId = issuer.authority.tenantId,
                        purpose = AlgorithmPurposes.CERTIFICATE_ISSUANCE,
                        algorithmId = subjectInspection.algorithmId,
                        keySizeBits = subjectInspection.keySizeBits,
                        operation = "kms.ca.issue.subject",
                        providerId = issuer.authority.providerId,
                        keyAlias = issuer.authority.keyAlias,
                    ),
                )
            if (subjectPolicyCheck.isErr) {
                return Err(subjectPolicyCheck.error)
            }
        }
        val subjectKeyIdentifier = sha1(subjectPublicKeyInfo.subjectPublicKey.bitCarryingBytes)
        val issuerName = if (selfSigned) subjectRdns else requireNotNull(issuer.name) { "The issuer name could not be determined" }
        val authorityKeyIdentifier = if (selfSigned) subjectKeyIdentifier else issuer.keyIdentifier
        val extensions = assembleExtensions(profile, csrExtensions, subjectKeyIdentifier, authorityKeyIdentifier)

        repeat(if (requestedSerial == null) SERIAL_ATTEMPTS else 1) {
            val serial = requestedSerial?.let { normalizeSerial(it) } ?: randomSerial()
            val serialHex = serial.toHexString()
            val existing = store.find(issuer.authority, serialHex).getOrElse { return Err(it) }
            if (existing != null) {
                if (requestedSerial != null) return Err(serialConflict(serialHex))
                return@repeat
            }
            val certificate =
                signCertificate(issuer, serial, issuerName, subjectRdns, subjectPublicKeyInfo, extensions, notBefore, notAfter)
            val record =
                IssuedCertificateRecord(
                    authority = issuer.authority,
                    serialNumberHex = serialHex,
                    certificateDer = certificate.der,
                    subjectDn = certificate.subjectDN,
                    notBefore = certificate.notBefore,
                    notAfter = certificate.notAfter,
                    issuedAt = Clock.System.now(),
                )
            val registered = store.register(record)
            if (registered.isOk) return Ok(X509IssuedCertificate(certificate, registered.value))
            val error = registered.error
            if (error.code != IssuedCertificateStoreErrorCodes.SERIAL_CONFLICT || requestedSerial != null) return Err(error)
        }
        return Err(IdkError.fromString(message = "Could not allocate a unique certificate serial number", code = IssuedCertificateStoreErrorCodes.SERIAL_CONFLICT))
    }

    private fun assembleExtensions(
        profile: X509CertificateProfile,
        csrExtensions: List<X509CertificateExtensionSpec>,
        subjectKeyIdentifier: ByteArray,
        authorityKeyIdentifier: ByteArray?,
    ): List<X509CertificateExtensionSpec> {
        val explicit =
            buildList {
                add(
                    X509CertificateExtensionSpec(
                        X509ExtensionOids.SUBJECT_KEY_IDENTIFIER,
                        false,
                        X509ExtensionEncoder.encodeSubjectKeyIdentifier(subjectKeyIdentifier),
                    ),
                )
                if (profile.includeAuthorityKeyIdentifier && authorityKeyIdentifier != null) {
                    add(
                        X509CertificateExtensionSpec(
                            X509ExtensionOids.AUTHORITY_KEY_IDENTIFIER,
                            false,
                            X509ExtensionEncoder.encodeAuthorityKeyIdentifier(authorityKeyIdentifier),
                        ),
                    )
                }
                addAll(X509ExtensionEncoder.profileExtensions(profile))
                addAll(profile.extensions)
            }
        val duplicates = explicit.groupBy { it.oid }.filterValues { it.size > 1 }.keys
        require(duplicates.isEmpty()) { "Certificate extension OIDs must be unique; repeated: ${duplicates.joinToString()}" }
        explicit.forEach { ObjectIdentifier(it.oid) }
        val explicitOids = explicit.map { it.oid }.toSet()
        return explicit + csrExtensions.filter { it.oid !in explicitOids }
    }

    private suspend fun signCertificate(
        issuer: ResolvedIssuer,
        serial: ByteArray,
        issuerName: List<X500RelativeDistinguishedName>,
        subjectRdns: List<X500RelativeDistinguishedName>,
        subjectPublicKeyInfo: SubjectPublicKeyInfo,
        extensions: List<X509CertificateExtensionSpec>,
        notBefore: Instant,
        notAfter: Instant,
    ): Certificate {
        val algorithmIdentifier = issuer.signatureAlgorithm.toSignatureAlgorithmIdentifier()
        val tbs =
            X509TbsCertificate(
                version = X509TbsCertificate.Version.V3,
                serialNumber = Asn1Integer.fromUnsignedByteArray(serial),
                signatureAlgorithm = algorithmIdentifier,
                issuerName = issuerName,
                validFrom = Asn1Time(notBefore),
                validUntil = Asn1Time(notAfter),
                subjectName = subjectRdns,
                subjectPublicKeyInfo = subjectPublicKeyInfo,
                extensions = extensions.map { X509CertificateExtension(ObjectIdentifier(it.oid), it.critical, it.valueDer) },
            )
        val signatureValue = signatureValue(issuer, DER.encodeToByteArray(tbs))
        val der = DER.encodeToByteArray(X509Certificate(tbs, algorithmIdentifier, signatureValue))
        return certificateFromDer(der)
    }

    private suspend fun signatureValue(
        issuer: ResolvedIssuer,
        toBeSigned: ByteArray,
    ): X509SignatureValue {
        val signed =
            createRawSignature.execute(CreateRawSignatureArgs(keyInfo = issuer.signingKeyInfo, input = toBeSigned, requireX5Chain = false))
        if (signed.isErr) throw IllegalStateException("The certificate authority key could not sign: ${signed.error.message.defaultMessage}")
        val signature = signed.value.signature
        val alreadyDer =
            when (signed.value.signatureEncoding) {
                SignatureEncoding.DER -> true
                null -> signature.size !in RAW_ECDSA_SIGNATURE_SIZES && signature.firstOrNull() == DER_SEQUENCE_TAG
                else -> false
            }
        return when {
            issuer.signatureAlgorithm.cryptoAlgorithm == CryptoAlg.ECDSA && !alreadyDer -> ecSignatureToX509SignatureValue(signature)
            else -> X509SignatureValue(signature)
        }
    }

    // ---------------------------------------------------------------------------------------------
    // CSR
    // ---------------------------------------------------------------------------------------------

    private suspend fun parseAndVerifyCsr(der: ByteArray): Pkcs10CertificationRequest {
        require(der.isNotEmpty()) { "The CSR must not be empty" }
        val csr =
            try {
                DER.decodeFromByteArray<Pkcs10CertificationRequest>(der)
            } catch (invalid: Exception) {
                throw IllegalArgumentException("The CSR is not a valid DER PKCS#10 request", invalid)
            }
        val toBeSigned = Asn1Element.parse(der).asSequence().children.first().derEncoded
        val algorithm = csr.signatureAlgorithm.toSignatureAlgorithm()
        val jwk = csr.certificationRequestInfo.publicKey.toJwk()
        val signature = csr.signatureValue.rawBytes
        val valid =
            when (algorithm) {
                SignatureAlgorithm.ECDSA_SHA256, SignatureAlgorithm.ECDSA_SHA384, SignatureAlgorithm.ECDSA_SHA512 -> {
                    val curve = resolveEcdsaKmpCurve(Curve.fromJose(requireNotNull(jwk.crv) { "The CSR EC key has no curve" }))
                    jwk
                        .toEcdsaPublicKey(provider = CryptographyProvider.Default, curve = curve)
                        .signatureVerifier(digest = resolveEcdsaKmpDigest(algorithm), format = ECDSA.SignatureFormat.DER)
                        .tryVerifySignature(toBeSigned, signature)
                }
                SignatureAlgorithm.RSA_SHA256, SignatureAlgorithm.RSA_SHA384, SignatureAlgorithm.RSA_SHA512 -> {
                    val digest =
                        when (algorithm) {
                            SignatureAlgorithm.RSA_SHA384 -> SHA384
                            SignatureAlgorithm.RSA_SHA512 -> SHA512
                            else -> SHA256
                        }
                    jwk.toRsaPkcs1PublicKey(provider = CryptographyProvider.Default, digest = digest).signatureVerifier().tryVerifySignature(toBeSigned, signature)
                }
                SignatureAlgorithm.ED25519, SignatureAlgorithm.ED448 -> {
                    val curve = if (algorithm == SignatureAlgorithm.ED448) Curve.Ed448 else Curve.Ed25519
                    jwk.toEdDsaPublicKey(provider = CryptographyProvider.Default, curve = curve)
                        .signatureVerifier()
                        .tryVerifySignature(toBeSigned, signature)
                }
                else -> {
                    val pubBytes =
                        jwk.pub?.decodeFrom(com.sphereon.core.api.Encoding.BASE64URL)
                            ?: throw IllegalArgumentException("CSR signature algorithm $algorithm is not supported")
                    when {
                        com.sphereon.crypto.pqc.PureKotlinMlDsa.paramsOrNull(algorithm) != null ->
                            com.sphereon.crypto.pqc.PureKotlinMlDsa.verify(algorithm, pubBytes, toBeSigned, signature)
                        com.sphereon.crypto.pqc.PureKotlinSlhDsa.paramsOrNull(algorithm) != null ->
                            com.sphereon.crypto.pqc.PureKotlinSlhDsa.verify(algorithm, pubBytes, toBeSigned, signature)
                        else -> throw IllegalArgumentException("CSR signature algorithm $algorithm is not supported")
                    }
                }
            }
        require(valid) { "The CSR signature does not verify against its public key" }
        return csr
    }

    private fun honouredCsrExtensions(
        csr: Pkcs10CertificationRequest,
        mode: CsrExtensionMode,
        allowed: Set<String>,
    ): List<X509CertificateExtensionSpec> {
        if (mode == CsrExtensionMode.IGNORE) return emptyList()
        val requested =
            csr.certificationRequestInfo.attributes
                .filter { it.oid.toString() == X509ExtensionOids.EXTENSION_REQUEST }
                .flatMap { attribute -> attribute.value.flatMap { it.asSequence().children } }
                .map { element ->
                    val extension = DER.decodeFromByteArray<X509CertificateExtension>(element.derEncoded)
                    X509CertificateExtensionSpec(extension.oid.toString(), extension.critical, extension.value)
                }
        val keyIdentifiers = setOf(X509ExtensionOids.SUBJECT_KEY_IDENTIFIER, X509ExtensionOids.AUTHORITY_KEY_IDENTIFIER)
        return requested
            .filter { it.oid !in keyIdentifiers }
            .filter { mode == CsrExtensionMode.ALLOW_ALL || it.oid in allowed }
            .distinctBy { it.oid }
    }

    // ---------------------------------------------------------------------------------------------
    // CRL
    // ---------------------------------------------------------------------------------------------

    private suspend fun signCrl(
        issuer: ResolvedIssuer,
        request: X509CrlRequest,
        records: List<IssuedCertificateRecord>,
    ): IdkResult<X509CrlResult, IdkError> {
        require(request.validity.isPositive()) { "CRL validity must be positive" }
        val crlPolicyCheck =
            algorithmPolicyService.enforce(
                AlgorithmPolicyEvaluationRequest(
                    tenantId = issuer.authority.tenantId,
                    purpose = AlgorithmPurposes.CERTIFICATE_ISSUANCE,
                    algorithmId = issuer.signatureAlgorithm.descriptor?.id ?: issuer.signatureAlgorithm.serialName,
                    keySizeBits = issuer.keySizeBits ?: issuer.signatureAlgorithm.descriptor?.keySizeBits,
                    operation = "kms.ca.crl",
                    providerId = issuer.authority.providerId,
                    keyAlias = issuer.authority.keyAlias,
                ),
            )
        if (crlPolicyCheck.isErr) {
            return Err(crlPolicyCheck.error)
        }
        val issuerNameDer = crlIssuerName(issuer, records)
        val keyIdentifier = crlAuthorityKeyIdentifier(issuer, records)
        val thisUpdate = Instant.fromEpochSeconds((request.thisUpdate ?: Clock.System.now()).epochSeconds)
        val nextUpdate = thisUpdate + request.validity
        val crlNumber = store.nextCrlNumber(issuer.authority).getOrElse { return Err(it) }
        val entries =
            records
                .filter { it.revoked }
                .sortedBy { it.serialNumberHex }
                .map { record ->
                    val revocation = requireNotNull(record.revocation)
                    X509CrlEntry(
                        serialNumber = record.serialNumberHex.hexToByteArray(),
                        revocationTime = revocation.revokedAt,
                        reason = revocation.reason,
                        invalidityDate = revocation.invalidityDate,
                    )
                }
        val algorithmIdentifier = issuer.signatureAlgorithm.toSignatureAlgorithmIdentifier()
        val tbs = X509CrlEncoder.encodeTbsCertList(algorithmIdentifier, issuerNameDer, thisUpdate, nextUpdate, entries, crlNumber, keyIdentifier)
        val der = X509CrlEncoder.assemble(tbs, algorithmIdentifier, signatureValue(issuer, tbs).rawBytes)
        store
            .saveCrl(
                IssuedCrlRecord(
                    authority = issuer.authority,
                    crlNumber = crlNumber,
                    der = der,
                    thisUpdate = thisUpdate,
                    nextUpdate = nextUpdate,
                    revocationState = revocationState(records),
                ),
            ).getOrElse { return Err(it) }
        return Ok(X509CrlResult(der = der, crlNumber = crlNumber, thisUpdate = thisUpdate, nextUpdate = nextUpdate))
    }

    /** The CRL issuer must equal the issuer field of the certificates it covers. */
    private fun crlIssuerName(
        issuer: ResolvedIssuer,
        records: List<IssuedCertificateRecord>,
    ): ByteArray =
        when {
            issuer.explicitCertificate != null -> tbsField(issuer.explicitCertificate.der, SUBJECT_INDEX)
            issuer.explicitName != null -> X509NameEncoder.encodeName(issuer.explicitName).derEncoded
            records.isNotEmpty() -> tbsField(records.first().certificateDer, ISSUER_INDEX)
            issuer.chainCertificate != null -> tbsField(issuer.chainCertificate.der, SUBJECT_INDEX)
            else -> throw IllegalArgumentException("The CRL issuer name could not be determined; supply the CA certificate or name")
        }

    private suspend fun crlAuthorityKeyIdentifier(
        issuer: ResolvedIssuer,
        records: List<IssuedCertificateRecord>,
    ): ByteArray =
        issuer.explicitCertificate?.let { subjectKeyIdentifierOf(it) }
            ?: records.firstNotNullOfOrNull { authorityKeyIdentifierOf(it.certificateDer) }
            ?: issuer.keyIdentifier

    private fun revocationState(records: List<IssuedCertificateRecord>): String =
        records
            .filter { it.revoked }
            .map { record ->
                val revocation = requireNotNull(record.revocation)
                "${record.serialNumberHex}:${revocation.reason.code}:${revocation.revokedAt.epochSeconds}:${revocation.invalidityDate?.epochSeconds ?: ""}"
            }.sorted()
            .joinToString(",")

    // ---------------------------------------------------------------------------------------------
    // Issuer resolution
    // ---------------------------------------------------------------------------------------------

    private class ResolvedIssuer(
        val authority: CertificateAuthorityKey,
        val signingKeyInfo: KeyInfoType<KeyType>,
        val signatureAlgorithm: SignatureAlgorithm,
        val keySizeBits: Int?,
        val publicKeyThumbprint: String,
        /** Issuer name for issued certificates; null when only self-signed issuance is possible. */
        val name: List<X500RelativeDistinguishedName>?,
        val keyIdentifier: ByteArray,
        val explicitCertificate: Certificate?,
        val explicitName: List<X500RelativeDistinguishedName>?,
        val chainCertificate: Certificate?,
    )

    private suspend fun resolveIssuer(spec: X509IssuerSpec): ResolvedIssuer {
        val authority = authorityKey(spec.keyInfo)
        // Through the key manager service rather than a provider instance: the KMS may run in another process.
        val found =
            keyManagerService.getKeyResult(
                KeyInfo<KeyType>(providerId = authority.providerId, alias = authority.keyAlias, keyVisibility = KeyVisibility.PUBLIC),
            )
        if (found.isErr) throw IllegalStateException("The certificate authority key could not be read: ${found.error.message.defaultMessage}")
        @Suppress("UNCHECKED_CAST")
        val managed =
            found.value.key as? ManagedKeyInfoType<KeyType>
                ?: throw IllegalArgumentException("The KMS has no certificate authority key '${authority.keyAlias}'")
        val publicJwk = CoseJoseKeyMappingService.toJoseJwk(managed.key).toPublicKey()
        val publicKeyThumbprint = generateJwkThumbprint(publicJwk)
        val signatureAlgorithm = spec.keyInfo.signatureAlgorithm ?: managed.signatureAlgorithm ?: defaultSignatureAlgorithm(publicJwk)
        val chainCertificate =
            (managed.x5c ?: spec.keyInfo.x5c)?.firstOrNull()?.let { encoded ->
                runCatching { certificateFromBase64Der(encoded) }.getOrNull()
            }?.takeIf { certificatePublicKeyThumbprint(it) == publicKeyThumbprint }
        spec.certificate?.let {
            require(certificatePublicKeyThumbprint(it) == publicKeyThumbprint) {
                "The issuer certificate does not belong to the issuer key"
            }
        }
        val explicitName = spec.name?.let { X509NameEncoder.toRelativeDistinguishedNames(X509NameEncoder.fromDistinguishedNameElements(it)) }
        val nameCertificate = spec.certificate ?: chainCertificate.takeIf { explicitName == null }
        val name = nameCertificate?.let { certificate -> x509Of(certificate).tbsCertificate.subjectName } ?: explicitName
        val keyIdentifier =
            nameCertificate?.let { subjectKeyIdentifierOf(it) }
                ?: sha1(publicJwk.toSubjectPublicKeyInfo(signatureAlgorithm).subjectPublicKey.bitCarryingBytes)
        return ResolvedIssuer(
            authority = authority,
            signingKeyInfo =
                KeyInfo<KeyType>(
                    providerId = authority.providerId,
                    alias = authority.keyAlias,
                    kid = managed.kid,
                    signatureAlgorithm = signatureAlgorithm,
                ),
            signatureAlgorithm = signatureAlgorithm,
            keySizeBits = CryptoAssetInspector.extractKeySizeBitsFromJwk(publicJwk),
            publicKeyThumbprint = publicKeyThumbprint,
            name = name,
            keyIdentifier = keyIdentifier,
            explicitCertificate = spec.certificate,
            explicitName = explicitName,
            chainCertificate = chainCertificate,
        )
    }

    private suspend fun authorityKey(keyInfo: KeyInfoType<KeyType>): CertificateAuthorityKey {
        val alias = keyInfo.alias
        require(!alias.isNullOrBlank()) { "The certificate authority key must be a managed KMS key with an alias" }
        val providerId = keyInfo.providerId?.takeIf { it.isNotBlank() } ?: keyManagerService.defaultProviderId()
        return CertificateAuthorityKey(tenantId = execution.tenantId, providerId = providerId, keyAlias = alias)
    }

    private fun defaultSignatureAlgorithm(jwk: Jwk): SignatureAlgorithm =
        when (jwk.kty) {
            JwaKeyType.EC ->
                when (jwk.crv) {
                    JwaCurve.P_384 -> SignatureAlgorithm.ECDSA_SHA384
                    JwaCurve.P_521 -> SignatureAlgorithm.ECDSA_SHA512
                    else -> SignatureAlgorithm.ECDSA_SHA256
                }
            JwaKeyType.RSA -> SignatureAlgorithm.RSA_SHA256
            JwaKeyType.OKP ->
                if (jwk.crv == JwaCurve.Ed448) SignatureAlgorithm.ED448 else SignatureAlgorithm.ED25519
            JwaKeyType.AKP ->
                jwk.getSignatureAlgorithm()
                    ?: throw IllegalArgumentException("AKP certificate authority key must declare a signature algorithm")
            else -> throw IllegalArgumentException("Unsupported certificate authority key type ${jwk.kty}")
        }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    private suspend fun certificatePublicKeyThumbprint(certificate: Certificate): String =
        generateJwkThumbprint(x509Of(certificate).tbsCertificate.subjectPublicKeyInfo.toJwk())

    private fun x509Of(certificate: Certificate): X509Certificate = DER.decodeFromByteArray(certificate.der)

    private fun subjectKeyIdentifierOf(certificate: Certificate): ByteArray? =
        x509Of(certificate)
            .tbsCertificate.extensions
            ?.firstOrNull { it.oid.toString() == X509ExtensionOids.SUBJECT_KEY_IDENTIFIER }
            ?.let { Asn1Element.parse(it.value).asPrimitive().content }

    private fun authorityKeyIdentifierOf(certificateDer: ByteArray): ByteArray? =
        DER
            .decodeFromByteArray<X509Certificate>(certificateDer)
            .tbsCertificate.extensions
            ?.firstOrNull { it.oid.toString() == X509ExtensionOids.AUTHORITY_KEY_IDENTIFIER }
            ?.let { extension ->
                Asn1Element
                    .parse(extension.value)
                    .asSequence()
                    .children
                    .firstOrNull { (it.derEncoded.first().toInt() and 0xFF) == 0x80 }
                    ?.let { (it as Asn1Primitive).content }
            }

    /** Returns a TBSCertificate field, accounting for the optional explicit version. */
    private fun tbsField(
        certificateDer: ByteArray,
        indexWithoutVersion: Int,
    ): ByteArray {
        val children =
            Asn1Element
                .parse(certificateDer)
                .asSequence()
                .children
                .first()
                .asSequence()
                .children
        val offset = if ((children.first().derEncoded.first().toInt() and 0xFF) == 0xA0) 1 else 0
        return children[indexWithoutVersion + offset].derEncoded
    }

    private fun serialConflict(serialHex: String) =
        IdkError.fromString(
            message = "The certificate authority already issued serial number $serialHex",
            code = IssuedCertificateStoreErrorCodes.SERIAL_CONFLICT,
        )

    private suspend inline fun <T> guard(crossinline block: suspend () -> IdkResult<T, IdkError>): IdkResult<T, IdkError> =
        try {
            block()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (invalid: IllegalArgumentException) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = invalid.message ?: "Invalid certificate authority request"))
        } catch (invalid: Asn1Exception) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = invalid.message ?: "Invalid ASN.1 input"))
        } catch (failure: Exception) {
            // The response stays generic; the cause is only logged.
            Log.app().withTag("CertificateAuthority").warn(
                "KMS_CERTIFICATE_AUTHORITY_FAILED cause=${failure::class.simpleName} message=${failure.message}",
            )
            Err(
                IdkError.fromString(
                    message = "The certificate authority operation failed",
                    code = CERTIFICATE_AUTHORITY_ERROR,
                    exception = failure,
                ),
            )
        }

    companion object {
        const val CERTIFICATE_AUTHORITY_ERROR = "KMS_CERTIFICATE_AUTHORITY_ERROR"
        const val SERIAL_NUMBER_OCTETS = 20

        /** Raw `r||s` lengths of P-256, P-384 and P-521 signatures. */
        private val RAW_ECDSA_SIGNATURE_SIZES = setOf(64, 96, 132)
        private const val DER_SEQUENCE_TAG: Byte = 0x30
        private const val SERIAL_ATTEMPTS = 5
        private const val ISSUER_INDEX = 2
        private const val SUBJECT_INDEX = 4

        /** A random positive serial number of [SERIAL_NUMBER_OCTETS] octets (RFC 5280 maximum) without a leading zero octet. */
        fun randomSerial(): ByteArray {
            val serial = CryptographyRandom.nextBytes(SERIAL_NUMBER_OCTETS)
            serial[0] = ((serial[0].toInt() and 0x7F) or 0x01).toByte()
            return serial
        }

        /** Strips leading zero octets; rejects zero, negative-looking and over-long serial numbers. */
        fun normalizeSerial(serial: ByteArray): ByteArray {
            val trimmed = serial.dropWhile { it == 0.toByte() }.toByteArray()
            require(trimmed.isNotEmpty()) { "A certificate serial number must be positive" }
            val encodedLength = trimmed.size + if (trimmed[0].toInt() and 0x80 != 0) 1 else 0
            require(encodedLength <= SERIAL_NUMBER_OCTETS) { "A certificate serial number must fit in $SERIAL_NUMBER_OCTETS octets" }
            return trimmed
        }

        /** Normalizes a hex serial (optional `0x` prefix, `:` separators, any case) to the record key form. */
        fun normalizeSerialHex(serialHex: String): String {
            val cleaned = serialHex.trim().removePrefix("0x").removePrefix("0X").replace(":", "").replace(" ", "").lowercase()
            require(cleaned.isNotEmpty() && cleaned.all { it in '0'..'9' || it in 'a'..'f' }) { "Invalid hex serial number '$serialHex'" }
            val padded = if (cleaned.length % 2 == 1) "0$cleaned" else cleaned
            return normalizeSerial(padded.hexToByteArray()).toHexString()
        }

        @OptIn(DelicateCryptographyApi::class)
        internal suspend fun sha1(input: ByteArray): ByteArray =
            CryptographyProvider.Default
                .get(SHA1)
                .hasher()
                .hash(input)
    }
}
