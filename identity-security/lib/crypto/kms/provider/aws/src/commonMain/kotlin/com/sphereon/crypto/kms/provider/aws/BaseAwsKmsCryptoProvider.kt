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

package com.sphereon.crypto.kms.provider.aws

import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.generic.CryptoAlg
import com.sphereon.crypto.core.generic.Curve
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.generic.ManagedKeyPair
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.kms.CertificateOptions
import com.sphereon.crypto.core.kms.ContentEncryptionAlgorithm
import com.sphereon.crypto.core.kms.EncryptionResult
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.KeyAgreementAlgorithm
import com.sphereon.crypto.core.kms.KeyStorageType
import com.sphereon.crypto.core.kms.KeyStoreService
import com.sphereon.crypto.core.kms.KeyWrapAlgorithm
import com.sphereon.crypto.core.kms.KmsProvider
import com.sphereon.crypto.core.kms.KmsProviderCapabilities
import com.sphereon.crypto.core.kms.KmsProviderOperation
import com.sphereon.crypto.core.kms.OperationCapability
import com.sphereon.crypto.core.kms.model.AwsKmsClientConfig
import com.sphereon.crypto.core.kms.model.KeyProviderSettings
import com.sphereon.crypto.core.kms.model.KeyProviderType
import com.sphereon.crypto.core.sign.model.SignInput
import com.sphereon.crypto.core.sign.model.SignOutput
import com.sphereon.crypto.core.sign.model.Signature

abstract class BaseAwsKmsCryptoProvider(
    override val settings: KeyProviderSettings,
) : KmsProvider,
    KeyStoreService {
    init {
        check(settings.id.isNotBlank()) { "Missing ID in settings.id" }
        requireNotNull(settings.config.aws) { "Missing AWS KMS configuration in settings.config.aws" }
        check(settings.config.type == KeyProviderType.AWS_KMS) { "Invalid key provider type: ${settings.config.type}. Expected AWS_KMS" }
    }

    protected val awsConfig: AwsKmsClientConfig = settings.config.aws!!

    override val id: String = settings.id

    /**
     * Returns the full capabilities of this AWS KMS provider.
     */
    override fun getCapabilities(): KmsProviderCapabilities =
        KmsProviderCapabilities(
            providerId = id,
            providerType = settings.config.type.name,
            // Storage capabilities
            storageTypes = arrayOf(KeyStorageType.HARDWARE),
            supportsKeyImport = true,
            supportsKeyExport = false, // AWS KMS doesn't allow private key export
            exposePrivateKeys = false,
            // Operations
            operations =
                arrayOf(
                    OperationCapability(
                        operation = KmsProviderOperation.GENERATE_KEY,
                        supported = true,
                        notes = "Supports EC (P-256, P-384, P-521), RSA (2048, 3072, 4096), ML-DSA (44, 65, 87), and ML-KEM (512, 768, 1024) key generation",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.IMPORT_KEY,
                        supported = true,
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.REGISTER_KEY_REFERENCE,
                        supported = true,
                        notes = "Inspects an existing AWS KMS key and registers only its public reference",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.EXPORT_KEY,
                        supported = false,
                        notes = "AWS KMS does not support private key export",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.DELETE_KEY,
                        supported = true,
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.SIGN,
                        supported = true,
                        signatureAlgorithms =
                            arrayOf(
                                SignatureAlgorithm.ECDSA_SHA256,
                                SignatureAlgorithm.ECDSA_SHA384,
                                SignatureAlgorithm.ECDSA_SHA512,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1,
                                SignatureAlgorithm.RSA_SHA256,
                                SignatureAlgorithm.RSA_SHA384,
                                SignatureAlgorithm.RSA_SHA512,
                                SignatureAlgorithm.ML_DSA_44,
                                SignatureAlgorithm.ML_DSA_65,
                                SignatureAlgorithm.ML_DSA_87,
                            ),
                        notes = "Supports ECDSA, RSA (PKCS#1 v1.5 and PSS), and FIPS 204 ML-DSA (ML_DSA_SHAKE_256, RAW/EXTERNAL_MU)",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.SIGN_DIGEST,
                        supported = true,
                        signatureAlgorithms =
                            arrayOf(
                                SignatureAlgorithm.ECDSA_SHA256,
                                SignatureAlgorithm.ECDSA_SHA384,
                                SignatureAlgorithm.ECDSA_SHA512,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1,
                                SignatureAlgorithm.RSA_SHA256,
                                SignatureAlgorithm.RSA_SHA384,
                                SignatureAlgorithm.RSA_SHA512,
                            ),
                        notes = "Uses AWS KMS Sign with MessageType=DIGEST; ECDSA DER/RAW normalization is handled at the provider boundary",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.VERIFY,
                        supported = true,
                        signatureAlgorithms =
                            arrayOf(
                                SignatureAlgorithm.ECDSA_SHA256,
                                SignatureAlgorithm.ECDSA_SHA384,
                                SignatureAlgorithm.ECDSA_SHA512,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1,
                                SignatureAlgorithm.RSA_SHA256,
                                SignatureAlgorithm.RSA_SHA384,
                                SignatureAlgorithm.RSA_SHA512,
                                SignatureAlgorithm.ML_DSA_44,
                                SignatureAlgorithm.ML_DSA_65,
                                SignatureAlgorithm.ML_DSA_87,
                            ),
                        notes = "Supports ECDSA, RSA (PKCS#1 v1.5 and PSS), and FIPS 204 ML-DSA signature verification",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.VERIFY_DIGEST,
                        supported = true,
                        signatureAlgorithms =
                            arrayOf(
                                SignatureAlgorithm.ECDSA_SHA256,
                                SignatureAlgorithm.ECDSA_SHA384,
                                SignatureAlgorithm.ECDSA_SHA512,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1,
                                SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1,
                                SignatureAlgorithm.RSA_SHA256,
                                SignatureAlgorithm.RSA_SHA384,
                                SignatureAlgorithm.RSA_SHA512,
                            ),
                        notes = "Uses AWS KMS Verify with MessageType=DIGEST; ECDSA DER/RAW normalization is handled at the provider boundary",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.ENCRYPT,
                        supported = true,
                        contentEncryptionAlgorithms =
                            arrayOf(
                                ContentEncryptionAlgorithm.A128GCM,
                                ContentEncryptionAlgorithm.A192GCM,
                                ContentEncryptionAlgorithm.A256GCM,
                                ContentEncryptionAlgorithm.A128CBC_HS256,
                                ContentEncryptionAlgorithm.A192CBC_HS384,
                                ContentEncryptionAlgorithm.A256CBC_HS512,
                            ),
                        notes = "AWS KMS supports AES encryption operations",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.DECRYPT,
                        supported = true,
                        contentEncryptionAlgorithms =
                            arrayOf(
                                ContentEncryptionAlgorithm.A128GCM,
                                ContentEncryptionAlgorithm.A192GCM,
                                ContentEncryptionAlgorithm.A256GCM,
                                ContentEncryptionAlgorithm.A128CBC_HS256,
                                ContentEncryptionAlgorithm.A192CBC_HS384,
                                ContentEncryptionAlgorithm.A256CBC_HS512,
                            ),
                        notes = "AWS KMS supports AES decryption operations",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.WRAP_KEY,
                        supported = true,
                        keyWrapAlgorithms =
                            arrayOf(
                                KeyWrapAlgorithm.RSA_OAEP,
                                KeyWrapAlgorithm.RSA_OAEP_256,
                            ),
                        notes = "AWS KMS supports RSA-OAEP key wrapping",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.UNWRAP_KEY,
                        supported = true,
                        keyWrapAlgorithms =
                            arrayOf(
                                KeyWrapAlgorithm.RSA_OAEP,
                                KeyWrapAlgorithm.RSA_OAEP_256,
                            ),
                        notes = "AWS KMS supports RSA-OAEP key unwrapping",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.KEY_AGREEMENT,
                        supported = true,
                        keyAgreementAlgorithms = arrayOf(KeyAgreementAlgorithm.ECDH_ES),
                        notes = "ECDH supported via DeriveSharedSecret API. Requires AWS KMS keys with KEY_AGREEMENT usage.",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.ECDH_DERIVE_RAW_X,
                        supported = true,
                        keyAgreementAlgorithms = arrayOf(KeyAgreementAlgorithm.ECDH_ES),
                        notes = "Returns the raw shared-secret x-coordinate from AWS KMS DeriveSharedSecret",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.ECDH_DERIVE_KDF,
                        supported = true,
                        keyAgreementAlgorithms = arrayOf(KeyAgreementAlgorithm.ECDH_ES),
                        notes = "Applies IDK ConcatKDF to the AWS KMS raw shared secret",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.EC_POINT_MULTIPLY,
                        supported = true,
                        keyAgreementAlgorithms = arrayOf(KeyAgreementAlgorithm.ECDH_ES),
                        notes = "Provider-backed raw-X point multiplication via AWS KMS DeriveSharedSecret",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.KEM_ENCAPSULATE,
                        supported = true,
                        kemAlgorithms =
                            arrayOf(
                                KemAlgorithm.ML_KEM_512,
                                KemAlgorithm.ML_KEM_768,
                                KemAlgorithm.ML_KEM_1024,
                            ),
                        notes = "FIPS 203 ML-KEM encapsulation via AWS KMS Encapsulate API (EncapsulationAlgorithm=ML_KEM)",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.KEM_DECAPSULATE,
                        supported = true,
                        kemAlgorithms =
                            arrayOf(
                                KemAlgorithm.ML_KEM_512,
                                KemAlgorithm.ML_KEM_768,
                                KemAlgorithm.ML_KEM_1024,
                            ),
                        notes = "FIPS 203 ML-KEM decapsulation inside AWS KMS FIPS 140-3 Level 3 HSMs via Decapsulate API",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.GENERATE_CERTIFICATE,
                        supported = false,
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.IMPORT_CERTIFICATE,
                        supported = false,
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.X509_CHAIN_VALIDATION,
                        supported = false,
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.HARDWARE_BACKED,
                        supported = true,
                        notes = "AWS KMS uses HSM-backed keys",
                    ),
                    OperationCapability(
                        operation = KmsProviderOperation.ATTESTATION,
                        supported = false,
                    ),
                ),
            // Key type support
            supportedKeyTypes = arrayOf(KeyTypeMapping.EC, KeyTypeMapping.RSA, KeyTypeMapping.AKP),
            supportedCurves = arrayOf(Curve.P_256, Curve.P_384, Curve.P_521),
            // Algorithm support
            supportedCryptoAlgorithms = arrayOf(CryptoAlg.ECDSA, CryptoAlg.RSA, CryptoAlg.ML_DSA, CryptoAlg.ML_KEM),
            supportedDigestAlgorithms = arrayOf(DigestAlg.SHA256, DigestAlg.SHA384, DigestAlg.SHA512),
            signatureAlgorithms =
                arrayOf(
                    SignatureAlgorithm.ECDSA_SHA256,
                    SignatureAlgorithm.ECDSA_SHA384,
                    SignatureAlgorithm.ECDSA_SHA512,
                    SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1,
                    SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1,
                    SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1,
                    SignatureAlgorithm.RSA_SHA256,
                    SignatureAlgorithm.RSA_SHA384,
                    SignatureAlgorithm.RSA_SHA512,
                    SignatureAlgorithm.ML_DSA_44,
                    SignatureAlgorithm.ML_DSA_65,
                    SignatureAlgorithm.ML_DSA_87,
                ),
            contentEncryptionAlgorithms =
                arrayOf(
                    ContentEncryptionAlgorithm.A128GCM,
                    ContentEncryptionAlgorithm.A192GCM,
                    ContentEncryptionAlgorithm.A256GCM,
                    ContentEncryptionAlgorithm.A128CBC_HS256,
                    ContentEncryptionAlgorithm.A192CBC_HS384,
                    ContentEncryptionAlgorithm.A256CBC_HS512,
                ),
            // Additional capabilities
            supportsX509 = false,
            supportsAttestation = false,
            supportsHardwareBacking = true,
            // Public key resolution
            supportsPublicKeyResolution = true,
            resolutionMethods = emptyArray(),
            supportedKemAlgorithms =
                arrayOf(
                    KemAlgorithm.ML_KEM_512,
                    KemAlgorithm.ML_KEM_768,
                    KemAlgorithm.ML_KEM_1024,
                ),
        )

    @Deprecated("Use getCapabilities().supportedCurves instead")
    override fun supportedCurves(): Array<Curve> = getCapabilities().supportedCurves

    override fun isSupportedCurve(curve: Curve): Boolean = getCapabilities().supportedCurves.contains(curve)

    @Deprecated("Use getCapabilities().supportedDigestAlgorithms instead")
    override fun supportedDigests(): Array<DigestAlg> = getCapabilities().supportedDigestAlgorithms

    @Deprecated("Use getCapabilities().supportedKeyTypes instead")
    override fun supportedKeyTypes(): Array<KeyTypeMapping> = getCapabilities().supportedKeyTypes

    @Deprecated("Use getCapabilities().signatureAlgorithms instead")
    override fun supportedSignatureAlgorithms(): Array<SignatureAlgorithm> = getCapabilities().signatureAlgorithms

    fun isSupportedSignatureAlgorithm(signatureAlgorithm: SignatureAlgorithm): Boolean = supportedSignatureAlgorithms().contains(signatureAlgorithm)

    override suspend fun generateKeyAsync(
        alias: String?,
        use: JwkUse?,
        keyOperations: Array<out KeyOperations>?,
        alg: SignatureAlgorithm?,
        certificateOptions: CertificateOptions?,
    ): ManagedKeyPair = throw UnsupportedOperationException("AWS KMS key generation requires a platform-specific implementation")

    override suspend fun createRawSignature(
        keyInfo: KeyInfoType<*>,
        input: ByteArray,
        requireX5Chain: Boolean,
    ): ByteArray = throw UnsupportedOperationException("AWS KMS raw signature creation requires a platform-specific implementation")

    override suspend fun isValidRawSignature(
        keyInfo: KeyInfoType<*>,
        input: ByteArray,
        signature: ByteArray,
    ): Boolean = throw UnsupportedOperationException("AWS KMS raw signature verification requires a platform-specific implementation")

    override suspend fun createSignature(
        signInput: SignInput,
        keyInfo: KeyInfoType<*>?,
        signatureAlgorithm: SignatureAlgorithm?,
    ): SignOutput = throw UnsupportedOperationException("AWS KMS signature creation requires a platform-specific implementation")

    override suspend fun isValidSignature(
        signInput: SignInput,
        signature: Signature,
    ): Boolean = throw UnsupportedOperationException("AWS KMS signature verification requires a platform-specific implementation")

    override suspend fun encrypt(
        keyInfo: KeyInfoType<*>,
        plaintext: ByteArray,
        algorithm: ContentEncryptionAlgorithm,
        additionalAuthenticatedData: ByteArray?,
    ): EncryptionResult = throw UnsupportedOperationException("AWS KMS encryption requires a platform-specific implementation")

    override suspend fun decrypt(
        keyInfo: KeyInfoType<*>,
        ciphertext: ByteArray,
        algorithm: ContentEncryptionAlgorithm,
        iv: ByteArray,
        authTag: ByteArray,
        additionalAuthenticatedData: ByteArray?,
    ): ByteArray = throw UnsupportedOperationException("AWS KMS decryption requires a platform-specific implementation")

    override suspend fun wrapKey(
        wrappingKeyInfo: KeyInfoType<*>,
        keyToWrap: ByteArray,
        algorithm: KeyWrapAlgorithm,
    ): ByteArray = throw UnsupportedOperationException("AWS KMS key wrapping requires a platform-specific implementation")

    override suspend fun unwrapKey(
        unwrappingKeyInfo: KeyInfoType<*>,
        wrappedKey: ByteArray,
        algorithm: KeyWrapAlgorithm,
    ): ByteArray = throw UnsupportedOperationException("AWS KMS key unwrapping requires a platform-specific implementation")

    override suspend fun performKeyAgreement(
        privateKeyInfo: KeyInfoType<*>,
        publicKeyInfo: KeyInfoType<*>,
        algorithm: KeyAgreementAlgorithm,
        keyDataLen: Int?,
    ): ByteArray = throw UnsupportedOperationException("Key agreement not supported by AWS KMS provider")
}
