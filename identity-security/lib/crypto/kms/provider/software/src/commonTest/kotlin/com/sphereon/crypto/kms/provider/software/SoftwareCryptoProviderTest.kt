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

package com.sphereon.crypto.kms.provider.software

import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.generic.Curve
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.generic.KeyTypeMapping
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.generic.hash
import com.sphereon.crypto.core.jose.JwaAlgorithm
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.kms.KeyAgreementAlgorithm
import com.sphereon.crypto.core.kms.KmsProviderOperation
import com.sphereon.crypto.core.kms.command.EcPointMultiplyOutput
import com.sphereon.crypto.core.kms.command.EcdhDeriveMode
import com.sphereon.crypto.core.kms.command.SignatureEncoding
import com.sphereon.crypto.kms.provider.software.testutil.SoftwareKmsTestContext
import com.sphereon.crypto.kms.provider.software.testutil.supportsDigestSignatureRoundTrip
import com.sphereon.crypto.secdsa.impl.DefaultSecdsaPrimitives
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class SoftwareCryptoProviderTest {
    private lateinit var softwareKMSProvider: SoftwareKmsProvider

    private lateinit var ctx: SoftwareKmsTestContext

    @AfterTest
    fun tearDown() {
        if (::ctx.isInitialized) ctx.destroy()
    }

    @BeforeTest
    fun setUp() {
        ctx = SoftwareKmsTestContext("test", this)
        val config = SoftwareKmsProviderConfig(id = "test-ecdsa", cryptographyProvider = CryptographyProvider.Default.name)
        softwareKMSProvider = ctx.softwareKmsProviderFactory.create(config, ctx.session.sessionExecution)
    }

    @Test
    fun testSupportedCurves() {
        val curves = softwareKMSProvider.supportedCurves()
        assertContentEquals(
            arrayOf(
                Curve.P_256,
                Curve.P_384,
                Curve.P_521,
                Curve.Ed25519,
                Curve.Ed448,
                Curve.X25519,
                Curve.X448,
            ),
            curves,
        )
    }

    @Test
    fun testIsSupportedCurve() {
        assertTrue(softwareKMSProvider.isSupportedCurve(Curve.P_256))
        assertTrue(softwareKMSProvider.isSupportedCurve(Curve.P_384))
        assertTrue(softwareKMSProvider.isSupportedCurve(Curve.P_521))
        assertTrue(softwareKMSProvider.isSupportedCurve(Curve.Ed25519))
        assertTrue(softwareKMSProvider.isSupportedCurve(Curve.Ed448))
        assertTrue(softwareKMSProvider.isSupportedCurve(Curve.X25519))
        assertTrue(softwareKMSProvider.isSupportedCurve(Curve.X448))
        // Secp256k1 remains unsupported by the OSS software provider.
        assertFalse(softwareKMSProvider.isSupportedCurve(Curve.Secp256k1))
    }

    @Test
    fun testSupportedDigests() {
        val digests = softwareKMSProvider.supportedDigests()
        assertContentEquals(
            arrayOf(DigestAlg.SHA256, DigestAlg.SHA384, DigestAlg.SHA512),
            digests,
        )
    }

    @Test
    fun testGenerateKeyAsync() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            assertNotNull(managedKeyPair)
            assertNotNull(managedKeyPair.cborToManagedKeyInfo().key.kid)
        }

    @Test
    fun automaticCertificateIsReturnedInTheGeneratedPublicJwk() =
        runTest {
            val certificateEnabledProvider =
                ctx.softwareKmsProviderFactory.create(
                    SoftwareKmsProviderConfig(
                        id = "test-ecdsa-auto-cert",
                        cryptographyProvider = CryptographyProvider.Default.name,
                        autoCreateCertificate = true,
                    ),
                    ctx.session.sessionExecution,
                )

            val generated =
                certificateEnabledProvider.generateKeyAsync(
                    alias = "issuer-signing",
                    alg = SignatureAlgorithm.ECDSA_SHA256,
                )

            assertTrue(
                !generated.jose.publicJwk.x5c.isNullOrEmpty(),
                "a generated certificate must accompany the public JWK returned to materialization",
            )
        }

    @Test
    fun automaticCertificateDoesNotUseEncryptionRecipientAsSigner() =
        runTest {
            val provider = ctx.softwareKmsProviderFactory.create(
                SoftwareKmsProviderConfig(
                    id = "test-rsa-encryption-auto-cert",
                    cryptographyProvider = CryptographyProvider.Default.name,
                    autoCreateCertificate = true,
                ),
                ctx.session.sessionExecution,
            )
            val generated = provider.generateKeyAsync(
                alias = "license-recipient",
                use = JwkUse.enc,
                keyOperations = arrayOf(KeyOperations.ENCRYPT, KeyOperations.DECRYPT),
                alg = SignatureAlgorithm.RSA_SHA256,
            )

            assertEquals("enc", generated.jose.publicJwk.use)
            assertTrue(generated.jose.publicJwk.x5c.isNullOrEmpty())
            assertFailsWith<IllegalArgumentException> {
                provider.createRawSignature(
                    generated.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE),
                    "must-not-sign".encodeToByteArray(),
                    requireX5Chain = false,
                )
            }
        }

    @Test
    fun automaticCertificateSignsAndVerifiesBeforeAliasPersistence() =
        runTest {
            val certificateEnabledProvider =
                ctx.softwareKmsProviderFactory.create(
                    SoftwareKmsProviderConfig(
                        id = "test-ecdsa-auto-cert-signing",
                        cryptographyProvider = CryptographyProvider.Default.name,
                        autoCreateCertificate = true,
                    ),
                    ctx.session.sessionExecution,
                )
            val generated = certificateEnabledProvider.generateKeyAsync(alias = "certificate-before-store", alg = SignatureAlgorithm.ECDSA_SHA256)
            val privateInfo = generated.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            val publicInfo = generated.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC)
            val input = "certificate-before-store".encodeToByteArray()

            val signature = certificateEnabledProvider.createRawSignature(privateInfo, input, requireX5Chain = false)

            assertTrue(certificateEnabledProvider.isValidRawSignature(publicInfo, input, signature))
            assertTrue(!generated.jose.publicJwk.x5c.isNullOrEmpty())
        }

    @Test
    fun inlinePrivateKeyWithAliasSignsWithoutKeystoreLookup() =
        runTest {
            val generated = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val privateJwk = checkNotNull(generated.jose.privateJwk)
            val keyInfo =
                KeyInfo(
                    key = privateJwk,
                    keyVisibility = KeyVisibility.PRIVATE,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    alias = "not-present-in-keystore",
                    providerId = softwareKMSProvider.id,
                    kid = privateJwk.kid,
                )
            val input = "inline-private-alias".encodeToByteArray()

            val signature = softwareKMSProvider.createRawSignature(keyInfo, input, requireX5Chain = false)
            assertTrue(softwareKMSProvider.isValidRawSignature(keyInfo.toPublicKeyInfo(), input, signature))
        }

    @Test
    fun inlinePublicResolvedKeyWithAliasVerifiesWithoutKeystoreLookup() =
        runTest {
            val generated = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val privateInfo = generated.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            val input = "inline-public-alias".encodeToByteArray()
            val signature = softwareKMSProvider.createRawSignature(privateInfo, input, requireX5Chain = false)
            val publicJwk = generated.jose.publicJwk
            val publicInfo =
                ResolvedKeyInfo(
                    key = publicJwk,
                    keyVisibility = KeyVisibility.PUBLIC,
                    keyType = KeyTypeMapping.EC,
                    alias = "not-present-in-keystore",
                    providerId = softwareKMSProvider.id,
                    kid = publicJwk.kid,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                )

            assertTrue(softwareKMSProvider.isValidRawSignature(publicInfo, input, signature))
        }

    @Test
    fun inlinePublicMaterialCannotSignEvenWhenAliasIsPresent() =
        runTest {
            val generated = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val publicJwk = generated.jose.publicJwk
            val publicInfo =
                KeyInfo(
                    key = publicJwk,
                    keyVisibility = KeyVisibility.PUBLIC,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    alias = "not-present-in-keystore",
                    providerId = softwareKMSProvider.id,
                    kid = publicJwk.kid,
                )

            val failure = assertFailsWith<IllegalArgumentException> {
                softwareKMSProvider.createRawSignature(publicInfo, "public-only".encodeToByteArray(), requireX5Chain = false)
            }
            assertTrue(failure.message.orEmpty().contains("private", ignoreCase = true))
        }

    @Test
    fun inlinePublicMaterialMarkedPrivateCannotSignThroughAlias() =
        runTest {
            val generated = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val publicJwk = generated.jose.publicJwk
            val publicInfo =
                KeyInfo(
                    key = publicJwk,
                    keyVisibility = KeyVisibility.PRIVATE,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    alias = "not-present-in-keystore",
                    providerId = softwareKMSProvider.id,
                    kid = publicJwk.kid,
                )

            val failure = assertFailsWith<IllegalArgumentException> {
                softwareKMSProvider.createRawSignature(publicInfo, "public-only-private-metadata".encodeToByteArray(), requireX5Chain = false)
            }
            assertTrue(failure.message.orEmpty().contains("private", ignoreCase = true))
        }

    @Test
    fun inlinePublicMaterialCannotBorrowAPersistedPrivateKeyForRawOrDigestSigning() =
        runTest {
            val provider = ctx.softwareKmsProviderFactory.create(
                SoftwareKmsProviderConfig(
                    id = "test-public-material-authority",
                    cryptographyProvider = CryptographyProvider.Default.name,
                    persistKeysDuringGeneration = true,
                ),
                ctx.session.sessionExecution,
            )
            val generated = provider.generateKeyAsync(alias = "persisted-signer", alg = SignatureAlgorithm.ECDSA_SHA256)
            val input = "public-material-cannot-borrow-private-key".encodeToByteArray()
            for (visibility in listOf(KeyVisibility.PRIVATE, KeyVisibility.PUBLIC)) {
                val publicInfo = KeyInfo(
                    key = generated.jose.publicJwk,
                    keyVisibility = visibility,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    alias = generated.alias,
                    providerId = provider.id,
                    kid = generated.kid,
                )
                assertFailsWith<IllegalArgumentException> {
                    provider.createRawSignature(publicInfo, input, requireX5Chain = false)
                }
                assertFailsWith<IllegalArgumentException> {
                    provider.signDigest(publicInfo, hash(input, DigestAlg.SHA256), SignatureAlgorithm.ECDSA_SHA256, SignatureEncoding.RAW)
                }
            }
        }

    @Test
    fun inlineCosePrivateKeyWithAliasSignsWithoutKeystoreLookup() =
        runTest {
            val generated = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val privateJwk = checkNotNull(generated.jose.privateJwk)
            val cosePrivateKey = CoseJoseKeyMappingService.toCoseKey(privateJwk)
            val keyInfo =
                KeyInfo(
                    key = cosePrivateKey,
                    keyVisibility = KeyVisibility.PRIVATE,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    alias = "not-present-in-keystore",
                    providerId = softwareKMSProvider.id,
                    kid = privateJwk.kid,
                )
            val input = "inline-cose-private-alias".encodeToByteArray()

            val signature = softwareKMSProvider.createRawSignature(keyInfo, input, requireX5Chain = false)
            assertTrue(softwareKMSProvider.isValidRawSignature(generated.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC), input, signature))
        }

    @Test
    fun inlineKeyWithCrossKeyKidFailsBeforeAnyLookupOrSigning() =
        runTest {
            val first = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val second = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val firstPrivate = checkNotNull(first.jose.privateJwk)
            val secondKid = checkNotNull(second.kid)
            val crossSelected =
                ResolvedKeyInfo(
                    key = firstPrivate,
                    keyVisibility = KeyVisibility.PRIVATE,
                    keyType = KeyTypeMapping.EC,
                    alias = second.alias,
                    providerId = softwareKMSProvider.id,
                    kid = secondKid,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                )

            val failure = assertFailsWith<IllegalArgumentException> {
                softwareKMSProvider.createRawSignature(crossSelected, "cross-key".encodeToByteArray(), requireX5Chain = false)
            }
            assertTrue(failure.message.orEmpty().contains("kid", ignoreCase = true))
            assertTrue(failure.message.orEmpty().contains("match", ignoreCase = true))
        }

    @Test
    fun unresolvedAliasStillResolvesThroughKeystoreForSigning() =
        runTest {
            val persistedProvider =
                ctx.softwareKmsProviderFactory.create(
                    SoftwareKmsProviderConfig(
                        id = "test-ecdsa-selector",
                        cryptographyProvider = CryptographyProvider.Default.name,
                        persistKeysDuringGeneration = true,
                    ),
                    ctx.session.sessionExecution,
                )
            val generated = persistedProvider.generateKeyAsync(alias = "selector-signing", alg = SignatureAlgorithm.ECDSA_SHA256)
            val selector =
                KeyInfo<com.sphereon.crypto.core.jose.Jwk>(
                    alias = generated.alias,
                    providerId = persistedProvider.id,
                    keyVisibility = KeyVisibility.PRIVATE,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                )
            val input = "selector-signing".encodeToByteArray()
            val signature = persistedProvider.createRawSignature(selector, input, requireX5Chain = false)

            assertTrue(persistedProvider.isValidRawSignature(selector, input, signature))
        }

    @Test
    fun directSigningRejectsAliasKidMismatchBeforeSoftwareCryptoAndPreservesSelectors() =
        runTest {
            val keyA = softwareKMSProvider.generateKeyAsync(alias = "direct-selector-a", alg = SignatureAlgorithm.ECDSA_SHA256)
            val keyB = softwareKMSProvider.generateKeyAsync(alias = "direct-selector-b", alg = SignatureAlgorithm.ECDSA_SHA256)
            val publicA = keyA.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC)
            val publicB = keyB.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC)
            val providerId = checkNotNull(publicB.providerId)
            val aliasB = checkNotNull(publicB.alias)
            val kidA = checkNotNull(publicA.kid)
            val kidB = checkNotNull(publicB.kid)
            val input = "direct selector raw".encodeToByteArray()
            val mismatch =
                assertFailsWith<IllegalArgumentException> {
                    softwareKMSProvider.createRawSignature(
                        KeyInfo<Jwk>(
                            alias = aliasB,
                            kid = kidA,
                            providerId = providerId,
                            signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                        ),
                        input,
                        requireX5Chain = false,
                    )
                }
            assertTrue(mismatch.message.orEmpty().contains("resolved to kid '$kidB'"))

            val matching =
                softwareKMSProvider.createRawSignature(
                    KeyInfo<Jwk>(alias = aliasB, kid = kidB, providerId = providerId, signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256),
                    input,
                    requireX5Chain = false,
                )
            assertTrue(softwareKMSProvider.isValidRawSignature(publicB, input, matching))

            val digest = hash(input, DigestAlg.SHA256)
            val digestMismatch =
                assertFailsWith<IllegalArgumentException> {
                    softwareKMSProvider.signDigest(
                        KeyInfo<Jwk>(alias = aliasB, kid = kidA, providerId = providerId, signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256),
                        digest,
                        SignatureAlgorithm.ECDSA_SHA256,
                        SignatureEncoding.RAW,
                    )
                }
            assertTrue(digestMismatch.message.orEmpty().contains("resolved to kid '$kidB'"))

            if (!supportsDigestSignatureRoundTrip()) return@runTest

            val digestSignature =
                softwareKMSProvider.signDigest(
                    KeyInfo<Jwk>(alias = aliasB, kid = kidB, providerId = providerId, signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256),
                    digest,
                    SignatureAlgorithm.ECDSA_SHA256,
                    SignatureEncoding.RAW,
                )
            assertTrue(softwareKMSProvider.verifyDigest(publicB, digest, digestSignature, SignatureAlgorithm.ECDSA_SHA256, SignatureEncoding.RAW))
        }

    @Test
    fun testValidEcdsaRawSignatureAndVerification() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            assertNotNull(keyInfo)
            val signature = softwareKMSProvider.createRawSignature(keyInfo = keyInfo, input = "test".encodeToByteArray(), false)
            assertNotNull(signature)
            val verification = softwareKMSProvider.isValidRawSignature(keyInfo = keyInfo, signature = signature, input = "test".encodeToByteArray())
            assertTrue(verification)
        }

    @Test
    fun testInvalidEcdsaRawSignatureAndVerification() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            assertNotNull(keyInfo)
            val signature = softwareKMSProvider.createRawSignature(keyInfo = keyInfo, input = "test".encodeToByteArray(), false)
            assertNotNull(signature)
            val verification = softwareKMSProvider.isValidRawSignature(keyInfo = keyInfo, signature = signature, input = "test2".encodeToByteArray())
            assertFalse(verification)
        }

    @Test
    fun testDigestSignatureSignsDigestWithoutHashingAgain() =
        runTest {
            if (!supportsDigestSignatureRoundTrip()) return@runTest

            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            val digest = hash("secdsa message".encodeToByteArray(), DigestAlg.SHA256)

            val signature =
                softwareKMSProvider.signDigest(
                    keyInfo = keyInfo,
                    digest = digest,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    signatureEncoding = SignatureEncoding.RAW,
                )

            assertTrue(
                softwareKMSProvider.verifyDigest(
                    keyInfo = keyInfo,
                    digest = digest,
                    signature = signature,
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    signatureEncoding = SignatureEncoding.RAW,
                ),
            )
            assertFalse(
                softwareKMSProvider.isValidRawSignature(
                    keyInfo = keyInfo,
                    input = digest,
                    signature = signature,
                ),
                "A digest signature must not verify as a normal ECDSA signature over SHA-256(digest)",
            )
        }

    @Test
    fun rawSigningRejectsExplicitAlgorithmConflictingWithResolvedJwk() =
        runTest {
            val managed = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1)
            val privateKey = checkNotNull(managed.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE).key as? Jwk)
            val conflicting = KeyInfo(
                key = privateKey.copy(alg = JwaAlgorithm.RS256),
                keyVisibility = KeyVisibility.PRIVATE,
                signatureAlgorithm = SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1,
            )
            assertFailsWith<IllegalArgumentException> {
                softwareKMSProvider.createRawSignature(conflicting, "algorithm-bound".encodeToByteArray(), false)
            }
        }

    @Test
    fun rawVerificationRejectsExplicitAlgorithmConflictingWithResolvedJwk() =
        runTest {
            val managed = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val keyInfo = managed.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            val signature = softwareKMSProvider.createRawSignature(keyInfo, "verify-policy".encodeToByteArray(), false)
            val conflicting = KeyInfo.fromDTO(keyInfo).copy(signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA384)

            assertFailsWith<IllegalArgumentException> {
                softwareKMSProvider.isValidRawSignature(conflicting, "verify-policy".encodeToByteArray(), signature)
            }
        }

    @Test
    fun digestSigningRejectsCurveAndAlgorithmMismatchBeforeCrypto() =
        runTest {
            val managed = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.ECDSA_SHA256)
            val keyInfo = managed.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            assertFailsWith<IllegalArgumentException> {
                softwareKMSProvider.signDigest(
                    keyInfo = keyInfo,
                    digest = hash("digest".encodeToByteArray(), DigestAlg.SHA384),
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA384,
                    signatureEncoding = SignatureEncoding.RAW,
                )
            }
        }

    @Test
    fun testSplitSecdsaSignatureVerifiesAgainstPinDerivedPublicKey() =
        runTest {
            val primitives = DefaultSecdsaPrimitives()
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alias = "software-nch-secdsa", alg = SignatureAlgorithm.ECDSA_SHA256)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            val pinScalar = primitives.scalar(byteArrayOf(0x07))
            val nchPublicKey = primitives.pointFromJwk(managedKeyPair.jose.publicJwk)
            val pinDerivedPublicKey = primitives.multiply(pinScalar, nchPublicKey)
            val digest = hash("secdsa split signing".encodeToByteArray(), DigestAlg.SHA256)

            if (!supportsDigestSignatureRoundTrip()) return@runTest

            val signature =
                primitives.splitSign(
                    digest = digest,
                    pinScalar = pinScalar,
                    nchKeyInfo = keyInfo,
                    kmsProvider = softwareKMSProvider,
                )

            assertTrue(primitives.verifyDigestSignature(digest, pinDerivedPublicKey, signature))
            assertFalse(
                softwareKMSProvider.verifyDigest(
                    keyInfo = keyInfo,
                    digest = digest,
                    signature = signature.toRawBytes(),
                    signatureAlgorithm = SignatureAlgorithm.ECDSA_SHA256,
                    signatureEncoding = SignatureEncoding.RAW,
                ),
                "A SECDSA split signature must verify under the PIN-derived public key, not the base NCH key",
            )
        }

    @Test
    fun testValidPSSRawSignatureAndVerification() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            assertNotNull(keyInfo)
            val signature = softwareKMSProvider.createRawSignature(keyInfo = keyInfo, input = "test".encodeToByteArray(), false)
            assertNotNull(signature)
            val verification = softwareKMSProvider.isValidRawSignature(keyInfo = keyInfo, signature = signature, input = "test".encodeToByteArray())
            assertTrue(verification)
        }

    @Test
    fun testInvalidPSSRawSignatureAndVerification() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            assertNotNull(keyInfo)
            val signature = softwareKMSProvider.createRawSignature(keyInfo = keyInfo, input = "test".encodeToByteArray(), false)
            assertNotNull(signature)
            val verification = softwareKMSProvider.isValidRawSignature(keyInfo = keyInfo, signature = signature, input = "test#".encodeToByteArray())
            assertFalse(verification)
        }

    @Test
    fun testValidRsaPkcs1RawSignatureAndVerification() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.RSA_SHA256)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            assertNotNull(keyInfo)
            val signature = softwareKMSProvider.createRawSignature(keyInfo = keyInfo, input = "test".encodeToByteArray(), false)
            assertNotNull(signature)
            val verification = softwareKMSProvider.isValidRawSignature(keyInfo = keyInfo, signature = signature, input = "test".encodeToByteArray())
            assertTrue(verification)
        }

    @Test
    fun testInvalidRsaPkcs1RawSignatureAndVerification() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.RSA_SHA256)
            val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
            assertNotNull(keyInfo)
            val signature = softwareKMSProvider.createRawSignature(keyInfo = keyInfo, input = "test".encodeToByteArray(), false)
            assertNotNull(signature)
            val verification = softwareKMSProvider.isValidRawSignature(keyInfo = keyInfo, signature = signature, input = "test#".encodeToByteArray())
            assertFalse(verification)
        }

    @Test
    fun testAllAlgSignaturesAndVerification() =
        runTest {
            softwareKMSProvider
                .supportedSignatureAlgorithms()
                .filter { it.cryptoAlgorithm != com.sphereon.crypto.core.generic.CryptoAlg.HMAC }
                .forEach { alg ->
                    val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = alg)
                    val keyInfo = managedKeyPair.joseToManagedKeyInfo(visibility = KeyVisibility.PRIVATE)
                    assertNotNull(keyInfo)
                    val signature = softwareKMSProvider.createRawSignature(keyInfo = keyInfo, input = "test".encodeToByteArray(), false)
                    assertNotNull(signature)
                    val verification = softwareKMSProvider.isValidRawSignature(keyInfo = keyInfo, signature = signature, input = "test".encodeToByteArray())
                    assertTrue(verification)
                }
        }

    @Test
    fun testGenerateKeyThrowsExceptionForUnsupportedCurve() =
        runTest {
            // ES256K (secp256k1) remains unsupported in the OSS software provider.
            val unsupportedAlg = SignatureAlgorithm.ES256K
            val exception =
                assertFailsWith<IllegalArgumentException> {
                    softwareKMSProvider.generateKeyAsync(alg = unsupportedAlg)
                }
            assertEquals("Curve ${unsupportedAlg.curve!!.jose.name} not supported for EcDSA", exception.message)
        }

    @Test
    fun testSupportedKeyTypes() {
        val keyTypes = softwareKMSProvider.supportedKeyTypes()
        val expected =
            arrayOf(KeyTypeMapping.EC, KeyTypeMapping.RSA, KeyTypeMapping.Symmetric, KeyTypeMapping.OKP) +
                if (supportedPqcSignatureAlgorithms().isNotEmpty()) arrayOf(KeyTypeMapping.AKP) else emptyArray()
        assertContentEquals(
            expected,
            keyTypes,
        )
    }

    @Test
    fun testSupportedAlg() {
        val algorithms = softwareKMSProvider.supportedSignatureAlgorithms()
        val expected =
            arrayOf(
                SignatureAlgorithm.ECDSA_SHA256,
                SignatureAlgorithm.ECDSA_SHA384,
                SignatureAlgorithm.ECDSA_SHA512,
                SignatureAlgorithm.RSA_RAW,
                SignatureAlgorithm.RSA_SHA256,
                SignatureAlgorithm.RSA_SHA384,
                SignatureAlgorithm.RSA_SHA512,
                SignatureAlgorithm.RSA_SSA_PSS_SHA256_MGF1,
                SignatureAlgorithm.RSA_SSA_PSS_SHA384_MGF1,
                SignatureAlgorithm.RSA_SSA_PSS_SHA512_MGF1,
                SignatureAlgorithm.HMAC_SHA256,
                SignatureAlgorithm.HMAC_SHA384,
                SignatureAlgorithm.HMAC_SHA512,
                SignatureAlgorithm.ED25519,
                SignatureAlgorithm.ED448,
            ) + supportedPqcSignatureAlgorithms()
        assertContentEquals(
            expected,
            algorithms,
        )
    }

    @Test
    fun testGenerateHmacSha256Key() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.HMAC_SHA256)
            assertNotNull(managedKeyPair)
            assertNotNull(managedKeyPair.kid)
            assertNotNull(managedKeyPair.jose)
            // Public JWK should not contain secret material
            val publicJwk = managedKeyPair.jose.publicJwk
            assertNotNull(publicJwk)
            assertEquals(com.sphereon.crypto.core.jose.JwaKeyType.oct, publicJwk.kty)
            assertEquals(null, publicJwk.k, "Public JWK must not expose symmetric key material")
        }

    @Test
    fun testGenerateHmacSha384Key() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.HMAC_SHA384)
            assertNotNull(managedKeyPair)
            assertNotNull(managedKeyPair.kid)
        }

    @Test
    fun testGenerateHmacSha512Key() =
        runTest {
            val managedKeyPair = softwareKMSProvider.generateKeyAsync(alg = SignatureAlgorithm.HMAC_SHA512)
            assertNotNull(managedKeyPair)
            assertNotNull(managedKeyPair.kid)
        }

    @Test
    fun testHmacGenerateMacAndVerify() =
        runTest {
            // Generate an HMAC key with persistence so generateMac/verifyMac can look it up
            val persistConfig =
                SoftwareKmsProviderConfig(
                    id = "test-hmac",
                    cryptographyProvider = CryptographyProvider.Default.name,
                    persistKeysDuringGeneration = true,
                    exposePrivateKeysDuringGeneration = true,
                )
            val hmacProvider = ctx.softwareKmsProviderFactory.create(persistConfig, ctx.session.sessionExecution)

            val managedKeyPair = hmacProvider.generateKeyAsync(alg = SignatureAlgorithm.HMAC_SHA256)
            val kid = managedKeyPair.kid
            assertNotNull(kid)

            val message = "Hello HMAC".encodeToByteArray()
            val mac = hmacProvider.generateMac(keyId = kid, message = message, digestAlgorithm = DigestAlg.SHA256)
            assertNotNull(mac)
            assertTrue(mac.isNotEmpty())

            // Verify the MAC is valid
            val isValid = hmacProvider.verifyMac(keyId = kid, message = message, mac = mac, digestAlgorithm = DigestAlg.SHA256)
            assertTrue(isValid, "MAC verification should succeed for correct message")

            // Verify the MAC fails for tampered message
            val isInvalid = hmacProvider.verifyMac(keyId = kid, message = "Tampered".encodeToByteArray(), mac = mac, digestAlgorithm = DigestAlg.SHA256)
            assertFalse(isInvalid, "MAC verification should fail for tampered message")
        }

    @Test
    fun testHmacGenerateMacResolvesAliasBeforeKid() =
        runTest {
            val persistConfig =
                SoftwareKmsProviderConfig(
                    id = "test-hmac-alias",
                    cryptographyProvider = CryptographyProvider.Default.name,
                    persistKeysDuringGeneration = true,
                    exposePrivateKeysDuringGeneration = true,
                )
            val hmacProvider = ctx.softwareKmsProviderFactory.create(persistConfig, ctx.session.sessionExecution)
            val alias = "idfr:bi:tenant-a"

            hmacProvider.generateKeyAsync(
                alias = alias,
                alg = SignatureAlgorithm.HMAC_SHA256,
            )

            val message = "alias-first MAC lookup".encodeToByteArray()
            val macByAlias = hmacProvider.generateMac(keyId = alias, message = message, digestAlgorithm = DigestAlg.SHA256)
            val verifiedByAlias = hmacProvider.verifyMac(keyId = alias, message = message, mac = macByAlias, digestAlgorithm = DigestAlg.SHA256)

            assertTrue(verifiedByAlias, "MAC operations must resolve the configured key alias directly")
        }

    @Test
    fun testHmacKeyRoundTripThroughKeyStore() =
        runTest {
            val persistConfig =
                SoftwareKmsProviderConfig(
                    id = "test-hmac-store",
                    cryptographyProvider = CryptographyProvider.Default.name,
                    persistKeysDuringGeneration = true,
                    exposePrivateKeysDuringGeneration = true,
                )
            val hmacProvider = ctx.softwareKmsProviderFactory.create(persistConfig, ctx.session.sessionExecution)

            val managedKeyPair =
                hmacProvider.generateKeyAsync(
                    alias = "my-hmac-key",
                    alg = SignatureAlgorithm.HMAC_SHA256,
                )
            assertEquals("my-hmac-key", managedKeyPair.alias)

            // Retrieve the key from the store
            val retrieved =
                hmacProvider.getKey(
                    com.sphereon.crypto.core
                        .KeyInfo<com.sphereon.crypto.core.jose.Jwk>(alias = "my-hmac-key"),
                )
            assertNotNull(retrieved)
            assertEquals("my-hmac-key", retrieved.alias)
            assertEquals(KeyTypeMapping.Symmetric, retrieved.keyType)
        }

    @Test
    fun testCapabilitiesIncludeSymmetric() {
        val capabilities = softwareKMSProvider.getCapabilities()
        assertTrue(capabilities.supportedKeyTypes.contains(KeyTypeMapping.Symmetric))
        assertTrue(capabilities.supportedCryptoAlgorithms.contains(com.sphereon.crypto.core.generic.CryptoAlg.HMAC))

        val macGenOp = capabilities.operations.find { it.operation == com.sphereon.crypto.core.kms.KmsProviderOperation.GENERATE_MAC }
        assertNotNull(macGenOp)
        assertTrue(macGenOp.supported)
        assertNotNull(macGenOp.signatureAlgorithms)
        assertTrue(macGenOp.signatureAlgorithms!!.contains(SignatureAlgorithm.HMAC_SHA256))
    }

    @Test
    fun testCapabilitiesAdvertiseScdsaPhase1Primitives() {
        val capabilities = softwareKMSProvider.getCapabilities()
        assertTrue(capabilities.supportsOperation(KmsProviderOperation.SIGN_DIGEST))
        assertTrue(capabilities.supportsOperation(KmsProviderOperation.VERIFY_DIGEST))
        assertTrue(capabilities.supportsOperation(KmsProviderOperation.ECDH_DERIVE_RAW_X))
        assertTrue(capabilities.supportsOperation(KmsProviderOperation.ECDH_DERIVE_KDF))
        assertTrue(capabilities.supportsOperation(KmsProviderOperation.EC_POINT_MULTIPLY))
        assertFalse(capabilities.supportsOperation(KmsProviderOperation.KEY_ATTESTATION))
    }

    @Test
    fun testProviderBackedEcdhDeriveResolvesAliasOnlyPrivateKeys() =
        runTest {
            val alice = softwareKMSProvider.generateKeyAsync(alias = "alice-ecdh", alg = SignatureAlgorithm.ECDSA_SHA256)
            val bob = softwareKMSProvider.generateKeyAsync(alias = "bob-ecdh", alg = SignatureAlgorithm.ECDSA_SHA256)

            val aliceReference = KeyInfo<com.sphereon.crypto.core.jose.Jwk>(providerId = softwareKMSProvider.id, alias = alice.alias)
            val bobReference = KeyInfo<com.sphereon.crypto.core.jose.Jwk>(providerId = softwareKMSProvider.id, alias = bob.alias)

            val aliceSecret =
                softwareKMSProvider.ecdhDerive(
                    privateKeyInfo = aliceReference,
                    publicKeyInfo = bob.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC),
                    algorithm = KeyAgreementAlgorithm.ECDH_ES,
                    mode = EcdhDeriveMode.RAW_X,
                )
            val bobSecret =
                softwareKMSProvider.ecdhDerive(
                    privateKeyInfo = bobReference,
                    publicKeyInfo = alice.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC),
                    algorithm = KeyAgreementAlgorithm.ECDH_ES,
                    mode = EcdhDeriveMode.RAW_X,
                )

            assertEquals(32, aliceSecret.derivedSecret.size)
            assertContentEquals(aliceSecret.derivedSecret, bobSecret.derivedSecret)
        }

    @Test
    fun testProviderBackedEcdhDeriveConcatKdf() =
        runTest {
            val alice = softwareKMSProvider.generateKeyAsync(alias = "alice-ecdh-kdf", alg = SignatureAlgorithm.ECDSA_SHA256)
            val bob = softwareKMSProvider.generateKeyAsync(alias = "bob-ecdh-kdf", alg = SignatureAlgorithm.ECDSA_SHA256)
            val aliceReference = KeyInfo<com.sphereon.crypto.core.jose.Jwk>(providerId = softwareKMSProvider.id, alias = alice.alias)

            val result =
                softwareKMSProvider.ecdhDerive(
                    privateKeyInfo = aliceReference,
                    publicKeyInfo = bob.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC),
                    algorithm = KeyAgreementAlgorithm.ECDH_ES_A256KW,
                    mode = EcdhDeriveMode.CONCAT_KDF,
                    keyDataLen = 256,
                    algorithmId = "A256KW",
                    partyUInfo = "alice".encodeToByteArray(),
                    partyVInfo = "bob".encodeToByteArray(),
                )

            assertEquals(32, result.derivedSecret.size)
            assertEquals(32, assertNotNull(result.rawSharedSecret).size)
        }

    @Test
    fun testEcPointMultiplyReturnsSameRawXAsEcdhDerive() =
        runTest {
            val alice = softwareKMSProvider.generateKeyAsync(alias = "alice-point-multiply", alg = SignatureAlgorithm.ECDSA_SHA256)
            val bob = softwareKMSProvider.generateKeyAsync(alias = "bob-point-multiply", alg = SignatureAlgorithm.ECDSA_SHA256)
            val aliceReference = KeyInfo<com.sphereon.crypto.core.jose.Jwk>(providerId = softwareKMSProvider.id, alias = alice.alias)
            val bobPublic = bob.joseToManagedKeyInfo(visibility = KeyVisibility.PUBLIC)

            val rawEcdh =
                softwareKMSProvider.ecdhDerive(
                    privateKeyInfo = aliceReference,
                    publicKeyInfo = bobPublic,
                    algorithm = KeyAgreementAlgorithm.ECDH_ES,
                    mode = EcdhDeriveMode.RAW_X,
                )
            val pointMultiply =
                softwareKMSProvider.ecPointMultiply(
                    privateKeyInfo = aliceReference,
                    publicKeyInfo = bobPublic,
                    output = EcPointMultiplyOutput.RAW_X,
                )

            assertContentEquals(rawEcdh.derivedSecret, pointMultiply.rawX)
        }

    @Test
    fun testKeyTypeMappingSymmetricFromJose() {
        val mapping = KeyTypeMapping.fromJose(com.sphereon.crypto.core.jose.JwaKeyType.oct)
        assertEquals(KeyTypeMapping.Symmetric, mapping)
    }
}
