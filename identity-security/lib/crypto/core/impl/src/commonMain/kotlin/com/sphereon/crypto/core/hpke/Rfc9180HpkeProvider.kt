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

package com.sphereon.crypto.core.hpke

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFrom
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.cose.CoseKey
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.core.jose.cborToJwk
import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.HpkeMode
import com.sphereon.crypto.kms.HpkeModeBase
import com.sphereon.crypto.pqc.PureKotlinMlKem
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.coroutines.CancellationException

/**
 * RFC 9180 & `draft-ietf-hpke-pq-05` Base-mode HPKE implementation exposed by the crypto-core API.
 *
 * Defaults to [HpkeSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM] (ISO/IEC TS 18013-7
 * Annex C baseline) and supports all 11 KEMs (5 classical DHKEMs, 3 pure ML-KEMs, 3 PQ/T hybrid
 * KEMs), all 3 HKDFs, and all 3 encryption AEADs (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20Poly1305`)
 * across every Kotlin Multiplatform target.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<HpkeProvider>())
class Rfc9180HpkeProvider : HpkeProvider {
    override fun supports(
        suite: HpkeSuite,
        recipientPublicKey: CoseKey,
    ): Boolean {
        val cipherSuite = resolveCipherSuiteOrNull(suite) ?: return false
        return runCatching {
            extractRecipientPublicBytes(cipherSuite.hpkeKem, recipientPublicKey.cborToJwk())
        }.isSuccess
    }

    override suspend fun seal(
        plaintext: ByteArray,
        recipientPublicKey: CoseKey,
        suite: HpkeSuite,
        info: ByteArray,
        associatedData: ByteArray,
    ): IdkResult<HpkeCiphertext, IdkError> =
        try {
            val cipherSuite = requireSupportedCipherSuite(suite)
            val kem = cipherSuite.hpkeKem
            val publicKeyBytes = extractRecipientPublicBytes(kem, recipientPublicKey.cborToJwk())
            val sealed =
                if (kem.isDhKem) {
                    HpkeModeBase.sealDhKem(
                        suite = cipherSuite,
                        recipientPublicKeyBytes = publicKeyBytes,
                        info = info,
                        aad = associatedData,
                        plaintext = plaintext,
                    )
                } else {
                    val kemAlg = requireNotNull(kem.kemAlgorithm)
                    val encap = PureKotlinMlKem.encapsulateHybridOrPure(kemAlg, publicKeyBytes)
                    val ctx = HpkeModeBase.createSenderContext(cipherSuite, HpkeMode.BASE, encap.sharedSecret, info)
                    com.sphereon.crypto.core.kms.HpkeSealResult(
                        encapsulatedKey = encap.ciphertext,
                        ciphertext = ctx.seal(associatedData, plaintext),
                    )
                }
            Ok(HpkeCiphertext(enc = sealed.encapsulatedKey, cipherText = sealed.ciphertext))
        } catch (e: IllegalArgumentException) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "HPKE seal failed: ${e.message}", throwable = e))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            Err(IdkError.UNKNOWN_ERROR(message = "HPKE seal failed: ${e.message}", exception = e))
        }

    override suspend fun open(
        ciphertext: HpkeCiphertext,
        recipientPrivateKey: CoseKey,
        suite: HpkeSuite,
        info: ByteArray,
        associatedData: ByteArray,
        recipientPublicKey: CoseKey?,
    ): IdkResult<ByteArray, IdkError> =
        try {
            val cipherSuite = requireSupportedCipherSuite(suite)
            val kem = cipherSuite.hpkeKem
            val privateJwk = recipientPrivateKey.cborToJwk()
            val configuredPublicBytes = recipientPublicKey?.let { extractRecipientPublicBytes(kem, it.cborToJwk()) }
            val privateKeyBytes = extractRecipientPrivateBytes(kem, privateJwk, configuredPublicBytes)
            val plaintext =
                if (kem.isDhKem) {
                    HpkeModeBase.openDhKem(
                        suite = cipherSuite,
                        recipientPrivateKeyBytes = privateKeyBytes,
                        encapsulatedKey = ciphertext.enc,
                        info = info,
                        aad = associatedData,
                        ciphertext = ciphertext.cipherText,
                    )
                } else {
                    val kemAlg = requireNotNull(kem.kemAlgorithm)
                    val sharedSecret = PureKotlinMlKem.decapsulateHybridOrPure(kemAlg, privateKeyBytes, ciphertext.enc)
                    val ctx = HpkeModeBase.createRecipientContext(cipherSuite, HpkeMode.BASE, sharedSecret, info)
                    ctx.open(associatedData, ciphertext.cipherText)
                }
            Ok(plaintext)
        } catch (e: IllegalArgumentException) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "HPKE open failed: ${e.message}", throwable = e))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            Err(IdkError.UNKNOWN_ERROR(message = "HPKE open failed: ${e.message}", exception = e))
        }

    private fun resolveCipherSuiteOrNull(suite: HpkeSuite): HpkeCipherSuite? {
        val cipherSuite = suite.toHpkeCipherSuiteOrNull() ?: return null
        if (cipherSuite.aead == HpkeAead.EXPORT_ONLY) return null
        return cipherSuite
    }

    private fun requireSupportedCipherSuite(suite: HpkeSuite): HpkeCipherSuite =
        resolveCipherSuiteOrNull(suite)
            ?: throw IllegalArgumentException(
                "Unsupported HPKE suite kem=${suite.kemId}, kdf=${suite.kdfId}, aead=${suite.aeadId}",
            )

    private fun extractRecipientPublicBytes(
        kem: HpkeKem,
        key: JwkType,
    ): ByteArray {
        require(key.use != JwkUse.sig.value) {
            "HPKE ${kem.identifier} refuses signing-only key (use=sig)"
        }
        return when (kem) {
            HpkeKem.DHKEM_P256_HKDF_SHA256 -> extractEcUncompressedPoint(key, JwaCurve.P_256, 32)
            HpkeKem.DHKEM_P384_HKDF_SHA384 -> extractEcUncompressedPoint(key, JwaCurve.P_384, 48)
            HpkeKem.DHKEM_P521_HKDF_SHA512 -> extractEcUncompressedPoint(key, JwaCurve.P_521, 66)
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> extractOkpPublic(key, JwaCurve.X25519, 32)
            HpkeKem.DHKEM_X448_HKDF_SHA512 -> extractOkpPublic(key, JwaCurve.X448, 56)
            else -> {
                require(key.kty == JwaKeyType.AKP) {
                    "HPKE ${kem.identifier} requires an AKP key, got ${key.kty}"
                }
                val pub =
                    key.pub?.decodeFrom(Encoding.BASE64URL)
                        ?: throw IllegalArgumentException("HPKE ${kem.identifier} key is missing 'pub'")
                require(pub.size == kem.nPk) {
                    "HPKE ${kem.identifier} public key must be ${kem.nPk} bytes, got ${pub.size}"
                }
                pub
            }
        }
    }

    private fun extractRecipientPrivateBytes(
        kem: HpkeKem,
        key: JwkType,
        expectedPublicBytes: ByteArray?,
    ): ByteArray {
        require(key.use != JwkUse.sig.value) {
            "HPKE ${kem.identifier} refuses signing-only key (use=sig)"
        }
        return when (kem) {
            HpkeKem.DHKEM_P256_HKDF_SHA256 -> extractEcPrivateScalar(key, JwaCurve.P_256, 32, expectedPublicBytes)
            HpkeKem.DHKEM_P384_HKDF_SHA384 -> extractEcPrivateScalar(key, JwaCurve.P_384, 48, expectedPublicBytes)
            HpkeKem.DHKEM_P521_HKDF_SHA512 -> extractEcPrivateScalar(key, JwaCurve.P_521, 66, expectedPublicBytes)
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> extractOkpPrivate(key, JwaCurve.X25519, 32, expectedPublicBytes)
            HpkeKem.DHKEM_X448_HKDF_SHA512 -> extractOkpPrivate(key, JwaCurve.X448, 56, expectedPublicBytes)
            else -> {
                require(key.kty == JwaKeyType.AKP) {
                    "HPKE ${kem.identifier} open requires an AKP key, got ${key.kty}"
                }
                val priv =
                    key.priv?.decodeFrom(Encoding.BASE64URL)
                        ?: throw IllegalArgumentException("HPKE ${kem.identifier} open requires 'priv'")
                val kemAlg = requireNotNull(kem.kemAlgorithm)
                val (derivedPub, canonicalPriv) = PureKotlinMlKem.normalizeHybridOrPureImportedPrivateKey(kemAlg, priv)
                if (expectedPublicBytes != null) {
                    require(derivedPub.contentEquals(expectedPublicBytes)) {
                        "HPKE private key does not match the requested recipient public key"
                    }
                }
                canonicalPriv
            }
        }
    }

    private fun extractEcUncompressedPoint(
        key: JwkType,
        expectedCurve: JwaCurve,
        coordSize: Int,
    ): ByteArray {
        require(key.kty == JwaKeyType.EC) { "HPKE key must be an EC key" }
        require(key.crv == expectedCurve) { "HPKE key must use ${expectedCurve.value}" }
        val x = key.x?.decodeFrom(Encoding.BASE64URL) ?: throw IllegalArgumentException("${expectedCurve.value} key is missing x")
        val y = key.y?.decodeFrom(Encoding.BASE64URL) ?: throw IllegalArgumentException("${expectedCurve.value} key is missing y")
        require(x.size == coordSize && y.size == coordSize) {
            "${expectedCurve.value} coordinates must be exactly $coordSize bytes"
        }
        return byteArrayOf(0x04) + x + y
    }

    private fun extractEcPrivateScalar(
        key: JwkType,
        expectedCurve: JwaCurve,
        coordSize: Int,
        expectedPublicBytes: ByteArray?,
    ): ByteArray {
        val pubPoint = extractEcUncompressedPoint(key, expectedCurve, coordSize)
        if (expectedPublicBytes != null) {
            require(pubPoint.contentEquals(expectedPublicBytes)) {
                "HPKE private key does not match the requested recipient public key"
            }
        }
        val d = key.d?.decodeFrom(Encoding.BASE64URL) ?: throw IllegalArgumentException("HPKE open requires an EC private key")
        require(d.size <= coordSize) { "EC private scalar exceeds $coordSize bytes" }
        return if (d.size == coordSize) d else ByteArray(coordSize - d.size) + d
    }

    private fun extractOkpPublic(
        key: JwkType,
        expectedCurve: JwaCurve,
        size: Int,
    ): ByteArray {
        require(key.kty == JwaKeyType.OKP) { "HPKE key must be an OKP key" }
        require(key.crv == expectedCurve) { "HPKE key must use ${expectedCurve.value}" }
        val x = key.x?.decodeFrom(Encoding.BASE64URL) ?: throw IllegalArgumentException("${expectedCurve.value} key is missing x")
        require(x.size == size) { "${expectedCurve.value} public key must be $size bytes, got ${x.size}" }
        return x
    }

    private fun extractOkpPrivate(
        key: JwkType,
        expectedCurve: JwaCurve,
        size: Int,
        expectedPublicBytes: ByteArray?,
    ): ByteArray {
        val pub = extractOkpPublic(key, expectedCurve, size)
        if (expectedPublicBytes != null) {
            require(pub.contentEquals(expectedPublicBytes)) {
                "HPKE private key does not match the requested recipient public key"
            }
        }
        val d = key.d?.decodeFrom(Encoding.BASE64URL) ?: throw IllegalArgumentException("HPKE open requires an OKP private key")
        require(d.size == size) { "${expectedCurve.value} private key must be $size bytes, got ${d.size}" }
        return d
    }
}
