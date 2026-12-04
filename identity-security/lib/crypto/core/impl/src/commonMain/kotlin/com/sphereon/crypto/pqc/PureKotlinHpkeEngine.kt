/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.pqc

import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeBaseContext
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKdf
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.HpkeMode
import com.sphereon.crypto.kms.HpkeKeyScheduleMaterials
import com.sphereon.crypto.kms.HpkeRawKeyPair
import dev.whyoleg.cryptography.random.CryptographyRandom
import kotlinx.atomicfu.locks.reentrantLock
import kotlinx.atomicfu.locks.withLock

/**
 * Pure Kotlin Multiplatform RFC 9180 & `draft-ietf-hpke-pq-05` HPKE engine used by all non-JVM
 * targets (`js`, `wasmJs`, `iosArm64`, `iosSimulatorArm64`, `linuxX64`) and cross-verified against
 * JVM / Bouncy Castle and official RFC 9180 + IETF `hpke-pq` KATs.
 */
object PureKotlinHpkeEngine {
    private val HPKE_V1_LABEL = "HPKE-v1".encodeToByteArray()
    private val LABEL_PSK_ID_HASH = "psk_id_hash".encodeToByteArray()
    private val LABEL_INFO_HASH = "info_hash".encodeToByteArray()
    private val LABEL_SECRET = "secret".encodeToByteArray()
    private val LABEL_KEY = "key".encodeToByteArray()
    private val LABEL_BASE_NONCE = "base_nonce".encodeToByteArray()
    private val LABEL_EXP = "exp".encodeToByteArray()
    private val LABEL_SEC = "sec".encodeToByteArray()
    private val LABEL_EAE_PRK = "eae_prk".encodeToByteArray()
    private val LABEL_SHARED_SECRET = "shared_secret".encodeToByteArray()
    private val LABEL_DKP_PRK = "dkp_prk".encodeToByteArray()
    private val LABEL_SK = "sk".encodeToByteArray()
    private val LABEL_CANDIDATE = "candidate".encodeToByteArray()
    private val LABEL_DERIVE_KEY_PAIR = "DeriveKeyPair".encodeToByteArray()
    private val EMPTY_BYTES = ByteArray(0)

    private fun HpkeKem.dhKemKdf(): HpkeKdf =
        when (this) {
            HpkeKem.DHKEM_P256_HKDF_SHA256,
            HpkeKem.DHKEM_X25519_HKDF_SHA256,
            -> HpkeKdf.HKDF_SHA256
            HpkeKem.DHKEM_P384_HKDF_SHA384 -> HpkeKdf.HKDF_SHA384
            HpkeKem.DHKEM_P521_HKDF_SHA512,
            HpkeKem.DHKEM_X448_HKDF_SHA512,
            -> HpkeKdf.HKDF_SHA512
            else -> throw IllegalArgumentException("${this.identifier} is not a DHKEM")
        }

    private fun HpkeKem.ecCurveOrNull(): KmpClassicalCurves.WeierstrassCurve? =
        when (this) {
            HpkeKem.DHKEM_P256_HKDF_SHA256 -> KmpClassicalCurves.P256
            HpkeKem.DHKEM_P384_HKDF_SHA384 -> KmpClassicalCurves.P384
            HpkeKem.DHKEM_P521_HKDF_SHA512 -> KmpClassicalCurves.P521
            else -> null
        }

    private fun hmac(
        kdf: HpkeKdf,
        key: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val effectiveKey = if (key.isEmpty()) ByteArray(kdf.nh) else key
        return when (kdf) {
            HpkeKdf.HKDF_SHA256 -> KmpHashesAndAeads.hmacSha256(effectiveKey, data)
            HpkeKdf.HKDF_SHA384 -> KmpHashesAndAeads.hmacSha384(effectiveKey, data)
            HpkeKdf.HKDF_SHA512 -> KmpHashesAndAeads.hmacSha512(effectiveKey, data)
        }
    }

    private fun i2osp2(value: Int): ByteArray {
        require(value in 0..0xFFFF) { "Length $value out of 2-byte I2OSP range" }
        return byteArrayOf(((value ushr 8) and 0xFF).toByte(), (value and 0xFF).toByte())
    }

    private fun labeledExtract(
        kdf: HpkeKdf,
        suiteId: ByteArray,
        salt: ByteArray,
        label: ByteArray,
        ikm: ByteArray,
    ): ByteArray = hmac(kdf, salt, KmpHashesAndAeads.concat(HPKE_V1_LABEL, suiteId, label, ikm))

    private fun labeledExpand(
        kdf: HpkeKdf,
        suiteId: ByteArray,
        prk: ByteArray,
        label: ByteArray,
        info: ByteArray,
        length: Int,
    ): ByteArray {
        require(length >= 0) { "Export/expand length must be non-negative: $length" }
        val maxLen = 255 * kdf.nh
        require(length <= maxLen) { "Requested length $length exceeds HKDF maximum $maxLen for ${kdf.identifier}" }
        if (length == 0) return EMPTY_BYTES

        val labeledInfo = KmpHashesAndAeads.concat(i2osp2(length), HPKE_V1_LABEL, suiteId, label, info)
        val n = (length + kdf.nh - 1) / kdf.nh
        val okm = ByteArray(length)
        var prevT = EMPTY_BYTES
        var offset = 0
        for (i in 1..n) {
            val blockInput = KmpHashesAndAeads.concat(prevT, labeledInfo, byteArrayOf(i.toByte()))
            prevT = hmac(kdf, prk, blockInput)
            val toCopy = minOf(prevT.size, length - offset)
            prevT.copyInto(okm, offset, 0, toCopy)
            offset += toCopy
        }
        return okm
    }

    private fun extractAndExpand(
        kem: HpkeKem,
        dh: ByteArray,
        kemContext: ByteArray,
    ): ByteArray {
        val kdf = kem.dhKemKdf()
        val kemSuiteId = kem.kemSuiteId()
        val eaePrk = labeledExtract(kdf, kemSuiteId, EMPTY_BYTES, LABEL_EAE_PRK, dh)
        return labeledExpand(kdf, kemSuiteId, eaePrk, LABEL_SHARED_SECRET, kemContext, kem.nSecret)
    }

    fun deriveKeySchedule(
        suite: HpkeCipherSuite,
        mode: HpkeMode,
        sharedSecret: ByteArray,
        info: ByteArray,
        psk: ByteArray?,
        pskId: ByteArray?,
    ): HpkeKeyScheduleMaterials {
        require(sharedSecret.size == suite.hpkeKem.nSecret) {
            "HPKE sharedSecret length ${sharedSecret.size} does not match ${suite.hpkeKem.identifier} Nsecret (${suite.hpkeKem.nSecret})"
        }
        val expectPsk = mode == HpkeMode.PSK || mode == HpkeMode.AUTH_PSK
        if (expectPsk) {
            require(psk != null && psk.isNotEmpty() && pskId != null && pskId.isNotEmpty()) {
                "Mode $mode requires non-empty psk and pskId"
            }
        } else {
            require(psk == null && pskId == null) {
                "Mode $mode does not accept psk or pskId"
            }
        }
        if (mode == HpkeMode.AUTH || mode == HpkeMode.AUTH_PSK) {
            require(suite.hpkeKem.supportsAuth) {
                "Mode $mode is not supported for KEM ${suite.hpkeKem.identifier}"
            }
        }

        val suiteId = suite.suiteId()
        val kdf = suite.kdf
        val pskIdHash = labeledExtract(kdf, suiteId, EMPTY_BYTES, LABEL_PSK_ID_HASH, pskId ?: EMPTY_BYTES)
        val infoHash = labeledExtract(kdf, suiteId, EMPTY_BYTES, LABEL_INFO_HASH, info)
        val keyScheduleContext = KmpHashesAndAeads.concat(byteArrayOf(mode.value), pskIdHash, infoHash)
        val secret = labeledExtract(kdf, suiteId, sharedSecret, LABEL_SECRET, psk ?: EMPTY_BYTES)
        val key =
            if (suite.aead == HpkeAead.EXPORT_ONLY) {
                EMPTY_BYTES
            } else {
                labeledExpand(kdf, suiteId, secret, LABEL_KEY, keyScheduleContext, suite.aead.nk)
            }
        val baseNonce =
            if (suite.aead == HpkeAead.EXPORT_ONLY) {
                EMPTY_BYTES
            } else {
                labeledExpand(kdf, suiteId, secret, LABEL_BASE_NONCE, keyScheduleContext, suite.aead.nn)
            }
        val exporterSecret = labeledExpand(kdf, suiteId, secret, LABEL_EXP, keyScheduleContext, kdf.nh)
        return HpkeKeyScheduleMaterials(
            suite = suite,
            mode = mode,
            key = key,
            baseNonce = baseNonce,
            exporterSecret = exporterSecret,
        )
    }

    fun createContext(
        suite: HpkeCipherSuite,
        mode: HpkeMode,
        sharedSecret: ByteArray,
        info: ByteArray,
        psk: ByteArray?,
        pskId: ByteArray?,
        isSender: Boolean,
    ): HpkeBaseContext {
        val materials = deriveKeySchedule(suite, mode, sharedSecret, info, psk, pskId)
        return PureKotlinHpkeContext(materials, isSender)
    }

    fun generateDhKemKeyPair(kem: HpkeKem): HpkeRawKeyPair {
        require(kem.isDhKem) { "${kem.identifier} is not a DHKEM" }
        return deriveDhKemKeyPair(kem, CryptographyRandom.nextBytes(kem.nSk))
    }

    fun deriveDhKemKeyPair(
        kem: HpkeKem,
        ikm: ByteArray,
    ): HpkeRawKeyPair {
        require(kem.isDhKem) { "${kem.identifier} is not a DHKEM" }
        val kdf = kem.dhKemKdf()
        val kemSuiteId = kem.kemSuiteId()
        val dkpPrk = labeledExtract(kdf, kemSuiteId, EMPTY_BYTES, LABEL_DKP_PRK, ikm)
        return when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> {
                val sk = labeledExpand(kdf, kemSuiteId, dkpPrk, LABEL_SK, EMPTY_BYTES, kem.nSk)
                HpkeRawKeyPair(publicKeyBytes = KmpClassicalCurves.x25519PublicFromPrivate(sk), privateKeyBytes = sk)
            }
            HpkeKem.DHKEM_X448_HKDF_SHA512 -> {
                val sk = labeledExpand(kdf, kemSuiteId, dkpPrk, LABEL_SK, EMPTY_BYTES, kem.nSk)
                HpkeRawKeyPair(publicKeyBytes = KmpClassicalCurves.x448PublicFromPrivate(sk), privateKeyBytes = sk)
            }
            HpkeKem.DHKEM_P256_HKDF_SHA256,
            HpkeKem.DHKEM_P384_HKDF_SHA384,
            HpkeKem.DHKEM_P521_HKDF_SHA512,
            -> {
                val curve = requireNotNull(kem.ecCurveOrNull())
                val bitmask = if (kem == HpkeKem.DHKEM_P521_HKDF_SHA512) 0x01 else 0xFF
                for (counter in 0..255) {
                    val candidate =
                        labeledExpand(
                            kdf = kdf,
                            suiteId = kemSuiteId,
                            prk = dkpPrk,
                            label = LABEL_CANDIDATE,
                            info = byteArrayOf(counter.toByte()),
                            length = kem.nSk,
                        )
                    candidate[0] = (candidate[0].toInt() and bitmask).toByte()
                    val sk = KmpBigInt.fromBytesBigEndian(candidate)
                    if (!sk.isZero && sk < curve.n) {
                        val pk = KmpClassicalCurves.ecPublicFromPrivate(curve, candidate)
                        return HpkeRawKeyPair(publicKeyBytes = pk, privateKeyBytes = candidate)
                    }
                }
                throw IllegalStateException("RFC 9180 DeriveKeyPair exhausted 256 candidates for ${kem.identifier}")
            }
            else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
        }
    }

    fun dhKemEncap(
        kem: HpkeKem,
        recipientPublicKeyBytes: ByteArray,
        ephemeralPrivateKeyBytes: ByteArray?,
        senderAuthPrivateKeyBytes: ByteArray?,
    ): Pair<ByteArray, ByteArray> {
        require(kem.isDhKem) { "${kem.identifier} is not a DHKEM" }
        require(recipientPublicKeyBytes.size == kem.nPk) {
            "${kem.identifier} recipient public key must be ${kem.nPk} bytes, got ${recipientPublicKeyBytes.size}"
        }
        val ephPair =
            if (ephemeralPrivateKeyBytes != null) {
                require(ephemeralPrivateKeyBytes.size == kem.nSk) {
                    "${kem.identifier} ephemeral private key must be ${kem.nSk} bytes, got ${ephemeralPrivateKeyBytes.size}"
                }
                HpkeRawKeyPair(
                    publicKeyBytes = dhKemPublicFromPrivate(kem, ephemeralPrivateKeyBytes),
                    privateKeyBytes = ephemeralPrivateKeyBytes,
                )
            } else {
                generateDhKemKeyPair(kem)
            }
        val enc = ephPair.publicKeyBytes
        val dhE = dhAgreement(kem, ephPair.privateKeyBytes, recipientPublicKeyBytes)
        val dh: ByteArray
        val kemContext: ByteArray
        if (senderAuthPrivateKeyBytes != null) {
            require(senderAuthPrivateKeyBytes.size == kem.nSk) {
                "${kem.identifier} auth private key must be ${kem.nSk} bytes, got ${senderAuthPrivateKeyBytes.size}"
            }
            val pkSm = dhKemPublicFromPrivate(kem, senderAuthPrivateKeyBytes)
            val dhS = dhAgreement(kem, senderAuthPrivateKeyBytes, recipientPublicKeyBytes)
            dh = KmpHashesAndAeads.concat(dhE, dhS)
            kemContext = KmpHashesAndAeads.concat(enc, recipientPublicKeyBytes, pkSm)
        } else {
            dh = dhE
            kemContext = KmpHashesAndAeads.concat(enc, recipientPublicKeyBytes)
        }
        return enc to extractAndExpand(kem, dh, kemContext)
    }

    fun dhKemDecap(
        kem: HpkeKem,
        recipientPrivateKeyBytes: ByteArray,
        encapsulatedKey: ByteArray,
        senderAuthPublicKeyBytes: ByteArray?,
    ): ByteArray {
        require(kem.isDhKem) { "${kem.identifier} is not a DHKEM" }
        require(recipientPrivateKeyBytes.size == kem.nSk) {
            "${kem.identifier} recipient private key must be ${kem.nSk} bytes, got ${recipientPrivateKeyBytes.size}"
        }
        require(encapsulatedKey.size == kem.nEnc) {
            "${kem.identifier} encapsulated key must be ${kem.nEnc} bytes, got ${encapsulatedKey.size}"
        }
        val pkRm = dhKemPublicFromPrivate(kem, recipientPrivateKeyBytes)
        val dhE = dhAgreement(kem, recipientPrivateKeyBytes, encapsulatedKey)
        val dh: ByteArray
        val kemContext: ByteArray
        if (senderAuthPublicKeyBytes != null) {
            require(senderAuthPublicKeyBytes.size == kem.nPk) {
                "${kem.identifier} sender auth public key must be ${kem.nPk} bytes, got ${senderAuthPublicKeyBytes.size}"
            }
            val dhS = dhAgreement(kem, recipientPrivateKeyBytes, senderAuthPublicKeyBytes)
            dh = KmpHashesAndAeads.concat(dhE, dhS)
            kemContext = KmpHashesAndAeads.concat(encapsulatedKey, pkRm, senderAuthPublicKeyBytes)
        } else {
            dh = dhE
            kemContext = KmpHashesAndAeads.concat(encapsulatedKey, pkRm)
        }
        return extractAndExpand(kem, dh, kemContext)
    }

    fun derivePqKemSeed(
        kem: HpkeKem,
        ikm: ByteArray,
    ): ByteArray {
        val kemAlg = requireNotNull(kem.kemAlgorithm) { "${kem.identifier} is not a PQ or hybrid KEM" }
        require(ikm.size >= kem.nSk) {
            "Expected at least ${kem.nSk}-byte ikm for ${kem.identifier}, got ${ikm.size}"
        }
        val seedLength = kemAlg.seedBytes
        val domainHeader =
            KmpHashesAndAeads.concat(
                HPKE_V1_LABEL,
                kem.kemSuiteId(),
                i2osp2(LABEL_DERIVE_KEY_PAIR.size),
                LABEL_DERIVE_KEY_PAIR,
                i2osp2(seedLength),
            )
        return KmpHashesAndAeads.shake256(seedLength, ikm, domainHeader)
    }

    private fun dhKemPublicFromPrivate(
        kem: HpkeKem,
        privateKeyBytes: ByteArray,
    ): ByteArray =
        when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> KmpClassicalCurves.x25519PublicFromPrivate(privateKeyBytes)
            HpkeKem.DHKEM_X448_HKDF_SHA512 -> KmpClassicalCurves.x448PublicFromPrivate(privateKeyBytes)
            HpkeKem.DHKEM_P256_HKDF_SHA256,
            HpkeKem.DHKEM_P384_HKDF_SHA384,
            HpkeKem.DHKEM_P521_HKDF_SHA512,
            -> KmpClassicalCurves.ecPublicFromPrivate(requireNotNull(kem.ecCurveOrNull()), privateKeyBytes)
            else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
        }

    private fun dhAgreement(
        kem: HpkeKem,
        privateKeyBytes: ByteArray,
        peerPublicKeyBytes: ByteArray,
    ): ByteArray =
        when (kem) {
            HpkeKem.DHKEM_X25519_HKDF_SHA256 -> KmpClassicalCurves.x25519Agreement(privateKeyBytes, peerPublicKeyBytes)
            HpkeKem.DHKEM_X448_HKDF_SHA512 -> KmpClassicalCurves.x448Agreement(privateKeyBytes, peerPublicKeyBytes)
            HpkeKem.DHKEM_P256_HKDF_SHA256,
            HpkeKem.DHKEM_P384_HKDF_SHA384,
            HpkeKem.DHKEM_P521_HKDF_SHA512,
            -> KmpClassicalCurves.ecdhAgreement(requireNotNull(kem.ecCurveOrNull()), privateKeyBytes, peerPublicKeyBytes)
            else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
        }

    private class PureKotlinHpkeContext(
        private val materials: HpkeKeyScheduleMaterials,
        private val isSender: Boolean,
    ) : HpkeBaseContext {
        override val suite: HpkeCipherSuite = materials.suite
        override val mode: HpkeMode = materials.mode
        private val suiteId: ByteArray = suite.suiteId()
        private val seqLock = reentrantLock()
        private var seq: Long = 0L

        override val sequenceNumber: Long
            get() = seqLock.withLock { seq }

        override fun seal(
            aad: ByteArray,
            plaintext: ByteArray,
        ): ByteArray {
            check(suite.aead != HpkeAead.EXPORT_ONLY) { "seal() is not valid for HpkeAead.EXPORT_ONLY (0xFFFF)" }
            check(isSender) { "seal() is only valid on an HPKE sender context" }
            val currentSeq =
                seqLock.withLock {
                    check(seq != Long.MAX_VALUE) { "HPKE message sequence limit reached" }
                    val s = seq
                    seq = s + 1L
                    s
                }
            val nonce = computeNonce(currentSeq)
            return when (suite.aead) {
                HpkeAead.AES_128_GCM, HpkeAead.AES_256_GCM ->
                    KmpHashesAndAeads.aesGcmEncrypt(materials.key, nonce, aad, plaintext)
                HpkeAead.CHACHA20_POLY1305 ->
                    KmpHashesAndAeads.chacha20Poly1305Encrypt(materials.key, nonce, aad, plaintext)
                HpkeAead.EXPORT_ONLY -> throw IllegalStateException("AEAD cipher unavailable for EXPORT_ONLY")
            }
        }

        override fun open(
            aad: ByteArray,
            ciphertext: ByteArray,
        ): ByteArray {
            check(suite.aead != HpkeAead.EXPORT_ONLY) { "open() is not valid for HpkeAead.EXPORT_ONLY (0xFFFF)" }
            check(!isSender) { "open() is only valid on an HPKE recipient context" }
            require(ciphertext.size >= suite.aead.nt) {
                "Ciphertext length ${ciphertext.size} is shorter than AEAD tag size ${suite.aead.nt}"
            }
            return seqLock.withLock {
                check(seq != Long.MAX_VALUE) { "HPKE message sequence limit reached" }
                val nonce = computeNonce(seq)
                val pt =
                    when (suite.aead) {
                        HpkeAead.AES_128_GCM, HpkeAead.AES_256_GCM ->
                            KmpHashesAndAeads.aesGcmDecrypt(materials.key, nonce, aad, ciphertext)
                        HpkeAead.CHACHA20_POLY1305 ->
                            KmpHashesAndAeads.chacha20Poly1305Decrypt(materials.key, nonce, aad, ciphertext)
                        HpkeAead.EXPORT_ONLY -> throw IllegalStateException("AEAD cipher unavailable for EXPORT_ONLY")
                    }
                seq += 1L
                pt
            }
        }

        override fun export(
            exporterContext: ByteArray,
            length: Int,
        ): ByteArray =
            labeledExpand(
                kdf = suite.kdf,
                suiteId = suiteId,
                prk = materials.exporterSecret,
                label = LABEL_SEC,
                info = exporterContext,
                length = length,
            )

        private fun computeNonce(currentSeq: Long): ByteArray {
            check(currentSeq >= 0L) { "HPKE sequence number overflow" }
            val nn = suite.aead.nn
            val nonce = materials.baseNonce.copyOf()
            for (i in 0 until 8) {
                val shift = (7 - i) * 8
                val seqByte = ((currentSeq ushr shift) and 0xFFL).toInt()
                val idx = nn - 8 + i
                if (idx >= 0) {
                    nonce[idx] = (nonce[idx].toInt() xor seqByte).toByte()
                }
            }
            return nonce
        }

        private fun incrementSeq() {
            check(seq != Long.MAX_VALUE) { "HPKE message sequence limit reached" }
            seq += 1L
        }
    }
}
