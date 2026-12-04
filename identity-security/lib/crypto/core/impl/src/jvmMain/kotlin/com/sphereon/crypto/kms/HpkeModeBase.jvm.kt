/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms

import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeBaseContext
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKdf
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.HpkeMode
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.agreement.X448Agreement
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.params.X448PrivateKeyParameters
import org.bouncycastle.crypto.params.X448PublicKeyParameters
import org.bouncycastle.math.ec.FixedPointCombMultiplier
import org.bouncycastle.util.BigIntegers
import java.math.BigInteger
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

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
private val HPKE_SECURE_RANDOM = SecureRandom()

private val P256_DOMAIN: ECDomainParameters by lazy {
    val x9 = CustomNamedCurves.getByName("P-256")
    ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
}

private val P384_DOMAIN: ECDomainParameters by lazy {
    val x9 = CustomNamedCurves.getByName("P-384")
    ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
}

private val P521_DOMAIN: ECDomainParameters by lazy {
    val x9 = CustomNamedCurves.getByName("P-521")
    ECDomainParameters(x9.curve, x9.g, x9.n, x9.h)
}

private fun HpkeKdf.jcaHmacAlgorithm(): String =
    when (this) {
        HpkeKdf.HKDF_SHA256 -> "HmacSHA256"
        HpkeKdf.HKDF_SHA384 -> "HmacSHA384"
        HpkeKdf.HKDF_SHA512 -> "HmacSHA512"
    }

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

private fun HpkeKem.ecDomainOrNull(): ECDomainParameters? =
    when (this) {
        HpkeKem.DHKEM_P256_HKDF_SHA256 -> P256_DOMAIN
        HpkeKem.DHKEM_P384_HKDF_SHA384 -> P384_DOMAIN
        HpkeKem.DHKEM_P521_HKDF_SHA512 -> P521_DOMAIN
        else -> null
    }

private fun hmac(
    kdf: HpkeKdf,
    key: ByteArray,
    data: ByteArray,
): ByteArray {
    val effectiveKey = if (key.isEmpty()) ByteArray(kdf.nh) else key
    val mac = Mac.getInstance(kdf.jcaHmacAlgorithm())
    mac.init(SecretKeySpec(effectiveKey, kdf.jcaHmacAlgorithm()))
    return mac.doFinal(data)
}

private fun concat(vararg parts: ByteArray): ByteArray {
    val total = parts.sumOf { it.size }
    val out = ByteArray(total)
    var offset = 0
    for (part in parts) {
        part.copyInto(out, offset)
        offset += part.size
    }
    return out
}

private fun i2osp2(value: Int): ByteArray {
    require(value in 0..0xFFFF) { "Length $value out of 2-byte I2OSP range" }
    return byteArrayOf(((value ushr 8) and 0xFF).toByte(), (value and 0xFF).toByte())
}

/**
 * RFC 9180 §4 `LabeledExtract(salt, label, ikm)`.
 */
private fun labeledExtract(
    kdf: HpkeKdf,
    suiteId: ByteArray,
    salt: ByteArray,
    label: ByteArray,
    ikm: ByteArray,
): ByteArray {
    val labeledIkm = concat(HPKE_V1_LABEL, suiteId, label, ikm)
    return hmac(kdf, salt, labeledIkm)
}

/**
 * RFC 9180 §4 `LabeledExpand(prk, label, info, L)` using RFC 5869 HKDF-Expand.
 */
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
    if (length == 0) return ByteArray(0)

    val labeledInfo = concat(i2osp2(length), HPKE_V1_LABEL, suiteId, label, info)
    val n = (length + kdf.nh - 1) / kdf.nh
    val okm = ByteArray(length)
    var prevT = EMPTY_BYTES
    var offset = 0
    for (i in 1..n) {
        val blockInput = concat(prevT, labeledInfo, byteArrayOf(i.toByte()))
        prevT = hmac(kdf, prk, blockInput)
        val toCopy = minOf(prevT.size, length - offset)
        prevT.copyInto(okm, offset, 0, toCopy)
        offset += toCopy
    }
    return okm
}

/**
 * RFC 9180 §4.1 `ExtractAndExpand(dh, kem_context)`.
 */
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

/**
 * RFC 9180 §5.1 `KeySchedule` across all 4 modes (`BASE`, `PSK`, `AUTH`, `AUTH_PSK`)
 * and all 4 AEADs (including `EXPORT_ONLY = 0xFFFF`).
 */
internal actual fun platformDeriveKeySchedule(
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
    val keyScheduleContext = concat(byteArrayOf(mode.value), pskIdHash, infoHash)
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

internal actual fun platformCreateContext(
    suite: HpkeCipherSuite,
    mode: HpkeMode,
    sharedSecret: ByteArray,
    info: ByteArray,
    psk: ByteArray?,
    pskId: ByteArray?,
    isSender: Boolean,
): HpkeBaseContext {
    val materials = platformDeriveKeySchedule(suite, mode, sharedSecret, info, psk, pskId)
    return JvmHpkeContext(materials, isSender)
}

internal actual fun platformGenerateDhKemKeyPair(kem: HpkeKem): HpkeRawKeyPair {
    require(kem.isDhKem) { "${kem.identifier} is not a DHKEM" }
    val ikm = ByteArray(kem.nSk)
    HPKE_SECURE_RANDOM.nextBytes(ikm)
    return platformDeriveDhKemKeyPair(kem, ikm)
}

/**
 * RFC 9180 §7.1.3 `DeriveKeyPair(ikm)` for all 5 DHKEMs (`P-256`, `P-384`, `P-521`, `X25519`, `X448`).
 */
internal actual fun platformDeriveDhKemKeyPair(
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
            val pk = X25519PrivateKeyParameters(sk, 0).generatePublicKey().encoded
            HpkeRawKeyPair(publicKeyBytes = pk, privateKeyBytes = sk)
        }
        HpkeKem.DHKEM_X448_HKDF_SHA512 -> {
            val sk = labeledExpand(kdf, kemSuiteId, dkpPrk, LABEL_SK, EMPTY_BYTES, kem.nSk)
            val pk = X448PrivateKeyParameters(sk, 0).generatePublicKey().encoded
            HpkeRawKeyPair(publicKeyBytes = pk, privateKeyBytes = sk)
        }
        HpkeKem.DHKEM_P256_HKDF_SHA256,
        HpkeKem.DHKEM_P384_HKDF_SHA384,
        HpkeKem.DHKEM_P521_HKDF_SHA512,
        -> {
            val domain = requireNotNull(kem.ecDomainOrNull())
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
                val sk = BigInteger(1, candidate)
                if (sk > BigInteger.ZERO && sk < domain.n) {
                    val pk = FixedPointCombMultiplier().multiply(domain.g, sk).normalize().getEncoded(false)
                    return HpkeRawKeyPair(publicKeyBytes = pk, privateKeyBytes = candidate)
                }
            }
            throw IllegalStateException("RFC 9180 DeriveKeyPair exhausted 256 candidates for ${kem.identifier}")
        }
        else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
    }
}

internal actual fun platformDhKemEncap(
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
            platformGenerateDhKemKeyPair(kem)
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
        dh = concat(dhE, dhS)
        kemContext = concat(enc, recipientPublicKeyBytes, pkSm)
    } else {
        dh = dhE
        kemContext = concat(enc, recipientPublicKeyBytes)
    }
    val sharedSecret = extractAndExpand(kem, dh, kemContext)
    return enc to sharedSecret
}

internal actual fun platformDhKemDecap(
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
        dh = concat(dhE, dhS)
        kemContext = concat(encapsulatedKey, pkRm, senderAuthPublicKeyBytes)
    } else {
        dh = dhE
        kemContext = concat(encapsulatedKey, pkRm)
    }
    return extractAndExpand(kem, dh, kemContext)
}

/**
 * `draft-ietf-hpke-pq-05` `DeriveKeyPair` via `LabeledDerive` with `SHAKE256`:
 * `SHAKE256(ikm || "HPKE-v1" || kem_suite_id || I2OSP(len("DeriveKeyPair"), 2) || "DeriveKeyPair" || I2OSP(L, 2) || "", L)`.
 */
internal actual fun platformDerivePqKemSeed(
    kem: HpkeKem,
    ikm: ByteArray,
): ByteArray {
    val kemAlg = requireNotNull(kem.kemAlgorithm) { "${kem.identifier} is not a PQ or hybrid KEM" }
    require(ikm.size >= kem.nSk) {
        "Expected at least ${kem.nSk}-byte ikm for ${kem.identifier}, got ${ikm.size}"
    }
    val seedLength = kemAlg.seedBytes
    val kemSuiteId = kem.kemSuiteId()
    val domainHeader =
        concat(
            HPKE_V1_LABEL,
            kemSuiteId,
            i2osp2(LABEL_DERIVE_KEY_PAIR.size),
            LABEL_DERIVE_KEY_PAIR,
            i2osp2(seedLength),
        )
    val shake = SHAKEDigest(256)
    shake.update(ikm, 0, ikm.size)
    shake.update(domainHeader, 0, domainHeader.size)
    val seed = ByteArray(seedLength)
    shake.doFinal(seed, 0, seedLength)
    return seed
}

private fun dhKemPublicFromPrivate(
    kem: HpkeKem,
    privateKeyBytes: ByteArray,
): ByteArray =
    when (kem) {
        HpkeKem.DHKEM_X25519_HKDF_SHA256 -> X25519PrivateKeyParameters(privateKeyBytes, 0).generatePublicKey().encoded
        HpkeKem.DHKEM_X448_HKDF_SHA512 -> X448PrivateKeyParameters(privateKeyBytes, 0).generatePublicKey().encoded
        HpkeKem.DHKEM_P256_HKDF_SHA256,
        HpkeKem.DHKEM_P384_HKDF_SHA384,
        HpkeKem.DHKEM_P521_HKDF_SHA512,
        -> {
            val domain = requireNotNull(kem.ecDomainOrNull())
            val d = BigInteger(1, privateKeyBytes)
            require(d > BigInteger.ZERO && d < domain.n) {
                "${kem.identifier} EC private scalar out of range"
            }
            FixedPointCombMultiplier().multiply(domain.g, d).normalize().getEncoded(false)
        }
        else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
    }

private fun dhAgreement(
    kem: HpkeKem,
    privateKeyBytes: ByteArray,
    peerPublicKeyBytes: ByteArray,
): ByteArray =
    when (kem) {
        HpkeKem.DHKEM_X25519_HKDF_SHA256 -> {
            val priv = X25519PrivateKeyParameters(privateKeyBytes, 0)
            val pub = X25519PublicKeyParameters(peerPublicKeyBytes, 0)
            val out = ByteArray(32)
            val agreement = X25519Agreement()
            agreement.init(priv)
            agreement.calculateAgreement(pub, out, 0)
            requireNonZeroConstantTime(out, "X25519")
            out
        }
        HpkeKem.DHKEM_X448_HKDF_SHA512 -> {
            val priv = X448PrivateKeyParameters(privateKeyBytes, 0)
            val pub = X448PublicKeyParameters(peerPublicKeyBytes, 0)
            val out = ByteArray(56)
            val agreement = X448Agreement()
            agreement.init(priv)
            agreement.calculateAgreement(pub, out, 0)
            requireNonZeroConstantTime(out, "X448")
            out
        }
        HpkeKem.DHKEM_P256_HKDF_SHA256,
        HpkeKem.DHKEM_P384_HKDF_SHA384,
        HpkeKem.DHKEM_P521_HKDF_SHA512,
        -> {
            val domain = requireNotNull(kem.ecDomainOrNull())
            require(peerPublicKeyBytes.size == kem.nPk && peerPublicKeyBytes[0] == 0x04.toByte()) {
                "Expected ${kem.nPk}-byte uncompressed EC point for ${kem.identifier}"
            }
            val point = domain.curve.decodePoint(peerPublicKeyBytes).normalize()
            require(!point.isInfinity && point.isValid) {
                "Invalid EC point for ${kem.identifier}"
            }
            val d = BigInteger(1, privateKeyBytes)
            require(d > BigInteger.ZERO && d < domain.n) {
                "Invalid EC scalar for ${kem.identifier}"
            }
            val agreement = ECDHBasicAgreement()
            agreement.init(ECPrivateKeyParameters(d, domain))
            val z = agreement.calculateAgreement(ECPublicKeyParameters(point, domain))
            BigIntegers.asUnsignedByteArray(kem.nSk, z)
        }
        else -> throw IllegalArgumentException("${kem.identifier} is not a DHKEM")
    }

private fun requireNonZeroConstantTime(
    secret: ByteArray,
    name: String,
) {
    var acc = 0
    for (b in secret) {
        acc = acc or (b.toInt() and 0xFF)
    }
    require(acc != 0) { "Non-contributory $name shared secret (all-zero output)" }
}

private class JvmHpkeContext(
    private val materials: HpkeKeyScheduleMaterials,
    private val isSender: Boolean,
) : HpkeBaseContext {
    override val suite: HpkeCipherSuite = materials.suite
    override val mode: HpkeMode = materials.mode
    private val suiteId: ByteArray = suite.suiteId()
    private val seqLock = Any()
    private var seq: Long = 0L

    override val sequenceNumber: Long
        get() = synchronized(seqLock) { seq }

    override fun seal(
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        check(suite.aead != HpkeAead.EXPORT_ONLY) { "seal() is not valid for HpkeAead.EXPORT_ONLY (0xFFFF)" }
        check(isSender) { "seal() is only valid on an HPKE sender context" }
        // Allocate sequence number atomically BEFORE encryption so concurrent callers can never reuse a nonce
        val currentSeq =
            synchronized(seqLock) {
                check(seq != Long.MAX_VALUE) { "HPKE message sequence limit reached" }
                val s = seq
                seq = s + 1L
                s
            }
        val nonce = computeNonce(currentSeq)
        return aeadCipher(Cipher.ENCRYPT_MODE, nonce, aad, plaintext)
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
        return synchronized(seqLock) {
            check(seq != Long.MAX_VALUE) { "HPKE message sequence limit reached" }
            val nonce = computeNonce(seq)
            val plaintext = aeadCipher(Cipher.DECRYPT_MODE, nonce, aad, ciphertext)
            seq += 1L
            plaintext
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
        // XOR big-endian I2OSP(seq, Nn) into the rightmost 8 bytes of base_nonce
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

    private fun aeadCipher(
        opMode: Int,
        nonce: ByteArray,
        aad: ByteArray,
        input: ByteArray,
    ): ByteArray {
        val cipher =
            when (suite.aead) {
                HpkeAead.AES_128_GCM, HpkeAead.AES_256_GCM -> {
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(
                            opMode,
                            SecretKeySpec(materials.key, "AES"),
                            GCMParameterSpec(suite.aead.nt * 8, nonce),
                        )
                    }
                }
                HpkeAead.CHACHA20_POLY1305 -> {
                    Cipher.getInstance("ChaCha20-Poly1305").apply {
                        init(
                            opMode,
                            SecretKeySpec(materials.key, "ChaCha20"),
                            IvParameterSpec(nonce),
                        )
                    }
                }
                HpkeAead.EXPORT_ONLY -> {
                    throw IllegalStateException("AEAD cipher is not available for HpkeAead.EXPORT_ONLY")
                }
            }
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(input)
    }
}
