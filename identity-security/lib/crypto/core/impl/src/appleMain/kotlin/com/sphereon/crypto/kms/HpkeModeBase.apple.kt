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

import com.sphereon.crypto.core.kms.HpkeBaseContext
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.HpkeMode
import com.sphereon.crypto.pqc.PureKotlinHpkeEngine

internal actual fun platformDeriveKeySchedule(
    suite: HpkeCipherSuite,
    mode: HpkeMode,
    sharedSecret: ByteArray,
    info: ByteArray,
    psk: ByteArray?,
    pskId: ByteArray?,
): HpkeKeyScheduleMaterials = PureKotlinHpkeEngine.deriveKeySchedule(suite, mode, sharedSecret, info, psk, pskId)

internal actual fun platformCreateContext(
    suite: HpkeCipherSuite,
    mode: HpkeMode,
    sharedSecret: ByteArray,
    info: ByteArray,
    psk: ByteArray?,
    pskId: ByteArray?,
    isSender: Boolean,
): HpkeBaseContext = PureKotlinHpkeEngine.createContext(suite, mode, sharedSecret, info, psk, pskId, isSender)

internal actual fun platformGenerateDhKemKeyPair(kem: HpkeKem): HpkeRawKeyPair =
    PureKotlinHpkeEngine.generateDhKemKeyPair(kem)

internal actual fun platformDeriveDhKemKeyPair(
    kem: HpkeKem,
    ikm: ByteArray,
): HpkeRawKeyPair = PureKotlinHpkeEngine.deriveDhKemKeyPair(kem, ikm)

internal actual fun platformDhKemEncap(
    kem: HpkeKem,
    recipientPublicKeyBytes: ByteArray,
    ephemeralPrivateKeyBytes: ByteArray?,
    senderAuthPrivateKeyBytes: ByteArray?,
): Pair<ByteArray, ByteArray> =
    PureKotlinHpkeEngine.dhKemEncap(kem, recipientPublicKeyBytes, ephemeralPrivateKeyBytes, senderAuthPrivateKeyBytes)

internal actual fun platformDhKemDecap(
    kem: HpkeKem,
    recipientPrivateKeyBytes: ByteArray,
    encapsulatedKey: ByteArray,
    senderAuthPublicKeyBytes: ByteArray?,
): ByteArray =
    PureKotlinHpkeEngine.dhKemDecap(kem, recipientPrivateKeyBytes, encapsulatedKey, senderAuthPublicKeyBytes)

internal actual fun platformDerivePqKemSeed(
    kem: HpkeKem,
    ikm: ByteArray,
): ByteArray = PureKotlinHpkeEngine.derivePqKemSeed(kem, ikm)
