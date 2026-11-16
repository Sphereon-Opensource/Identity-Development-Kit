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

package com.sphereon.crypto.core.generic

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.decodeFromBase64Url
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk

/**
 * Encodes a public key (as a JWK) into its **Multikey** form: a base58btc multibase string of the
 * multicodec-prefixed public key (e.g. `z6Mk…` for Ed25519). This is the representation used by
 * `publicKeyMultibase` (W3C Data Integrity), did:key identifiers, and did:webvh `updateKeys`.
 *
 * Generic crypto/encoding — independent of any DID method. The multicodec prefix is a LEB128 varint
 * of the key type's code; EC keys are encoded as their compressed SEC1 point.
 */
object Multikey {
    // Multicodec public-key codes (https://github.com/multiformats/multicodec).
    private const val CODE_ED25519 = 0xed
    private const val CODE_X25519 = 0xec
    private const val CODE_SECP256K1 = 0xe7
    private const val CODE_P256 = 0x1200
    private const val CODE_P384 = 0x1201

    private const val COORDINATE_BYTES_P256 = 32
    private const val COORDINATE_BYTES_P384 = 48

    private const val EC_POINT_EVEN_Y_PREFIX = 0x02
    private const val EC_POINT_ODD_Y_PREFIX = 0x03

    /** The base58btc Multikey (multicodec-prefixed public key) for [publicKeyJwk]. */
    fun fromPublicKey(publicKeyJwk: Jwk): IdkResult<String, IdkError> {
        val prefixed = multicodecPublicKey(publicKeyJwk).getOrElse { return Err(it) }
        return Ok(Multibase.encode(prefixed, MultibaseEncoding.BASE58BTC))
    }

    /** Decode supported public `publicKeyMultibase` values to their canonical public JWK. */
    fun toPublicKey(publicKeyMultibase: String): IdkResult<Jwk, IdkError> =
        try {
            val encoded = Multibase.decode(publicKeyMultibase)
            require(Multibase.encode(encoded, MultibaseEncoding.BASE58BTC) == publicKeyMultibase) { "non-canonical Multikey encoding" }
            val (code, codeBytes) = Varint.decode(encoded)
            require(encoded.copyOfRange(0, codeBytes).contentEquals(Varint.encode(code))) { "non-canonical Multikey codec" }
            val key = encoded.copyOfRange(codeBytes, encoded.size)
            val jwk =
                when (code) {
                    CODE_ED25519 -> {
                        require(key.size == 32) { "Ed25519 Multikey must contain 32 public-key bytes" }
                        validateEd25519CompressedPoint(key)
                        Jwk(kty = JwaKeyType.OKP, crv = JwaCurve.Ed25519, x = key.encodeToBase64Url())
                    }
                    CODE_P256 -> ecPublicJwk(key, COORDINATE_BYTES_P256, JwaCurve.P_256, P256_P, P256_B)
                    CODE_P384 -> ecPublicJwk(key, COORDINATE_BYTES_P384, JwaCurve.P_384, P384_P, P384_B)
                    else -> throw IllegalArgumentException("unsupported public Multikey multicodec: $code")
                }
            Ok(jwk)
        } catch (expected: Exception) {
            Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "invalid public Multikey: ${expected.message}", throwable = expected))
        }

    private fun ecPublicJwk(
        encodedPoint: ByteArray,
        coordinateBytes: Int,
        curve: JwaCurve,
        primeHex: String,
        curveBHex: String,
    ): Jwk {
        require(encodedPoint.size == coordinateBytes + 1) { "compressed EC Multikey has an invalid length" }
        val prefix = encodedPoint[0].toInt() and 0xff
        require(prefix == EC_POINT_EVEN_Y_PREFIX || prefix == EC_POINT_ODD_Y_PREFIX) { "invalid compressed EC point prefix" }
        val prime = hexBytes(primeHex)
        val x = encodedPoint.copyOfRange(1, encodedPoint.size)
        require(compareUnsigned(x, prime) < 0) { "EC x coordinate is outside the field" }
        val xSquared = multiplyMod(x, x, prime)
        val xCubed = multiplyMod(xSquared, x, prime)
        val threeX = addMod(addMod(x, x, prime), x, prime)
        val rhs = addMod(subtractMod(xCubed, threeX, prime), hexBytes(curveBHex), prime)
        val exponent = squareRootExponent(prime)
        var y = powerMod(rhs, exponent, prime)
        require(multiplyMod(y, y, prime).contentEquals(rhs)) { "compressed EC point is not on the curve" }
        val requestedOdd = prefix == EC_POINT_ODD_Y_PREFIX
        if (((y.last().toInt() and 1) == 1) != requestedOdd) {
            require(y.any { it.toInt() != 0 }) { "zero EC y coordinate cannot have odd parity" }
            y = subtractUnsigned(prime, y)
        }
        return Jwk(kty = JwaKeyType.EC, crv = curve, x = x.encodeToBase64Url(), y = y.encodeToBase64Url())
    }

    /** RFC 8032 §5.1.3 compressed-point decoding checks, without imposing subgroup policy. */
    private fun validateEd25519CompressedPoint(encoded: ByteArray) {
        val sign = ((encoded.last().toInt() and 0xff) ushr 7) != 0
        val yLittleEndian = encoded.copyOf().also { it[it.lastIndex] = (it.last().toInt() and 0x7f).toByte() }
        val y = yLittleEndian.reversedArray()
        val prime = hexBytes(ED25519_P)
        require(compareUnsigned(y, prime) < 0) { "Ed25519 compressed y coordinate is not canonical" }

        val one = ByteArray(32).also { it[it.lastIndex] = 1 }
        val ySquared = multiplyMod(y, y, prime)
        val numerator = subtractMod(ySquared, one, prime)
        val denominator = addMod(multiplyMod(hexBytes(ED25519_D), ySquared, prime), one, prime)
        require(denominator.any { it.toInt() != 0 }) { "Ed25519 compressed point has no recoverable x coordinate" }
        val denominatorInverse = powerMod(denominator, hexBytes(ED25519_P_MINUS_2), prime)
        val xSquared = multiplyMod(numerator, denominatorInverse, prime)

        val root = powerMod(xSquared, hexBytes(ED25519_SQRT_EXPONENT), prime)
        val x = if (multiplyMod(root, root, prime).contentEquals(xSquared)) {
            root
        } else {
            multiplyMod(root, hexBytes(ED25519_SQRT_MINUS_ONE), prime)
        }
        require(multiplyMod(x, x, prime).contentEquals(xSquared)) { "Ed25519 compressed point has no recoverable x coordinate" }
        val xIsZero = x.all { it.toInt() == 0 }
        require(!xIsZero || !sign) { "Ed25519 compressed zero x coordinate has a noncanonical sign bit" }
        if (((x.last().toInt() and 1) == 1) != sign) {
            val alternate = subtractUnsigned(prime, x)
            require(((alternate.last().toInt() and 1) == 1) == sign) { "Ed25519 compressed point sign bit is invalid" }
        }
    }

    private fun squareRootExponent(prime: ByteArray): ByteArray {
        val value = prime.copyOf()
        var carry = 1
        for (index in value.indices.reversed()) {
            val sum = (value[index].toInt() and 0xff) + carry
            value[index] = sum.toByte()
            carry = sum ushr 8
        }
        repeat(2) {
            var previous = 0
            value.indices.forEach { index ->
                val current = value[index].toInt() and 0xff
                value[index] = ((previous shl 7) or (current ushr 1)).toByte()
                previous = current and 1
            }
        }
        return value
    }

    private fun powerMod(base: ByteArray, exponent: ByteArray, modulus: ByteArray): ByteArray {
        var result = ByteArray(modulus.size).also { it[it.lastIndex] = 1 }
        for (byte in exponent) {
            for (bit in 7 downTo 0) {
                result = multiplyMod(result, result, modulus)
                if (((byte.toInt() and 0xff) ushr bit) and 1 == 1) result = multiplyMod(result, base, modulus)
            }
        }
        return result
    }

    private fun multiplyMod(a: ByteArray, b: ByteArray, modulus: ByteArray): ByteArray {
        var result = ByteArray(modulus.size)
        var addend = a
        for (bit in 0 until b.size * 8) {
            val byte = b[b.lastIndex - bit / 8].toInt() and 0xff
            if (((byte ushr (bit % 8)) and 1) == 1) result = addMod(result, addend, modulus)
            addend = addMod(addend, addend, modulus)
        }
        return result
    }

    private fun addMod(a: ByteArray, b: ByteArray, modulus: ByteArray): ByteArray {
        val threshold = subtractUnsigned(modulus, b)
        return if (compareUnsigned(a, threshold) >= 0) subtractUnsigned(a, threshold) else addUnsigned(a, b)
    }

    private fun subtractMod(a: ByteArray, b: ByteArray, modulus: ByteArray): ByteArray =
        if (compareUnsigned(a, b) >= 0) subtractUnsigned(a, b) else subtractUnsigned(modulus, subtractUnsigned(b, a))

    private fun addUnsigned(a: ByteArray, b: ByteArray): ByteArray {
        val out = ByteArray(a.size)
        var carry = 0
        for (index in a.indices.reversed()) {
            val sum = (a[index].toInt() and 0xff) + (b[index].toInt() and 0xff) + carry
            out[index] = sum.toByte()
            carry = sum ushr 8
        }
        require(carry == 0) { "unexpected fixed-width integer overflow" }
        return out
    }

    private fun subtractUnsigned(a: ByteArray, b: ByteArray): ByteArray {
        val out = ByteArray(a.size)
        var borrow = 0
        for (index in a.indices.reversed()) {
            var difference = (a[index].toInt() and 0xff) - (b[index].toInt() and 0xff) - borrow
            borrow = if (difference < 0) 1 else 0
            if (difference < 0) difference += 256
            out[index] = difference.toByte()
        }
        require(borrow == 0) { "unsigned subtraction underflow" }
        return out
    }

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        for (index in a.indices) {
            val left = a[index].toInt() and 0xff
            val right = b[index].toInt() and 0xff
            if (left != right) return left.compareTo(right)
        }
        return 0
    }

    private fun hexBytes(value: String): ByteArray {
        require(value.isNotEmpty() && value.length % 2 == 0) { "hexadecimal field constant must contain complete bytes" }
        return value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }

    /** Multicodec-prefixed raw/compressed public-key bytes for [jwk]. */
    fun multicodecPublicKey(jwk: Jwk): IdkResult<ByteArray, IdkError> =
        when (jwk.kty) {
            JwaKeyType.OKP -> {
                val x = jwk.x ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "OKP JWK is missing the 'x' coordinate"))
                val code =
                    when (jwk.crv?.value) {
                        "Ed25519" -> CODE_ED25519
                        "X25519" -> CODE_X25519
                        else -> return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Unsupported OKP curve for multikey: ${jwk.crv?.value}"))
                    }
                Ok(Varint.encode(code) + x.decodeFromBase64Url())
            }

            JwaKeyType.EC -> {
                val x = jwk.x ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "EC JWK is missing the 'x' coordinate"))
                val y = jwk.y ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "EC JWK is missing the 'y' coordinate"))
                val code =
                    when (jwk.crv?.value) {
                        "secp256k1" -> CODE_SECP256K1
                        "P-256" -> CODE_P256
                        "P-384" -> CODE_P384
                        else -> return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Unsupported EC curve for multikey: ${jwk.crv?.value}"))
                    }
                Ok(Varint.encode(code) + compressEcPoint(x.decodeFromBase64Url(), y.decodeFromBase64Url()))
            }

            else -> {
                Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Unsupported JWK key type for multikey: ${jwk.kty}"))
            }
        }

    /** Compressed SEC1 point: `0x02` (even y) / `0x03` (odd y) prefix followed by the x coordinate. */
    private fun compressEcPoint(
        x: ByteArray,
        y: ByteArray,
    ): ByteArray {
        val prefix =
            if (y.isNotEmpty() && (y.last().toInt() and 1) == 0) {
                EC_POINT_EVEN_Y_PREFIX.toByte()
            } else {
                EC_POINT_ODD_Y_PREFIX.toByte()
            }
        return byteArrayOf(prefix) + x
    }

    private const val P256_P = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"
    private const val P256_B = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"
    private const val P384_P = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
    private const val P384_B = "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"
    private const val ED25519_P = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
    private const val ED25519_D = "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"
    private const val ED25519_P_MINUS_2 = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeb"
    private const val ED25519_SQRT_EXPONENT = "0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
    private const val ED25519_SQRT_MINUS_ONE = "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0"
}
