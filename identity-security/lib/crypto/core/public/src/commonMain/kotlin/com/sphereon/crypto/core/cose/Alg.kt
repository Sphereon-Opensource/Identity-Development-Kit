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

package com.sphereon.crypto.core.cose

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.agility.AlgorithmCatalog
import com.sphereon.crypto.core.agility.AlgorithmDescriptor
import com.sphereon.crypto.core.generic.DigestAlg
import com.sphereon.crypto.core.jose.AlgorithmType
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.experimental.ExperimentalObjCName
import kotlin.js.JsName
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/**
 * Enum class representing COSE algorithms.
 *
 * @property id The identifier for the algorithm.
 * @property value The integer value associated with the algorithm.
 * @property keyType The type of key used by the algorithm.
 * @property digestAlg The hash algorithm used by the algorithm, if applicable.
 * @property tagLength The tag length of the algorithm, if applicable.
 * @property curve The elliptic curve used by the algorithm, if applicable.
 * @property explanation A brief description of the algorithm.
 * @property type The type of algorithm, either for signature or encryption.
 */
@JsExportCompat
@Serializable(with = CoseAlgSerializer::class)
@OptIn(ExperimentalObjCName::class)
@ObjCName("CoseAlgorithm", exact = true)
enum class CoseAlgorithm(
    @JsName("id")
    val id: String,
    @JsName("value")
    val value: Int,
    @JsName("keyType")
    val keyType: CoseKeyTypeEnum?,
    @JsName("digestAlg")
    val digestAlg: DigestAlg?,
    @JsName("tagLength")
    val tagLength: Int?,
    @JsName("curve")
    val curve: CoseCurve?,
    @JsName("explanation")
    val explanation: String,
    @JsName("type")
    val type: AlgorithmType,
) {
    /**
     * Represents the ES256 algorithm configuration for COSE (CBOR Object Signing and Encryption).
     *
     * This algorithm uses ECDSA (Elliptic Curve Digital Signature Algorithm) and the P-256 curve with SHA-256 hash.
     * It is primarily used for creating and verifying digital signatures in a compact and efficient manner.
     *
     * @param name The name of the algorithm (ES256).
     * @param algId The COSE algorithm identifier specific to ES256 (-7).
     * @param keyType The type of key used (EC2 for Elliptic Curve keys).
     * @param hashAlg The hash algorithm used (SHA256).
     * @param param Not used in this configuration, hence null.
     * @param curve The elliptic curve used (P-256 curve).
     * @param explanation A brief description of the algorithm ("ECDSA w/ SHA-256").
     * @param algType The type of algorithm, which in this case is SIGNATURE.
     */
    ES256(
        "ES256",
        -7,
        CoseKeyTypeEnum.EC2,
        DigestAlg.SHA256,
        null,
        CoseCurve.P_256,
        "ECDSA w/ SHA-256",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * A class that represents the ES256K algorithm.
     *
     * This algorithm is defined to use the "ES256K" type identifier and
     * corresponds to the ECDSA using the secp256k1 curve with the SHA-256 hash algorithm.
     *
     * @property name Represents the name of the algorithm, which is "ES256K".
     * @property identifier Numerical identifier of the algorithm, which is -47.
     * @property keyType Type of the cryptographic key used in the algorithm, which is EC2.
     * @property hashAlgorithm The hash algorithm used, which is SHA-256.
     * @property additionalParameter Any additional parameter, remains null in this case.
     * @property curve Represents the elliptic curve used, which is secp256k1.
     * @property explanation Brief description of the algorithm, which is "ECDSA secp256k1 curve w/ SHA-256".
     * @property algorithmType Indicates the type of the algorithm, which in this case is a SIGNATURE type.
     */
    ES256K(
        "ES256K",
        -47,
        CoseKeyTypeEnum.EC2,
        DigestAlg.SHA256,
        null,
        CoseCurve.secp256k1,
        "ECDSA secp256k1 curve w/ SHA-256",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * This class represents the ES384 signature algorithm, incorporating elliptic curve
     * cryptography with a prime curve (P-384) and SHA-384 hash function.
     *
     * @property name The name of the algorithm ("ES384").
     * @property algorithmId The unique identifier for the algorithm (-35).
     * @property keyType The type of COSE key used (CoseKeyType.EC2).
     * @property hashAlgorithm The hash algorithm utilized (HashAlgorithm.SHA384).
     * @property additionalParams Any additional parameters associated with the algorithm (null here).
     * @property curve The elliptic curve used (CoseCurve.P_384).
     * @property explanation A textual description of the algorithm ("ECDSA w/ SHA-384").
     * @property algorithmType The type of the algorithm (AlgorithmType.SIGNATURE).
     */
    ES384(
        "ES384",
        -35,
        CoseKeyTypeEnum.EC2,
        DigestAlg.SHA384,
        null,
        CoseCurve.P_384,
        "ECDSA w/ SHA-384",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * ES512 is an implementation of the ECDSA signature algorithm using the SHA-512 hash algorithm.
     *
     * @param name The name of the algorithm, which is "ES512".
     * @param id The identifier associated with this algorithm, which is -36.
     * @param keyType The type of key used, in this case, CoseKeyType.EC2 (Elliptic Curve).
     * @param hashAlgorithm The hash algorithm used, which is SHA512.
     * @param curve The elliptic curve used, which is CoseCurve.P_521.
     * @param algorithmType The type of algorithm, which in this case is AlgorithmType.SIGNATURE.
     */
    ES512(
        "ES512",
        -36,
        CoseKeyTypeEnum.EC2,
        DigestAlg.SHA512,
        null,
        CoseCurve.P_521,
        "ECDSA w/ SHA-512",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * The EdDSA class represents the Edwards-curve Digital Signature Algorithm used in cryptographic operations.
     *
     * @param name The name of the algorithm.
     * @param algorithmId The unique identifier for the algorithm.
     * @param keyType The type of cryptographic key used for the algorithm (OKP for Octet Key Pair).
     * @param tag Optional tag associated with the algorithm.
     * @param parameters Optional parameters for the algorithm.
     * @param curve The cryptographic curve associated with the algorithm (e.g., P-521).
     * @param algorithmName The display name for the algorithm.
     * @param algorithmType The type of cryptographic operation performed by the algorithm (e.g., SIGNATURE).
     */
    EdDSA("EdDSA", value = -8, keyType = CoseKeyTypeEnum.OKP, digestAlg = null, tagLength = null, curve = CoseCurve.Ed25519, explanation = "EdDSA", type = AlgorithmType.SIGNATURE),

    /**
     * The RS256 class represents the RSASSA-PKCS1-v1_5 signature algorithm with SHA-256.
     *
     * @property algorithmName The name of the algorithm, which is "RS256".
     * @property algorithmId The COSE algorithm identifier for RS256, which is -257.
     * @property keyType The type of key used by the algorithm, which is RSA.
     * @property hashAlgorithm The hash algorithm used, which is SHA-256.
     * @property keySize The size of the key used in this algorithm in bits (256 bits).
     * @property curve Not applicable for RSA algorithms, hence null.
     * @property algorithmDescription A brief description of the algorithm.
     * @property algorithmType The type of algorithm, which is SIGNATURE.
     */
    RS256(
        "RS256",
        -257,
        CoseKeyTypeEnum.RSA,
        DigestAlg.SHA256,
        256,
        null,
        "RSASSA-PKCS1-v1_5 w/ SHA-256",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * The RS384 class represents the RSASSA-PKCS1-v1_5 signature algorithm with SHA-384.
     *
     * @property algorithmName The name of the algorithm, which is "RS384".
     * @property algorithmId The COSE algorithm identifier for RS384, which is -258.
     * @property keyType The type of key used by the algorithm, which is RSA.
     * @property hashAlgorithm The hash algorithm used, which is SHA-384.
     * @property keySize The size of the key used in this algorithm in bits (384 bits).
     * @property curve Not applicable for RSA algorithms, hence null.
     * @property algorithmDescription A brief description of the algorithm.
     * @property algorithmType The type of algorithm, which is SIGNATURE.
     */
    RS384(
        "RS384",
        -258,
        CoseKeyTypeEnum.RSA,
        DigestAlg.SHA384,
        384,
        null,
        "RSASSA-PKCS1-v1_5 w/ SHA-384",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * The RS512 class represents the RSASSA-PKCS1-v1_5 signature algorithm with SHA-512.
     *
     * @property algorithmName The name of the algorithm, which is "RS512".
     * @property algorithmId The COSE algorithm identifier for RS512, which is -259.
     * @property keyType The type of key used by the algorithm, which is RSA.
     * @property hashAlgorithm The hash algorithm used, which is SHA-512.
     * @property keySize The size of the key used in this algorithm in bits (512 bits).
     * @property curve Not applicable for RSA algorithms, hence null.
     * @property algorithmDescription A brief description of the algorithm.
     * @property algorithmType The type of algorithm, which is SIGNATURE.
     */
    RS512(
        "RS512",
        -259,
        CoseKeyTypeEnum.RSA,
        DigestAlg.SHA512,
        512,
        null,
        "RSASSA-PKCS1-v1_5 w/ SHA-512",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * The HS256_64 class represents an HMAC algorithm with SHA-256, truncated to 64 bits.
     *
     * @property id The algorithm identifier.
     * @property keyType The type of key used by the algorithm. In this case, it's null.
     * @property digestAlg The hash algorithm used, which is SHA-256.
     * @property tagLength The length of the tag, which is 64 bits for this algorithm.
     * @property curve The elliptic curve used, which is null for this algorithm.
     * @property explanation A brief description of the algorithm.
     * @property type The type of algorithm, which is a signature algorithm.
     */
    HS256_64(
        "HS256/64",
        4,
        null,
        DigestAlg.SHA256,
        64,
        null,
        "HMAC w/ SHA-256 truncated to 64 bits",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * A class representing the HS256 algorithm, which stands for HMAC with SHA-256.
     *
     * @property name The name of the algorithm ("HS256").
     * @property priority The priority level of the algorithm.
     * @property keyType The type of key used, in this case, symmetric.
     * @property hashAlgorithm The hashing algorithm used, which is SHA-256.
     * @property keySize The size of the key, in bits.
     * @property additionalInfo Any additional information about the algorithm, which is null.
     * @property explanation A brief description of the algorithm ("HMAC w/ SHA-256").
     * @property algorithmType The type of the algorithm, which is a signature algorithm.
     */
    HS256("HS256", value = 5, keyType = CoseKeyTypeEnum.Symmetric, digestAlg = DigestAlg.SHA256, tagLength = 256, curve = null, explanation = "HMAC w/ SHA-256", type = AlgorithmType.SIGNATURE),

    /**
     * The HS384 enumeration represents the HMAC with SHA-384 algorithm.Specifies the parameters used for the algorithm, including the name, key length, key type, hash algorithm
     * , bit length, and description. It is categorized under the `SIGNATURE` algorithm type.
     *
     * @property name The name of the algorithm, which is "HS384".
     * @property value A unique identifier for the algorithm, which is 6.
     * @property keyType The type of key associated with the algorithm, which is `CoseKeyType.Symmetric`.
     * @property hashAlgorithm The hash algorithm used, which is `HashAlgorithm.SHA384`.
     * @property bitLength The bit length used in the algorithm, which is 384.
     * @property parameterSpec The parameter specifications for the algorithm, which is null.
     * @property explanation A brief description of the algorithm, which is "HMAC w/ SHA-384".
     * @property algorithmType The category of the algorithm, which is `AlgorithmType.SIGNATURE`.
     */
    HS384("HS384", value = 6, keyType = CoseKeyTypeEnum.Symmetric, digestAlg = DigestAlg.SHA384, tagLength = 384, curve = null, explanation = "HMAC w/ SHA-384", type = AlgorithmType.SIGNATURE),

    /**
     * Represents the HS512 (HMAC using SHA-512) cryptographic algorithm.
     *
     * @property name The algorithm name.
     * @property id The identifier for the algorithm.
     * @property keyType The type of key used by the algorithm (symmetric in this case).
     * @property hashAlgorithm The hashing algorithm used in conjunction with HMAC.
     * @property keySize The size of the key used by the algorithm in bits.
     * @property parameter Additional parameters for the algorithm, if any.
     * @property explanation A textual description of the algorithm.
     * @property algorithmType The category of the algorithm (e.g., signature, encryption).
     */
    HS512("HS512", value = 7, keyType = CoseKeyTypeEnum.Symmetric, digestAlg = DigestAlg.SHA512, tagLength = 512, curve = null, explanation = "HMAC w/ SHA-512", type = AlgorithmType.SIGNATURE),

    /**
     * Represents the PS256 algorithm configuration for signing using RSASSA-PSS with SHA-256.
     *
     * @property algorithmName The name of the algorithm.
     * @property algorithmId The assigned ID for the algorithm.
     * @property keyType The type of key used by the algorithm.
     * @property hashAlgorithm The hashing algorithm associated with the signing process.
     * @property keySize The size of the key in bits.
     * @property enum The designated curve for ECC algorithms.
     * @property algorithmDescription A textual description of the algorithm.
     * @property algorithmType The general type of the algorithm: SIGNATURE, ENCRYPTION, etc.
     */
    PS256(
        "PS256",
        -37,
        CoseKeyTypeEnum.RSA,
        DigestAlg.SHA256,
        256,
        CoseCurve.P_256,
        "RSASSA-PSS w/ SHA-256",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * The `PS384` class represents an algorithm identifier for using the RSASSA-PSS signature scheme
     * with the SHA-384 hash function.
     *
     * @property algorithmName The name of the algorithm, which is "PS384".
     * @property algorithmId Numerical identifier for the algorithm.
     * @property keyType The key type used with this algorithm, in this case, RSA.
     * @property hashAlgorithm The hash function used, specifically SHA-384.
     * @property keyLength The key length used with the algorithm, which is 384 bits.
     * @property curve The cryptographic curve associated with this algorithm, in this case, P-384.
     * @property explanation A textual description of the algorithm stating "RSASSA-PSS w/ SHA-384".
     * @property algorithmType The type of algorithm, categorized under AlgorithmType.SIGNATURE.
     */
    PS384(
        "PS384",
        -38,
        CoseKeyTypeEnum.RSA,
        DigestAlg.SHA384,
        384,
        CoseCurve.P_384,
        "RSASSA-PSS w/ SHA-384",
        AlgorithmType.SIGNATURE,
    ),

    /**
     * Class representing the PS512 cryptographic algorithm.
     *
     * The PS512 algorithm is an instance of the RSASSA-PSS (RSA Signature Scheme with Appendix - Probabilistic Signature Scheme)
     * using the SHA-512 hash algorithm. It is used for generating and verifying digital signatures.
     *
     * @property name The name of the algorithm.
     * @property identifier A unique identifier for this algorithm.
     * @property keyType The key type associated with this algorithm, which is of type RSA.
     * @property hashAlgorithm The hash algorithm used, which is SHA-512.
     * @property keySize The size of the key used in this algorithm in bits (512 bits).
     * @property curve The cryptographic curve used with this algorithm.
     * @property explanation A human-readable description of the algorithm.
     * @property algorithmType The type of this algorithm, which is used for signature creation and verification.
     *
     * @param name The name of the algorithm.
     * @param identifier A unique identifier for this algorithm.
     * @param keyType The key type associated with this algorithm.
     * @param hashAlgorithm The hash algorithm used in the signature creation and verification.
     * @param keySize The size of the key in bits.
     * @param curve The elliptic curve used with this algorithm.
     * @param explanation A description of the algorithm.
     * @param algorithmType The category or type of the algorithm.
     */
    PS512(
        "PS512",
        -39,
        CoseKeyTypeEnum.RSA,
        DigestAlg.SHA512,
        512,
        CoseCurve.P_521,
        "RSASSA-PSS w/ SHA-512",
        AlgorithmType.SIGNATURE,
    ),

    // Encryption

    /**
     * Represents the AES-GCM encryption algorithm with a 128-bit key.
     *
     * @property name The name of the algorithm.
     * @property id The unique identifier for the algorithm.
     * @property keyType The type of key used by this algorithm. In this case, it is symmetric.
     * @property digestAlg The hash algorithm associated with this encryption algorithm, if any.
     * @property tagLength The length of the authentication tag.
     * @property curve The elliptic curve associated with this algorithm, if any.
     * @property explanation The description of the algorithm.
     * @property type The type of algorithm, which is encryption in this case.
     */
    A128GCM(
        "A128GCM",
        1,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        128,
        curve = null,
        "AES-GCM mode w/ 128-bit key, 128-bit tag",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the encryption algorithm AES-GCM mode with a 192-bit key and 128-bit tag length in the COSE (CBOR Object Signing and Encryption) specification.
     *
     * @property id The algorithm identifier.
     * @property value A numerical representation associated with the algorithm.
     * @property keyType The type of key associated with this algorithm, in this case, Symmetric.
     * @property digestAlg The hash algorithm used, which is null for this algorithm.
     * @property tagLength The length of the tag in bits, here it is 192 bits.
     * @property curve The elliptic curve used, which is null for this algorithm.
     * @property explanation A brief textual description of the algorithm, namely "AES-GCM mode w/ 192-bit key, 128-bit tag".
     * @property type The type of algorithm, in this case, it is an encryption algorithm.
     */
    A192GCM(
        "A192GCM",
        2,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        192,
        curve = null,
        "AES-GCM mode w/ 192-bit key, 128-bit tag",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the AES-GCM encryption algorithm with a 256-bit key and a 128-bit tag.
     *
     * @property id The unique identifier of the algorithm.
     * @property value An integer constant representing the algorithm.
     * @property keyType The type of keys used with the algorithm, in this case, symmetric keys.
     * @property digestAlg The hash algorithm associated with this encryption algorithm. This is `null` for this algorithm.
     * @property tagLength The length of the authentication tag, which is 128 bits.
     * @property curve The elliptic curve associated with the algorithm. This is `null` for this algorithm.
     * @property explanation A textual description of the algorithm.
     * @property type The type of the algorithm, which is encryption.
     */
    A256GCM(
        "A256GCM",
        3,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        256,
        curve = null,
        "AES-GCM mode w/ 256-bit key, 128-bit tag",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the AES Key Wrap with a 128-bit key.
     *
     * @property id The algorithm identifier.
     * @property value The algorithm value.
     * @property keyType The key type used by this algorithm.
     * @property digestAlg The hash algorithm, if applicable.
     * @property tagLength The length of the tag, if applicable.
     * @property curve The elliptic curve used, if applicable.
     * @property explanation A description of the algorithm.
     * @property type The type of algorithm, e.g., encryption, signature.
     */
    A128KW(
        "A128KW",
        -3,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        128,
        curve = null,
        "AES Key Wrap w/ 128-bit key",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the AES Key Wrap algorithm using a 192-bit key.
     *
     * @param id The identifier for the algorithm.
     * @param value The integer value associated with the algorithm.
     * @param keyType The type of key used by the algorithm, in this case, symmetric.
     * @param digestAlg The hash algorithm associated with the algorithm, if any.
     * @param tagLength The length of the tag, if applicable.
     * @param curve The elliptic curve used by the algorithm, if applicable.
     * @param explanation A textual description of the algorithm.
     * @param type The category or family to which the algorithm belongs, in this case, encryption.
     */
    A192KW(
        "A192KW",
        -4,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        192,
        curve = null,
        "AES Key Wrap w/ 192-bit key",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the 256-bit AES Key Wrap (A256KW) encryption algorithm.
     *
     * @property id The name identifier of the algorithm.
     * @property value An integer representation of the algorithm.
     * @property keyType The COSE key type associated with the algorithm.
     * @property digestAlg The hash algorithm used, if any (null in this case).
     * @property tagLength The length of the tag, unused for this algorithm.
     * @property curve The elliptic curve used, if any (null in this case).
     * @property explanation A brief description of the algorithm.
     * @property type The type of the algorithm, set to `AlgorithmType.ENCRYPTION`.
     */
    A256KW(
        "A256KW",
        -5,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        256,
        curve = null,
        "AES Key Wrap w/ 256-bit key",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the ChaCha20/Poly1305 encryption algorithm with a 256-bit key and a 128-bit tag.
     *
     * @property id The algorithm identifier string.
     * @property value The fixed length of the IV in bytes (24 bytes).
     * @property keyType The key type associated with this algorithm, which is Symmetric in this case.
     * @property digestAlg The hash algorithm used (if any), which is null for this algorithm.
     * @property tagLength The length of the authentication tag in bits (128 bits).
     * @property curve The elliptic curve used (if any), which is null for this algorithm.
     * @property explanation A brief description of the algorithm.
     * @property type Specifies that this algorithm is used for encryption.
     */
    CHACHA20_POLY1305(
        "ChaCha20/Poly1305",
        24,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        128,
        curve = null,
        "ChaCha20/Poly1305 w/ 256-bit key, 128-bit tag",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the DIRECT CoseAlgorithm which specifies direct use of Content Encryption Key (CEK).
     *
     * @property id The unique identifier for the algorithm "direct".
     * @property value The integer value representing the algorithm, -6 for DIRECT.
     * @property keyType The type of key that is appropriate for this algorithm, Symmetric in this case.
     * @property digestAlg The hash algorithm associated with this encryption, null as not applicable.
     * @property tagLength The tag length for the algorithm, null as not applicable.
     * @property curve The elliptic curve parameter, null as not applicable.
     * @property explanation A brief description of the algorithm.
     * @property type The type of the algorithm, ENCRYPTION in this case.
     */
    DIRECT(
        "direct",
        -6,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = null,
        tagLength = null,
        curve = null,
        "Direct use of CEK",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * HMAC256_64 is a COSE (CBOR Object Signing and Encryption) algorithm
     * defined for Hash-based Message Authentication Code (HMAC) using the
     * SHA-256 hash function, truncated to 64 bits. This algorithm is used
     * for encryption purposes and employs symmetric keys.
     *
     * @property id An identifier for the algorithm, where the value is set to "HMAC 256/64".
     * @property value A fixed integer value representing the algorithm within COSE specifications.
     * @property keyType Specifies the type of key used by the algorithm. For HMAC256_64, it is CoseKeyType.Symmetric.
     * @property digestAlg Indicates the hash function used, which is SHA-256 for this algorithm.
     * @property tagLength Specifies the tag length of the HMAC output, truncated to 64 bits.
     * @property curve Not applicable for this algorithm and thus set to null.
     * @property explanation A textual description of the algorithm: "HMAC w/ SHA-256 truncated to 64 bits".
     * @property type Defines the type of the algorithm, which is set to AlgorithmType.ENCRYPTION for HMAC256_64.
     */
    HMAC256_64(
        "HMAC 256/64",
        4,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = DigestAlg.SHA256,
        tagLength = 64,
        curve = null,
        "HMAC w/ SHA-256 truncated to 64 bits",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * This class represents the HMAC256_256 algorithm, a cryptographic hash
     * function that uses SHA-256 for HMAC (Hash-based Message Authentication Code).
     * It produces a hash length of 256 bits.
     *
     * @param name The name of the algorithm.
     * @param keyLength The length of the key.
     * @param keyType The type of the key, defined by CoseKeyType, set to Symmetric.
     * @param digestAlg The hash algorithm used, in this case SHA-256.
     * @param tagLength The length of the tag, set to 256 bits.
     * @param curve The curve used, set to null as it is not applicable.
     * @param explanation A description of the algorithm.
     * @param algorithmType The type of algorithm, set to ENCRYPTION.
     */
    HMAC256_256(
        "HMAC 256/256",
        5,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = DigestAlg.SHA256,
        tagLength = 256,
        curve = null,
        "HMAC w/ SHA-256",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents an HMAC algorithm with the SHA-384 hash function and a tag length of 384 bits.
     *
     * @property id Descriptive identifier for the algorithm.
     * @property value Parameter indicating the value associated with the algorithm.
     * @property keyType Specifies the type of key used with this algorithm. In this case, it is a symmetric key.
     * @property digestAlg The hash algorithm used, which is SHA-384.
     * @property tagLength Specifies the length of the authentication tag which is 384 bits.
     * @property curve The elliptic curve information, which is not applicable for this algorithm and thus set to null.
     * @property explanation A brief description of the algorithm, stating it as HMAC with SHA-384.
     * @property type The algorithm type which is defined as an encryption algorithm.
     */
    HMAC384_384(
        "HMAC 384/384",
        6,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = DigestAlg.SHA384,
        tagLength = 384,
        curve = null,
        "HMAC w/ SHA-384",
        AlgorithmType.ENCRYPTION,
    ),

    /**
     * Represents the HMAC 512/512 algorithm, which uses the SHA-512 hash function.
     *
     * @property algorithmName The name of the algorithm ("HMAC 512/512").
     * @property id The identifier for the algorithm (7).
     * @property keyType The type of key used (Symmetric).
     * @property digestAlg The hash algorithm used (SHA512).
     * @property tagLength The length of the tag produced (512 bits).
     * @property curve The elliptic curve used, if any (null for symmetric algorithms).
     * @property explanation A brief description of the algorithm ("HMAC w/ SHA-512").
     * @property type The type of algorithm (ENCRYPTION).
     */
    HMAC512_512(
        "HMAC 512/512",
        7,
        CoseKeyTypeEnum.Symmetric,
        digestAlg = DigestAlg.SHA512,
        tagLength = 512,
        curve = null,
        "HMAC w/ SHA-512",
        AlgorithmType.ENCRYPTION,
    ),

    /** ML-DSA-44 (FIPS 204, IANA registered COSE algorithm -48 by RFC 9964). */
    ML_DSA_44(
        "ML-DSA-44",
        -48,
        CoseKeyTypeEnum.AKP,
        digestAlg = null,
        tagLength = null,
        curve = null,
        "ML-DSA-44 post-quantum digital signature (RFC 9964)",
        AlgorithmType.SIGNATURE,
    ),

    /** ML-DSA-65 (FIPS 204, IANA registered COSE algorithm -49 by RFC 9964). */
    ML_DSA_65(
        "ML-DSA-65",
        -49,
        CoseKeyTypeEnum.AKP,
        digestAlg = null,
        tagLength = null,
        curve = null,
        "ML-DSA-65 post-quantum digital signature (RFC 9964)",
        AlgorithmType.SIGNATURE,
    ),

    /** ML-DSA-87 (FIPS 204, IANA registered COSE algorithm -50 by RFC 9964). */
    ML_DSA_87(
        "ML-DSA-87",
        -50,
        CoseKeyTypeEnum.AKP,
        digestAlg = null,
        tagLength = null,
        curve = null,
        "ML-DSA-87 post-quantum digital signature (RFC 9964)",
        AlgorithmType.SIGNATURE,
    ),
    ;

    /**
     * Utility methods for handling COSE algorithms.
     */
    override fun toString(): String = "CoseAlgorithm(id='$id', value=$value, keyType=$keyType, hash=$digestAlg, tagLength=$tagLength, curve=$curve, description='$explanation', type=$type)"

    /** Primary descriptor in [AlgorithmCatalog] for this COSE algorithm identifier. */
    val descriptor: AlgorithmDescriptor?
        get() = AlgorithmCatalog.forCoseAlgorithm(this)

    /** All descriptors in [AlgorithmCatalog] matching this COSE algorithm integer value. */
    val descriptors: List<AlgorithmDescriptor>
        get() = AlgorithmCatalog.byCoseIdentifier(value)

    companion object {
        /**
         * Retrieves a `CoseAlgorithm` entry based on the provided integer value and optional algorithm type.
         *
         * @param value The integer value representing the algorithm.
         * @param type The optional `AlgorithmType` to filter the algorithm search; if not provided, any type will be matched.
         * @return The corresponding `CoseAlgorithm` entry if found, otherwise `null`.
         */
        @JsName("fromValue")
        @JvmStatic
        fun fromValue(
            value: Int?,
            type: AlgorithmType? = null,
        ): CoseAlgorithm? = entries.find { entry -> entry.value == value && (type === null || type === entry.type) }

        /**
         * Finds a `CoseAlgorithm` based on the provided name.
         *
         * @param name The name or id of the desired `CoseAlgorithm`.
         * @return The matching `CoseAlgorithm`.
         * @throws IllegalArgumentException If no matching `CoseAlgorithm` is found.
         */
        @JsName("fromName")
        @JvmStatic
        fun fromName(name: String): CoseAlgorithm = entries.find { it.id == name || it.name == name } ?: throw IllegalArgumentException("Unknown cose algorithm: $name")

        /**
         * Returns a list of `CoseAlgorithm` entries filtered by the specified `AlgorithmType`.
         *
         * @param type The optional `AlgorithmType` to filter the `CoseAlgorithm` entries. If `null`, all entries are returned.
         * @return An array of `CoseAlgorithm` entries that match the specified `AlgorithmType`.
         */
        @JsName("asList")
        @JvmStatic
        fun asList(type: AlgorithmType? = null): Array<CoseAlgorithm> = entries.filter { entry -> type === null || entry.keyType == type }.toTypedArray()
    }
}

/**
 * An internal object that provides serialization and deserialization for the `CoseAlgorithm` enum class.
 */
internal object CoseAlgSerializer : KSerializer<CoseAlgorithm> {
    /**
     * The serialized descriptor for the `CoseAlgorithm` enum, represented as an integer.
     * This descriptor is utilized by Kotlin serialization to convert between the enum type and its
     * corresponding integer value during the serialization and deserialization process.
     */
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("CoseAlgorithm", PrimitiveKind.INT)

    /**
     * Serializes a `CoseAlgorithm` object into its integer value using the provided encoder.
     *
     * @param encoder Encoder to which the CoseAlgorithm value will be serialized
     * @param value The CoseAlgorithm instance to be serialized
     */
    override fun serialize(
        encoder: Encoder,
        value: CoseAlgorithm,
    ) {
        encoder.encodeInt(value.value)
    }

    /**
     * Deserializes the given decoder to a CoseAlgorithm object.
     *
     * @param decoder the decoder from which to deserialize the CoseAlgorithm.
     * @return the deserialized CoseAlgorithm instance.
     * @throws IllegalArgumentException if the decoded value does not correspond to a valid CoseAlgorithm.
     */
    override fun deserialize(decoder: Decoder): CoseAlgorithm {
        val value = decoder.decodeInt()
        return CoseAlgorithm.fromValue(value) ?: throw IllegalArgumentException("Invalid cose algorithm")
    }
}
