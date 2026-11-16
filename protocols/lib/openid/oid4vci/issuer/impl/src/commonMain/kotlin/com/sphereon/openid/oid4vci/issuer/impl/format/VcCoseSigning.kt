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

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.cbor.encodeToCborByteArray
import com.sphereon.cbor.toCborByteString
import com.sphereon.cbor.toCborString
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.cose.CoseHeaderCbor
import com.sphereon.crypto.core.cose.CoseKeyType
import com.sphereon.crypto.core.cose.CoseSign1Input
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCoseSigningRequest
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Signs [request] as a COSE_Sign1 under [issuerKey]; returns the COSE_Sign1 bytes. Called only by the
 * credential signer, inside the signing session that read [issuerKey] and resolved [keyIdentifier].
 *
 * [keyIdentifier] is the JOSE-shaped key identifier the issuer would put in a JWT header for the same
 * key and mode: `kid` becomes the protected COSE `kid` (UTF-8 bytes of the identifier) and `x5c` the
 * protected `x5chain`. An embedded `jwk` has no COSE counterpart and is refused. The managed key signs
 * through a keyless alias selector, as mdoc issuer signing does, and the unprotected header is left
 * empty so no key material travels outside the signature.
 */
internal suspend fun signVcCose(
    request: IssuerCoseSigningRequest,
    issuerKey: ManagedKeyInfoType<*>,
    keyIdentifier: JsonObject?,
    coseCryptoService: CoseCryptoService,
    codec: CoseSign1CborCodec,
): IdkResult<ByteArray, IdkError> {
    if (keyIdentifier?.containsKey("jwk") == true) {
        return Err(
            IdkError.fromString(
                code = "unsupported_signing_mode",
                message = "vc+cose cannot carry an embedded issuer JWK; sign with a DID, X.509 or JWK thumbprint key reference",
            ),
        )
    }
    val kid = (keyIdentifier?.get("kid") as? JsonPrimitive)?.takeIf { it.isString }?.content
    val x5c =
        (keyIdentifier?.get("x5c") as? JsonArray)
            ?.map { (it as? JsonPrimitive)?.takeIf { value -> value.isString }?.content ?: return unavailable() }
    if (kid != null && x5c != null) return unavailable()
    val signatureAlgorithm = issuerKey.signatureAlgorithm ?: request.configuredSignatureAlgorithm ?: SignatureAlgorithm.ECDSA_SHA256
    val coseAlgorithm =
        signatureAlgorithm.cose
            ?: return Err(IdkError.fromString(code = "unsupported_signing_algorithm", message = "The issuer signing algorithm has no COSE identifier"))
    val protectedHeader =
        CoseHeaderCbor(
            alg = coseAlgorithm,
            contentType = request.contentType.toCborString(),
            kid = kid?.toCborByteString(Encoding.UTF8),
            x5chain = x5c?.toTypedArray()?.encodeToCborByteArray(Encoding.BASE64),
            typ = request.typ.toCborString(),
        )
    val input =
        CoseSign1Input
            .Builder()
            .withPayload(request.payload.toString().encodeToByteArray())
            .withEncodePayloadAsDataItem(false)
            .withProtectedHeader(protectedHeader)
            .withUnprotectedHeader(null)
            .build()
    // The KMS record carries only public material; an alias selector without a key makes the
    // provider sign with the managed private key instead of treating the public key as authoritative.
    val signingKeyInfo =
        KeyInfo<CoseKeyType>(
            kid = kid,
            key = null,
            opts = issuerKey.opts,
            keyVisibility = KeyVisibility.PRIVATE,
            signatureAlgorithm = signatureAlgorithm,
            x5c = null,
            alias = issuerKey.alias,
            providerId = issuerKey.providerId,
            keyType = issuerKey.keyType,
            keyEncoding = issuerKey.keyEncoding,
            noCache = issuerKey.noCache,
        )
    if (issuerKey.alias.isNullOrBlank()) return unavailable()
    val signed =
        try {
            coseCryptoService.sign1<Any>(input = input, keyInfo = signingKeyInfo, requireX5Chain = false).coseSign1
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            return Err(IdkError.fromString(code = "credential_signing_failed", message = "Failed to sign vc+cose credential: ${expected.message}"))
        }
    if (signed.protectedHeader != protectedHeader.copy(alg = signed.protectedHeader.alg) || signed.protectedHeader.alg != coseAlgorithm) {
        return Err(IdkError.fromString(code = "credential_signing_failed", message = "vc+cose signer changed the protected header"))
    }
    // The signing service may copy the key's certificate chain into the unprotected header. It is not
    // covered by the signature, so it is dropped: the protected header alone identifies the key.
    return codec.encode(signed.copy(unprotectedHeader = CoseHeaderCbor()))
        .let { encoded -> if (encoded.isOk) Ok(encoded.value) else Err(encoded.error) }
}

private fun unavailable(): IdkResult<Nothing, IdkError> =
    Err(IdkError.fromString(code = "signing_key_unavailable", message = CREDENTIAL_SIGNING_KEY_UNAVAILABLE))
