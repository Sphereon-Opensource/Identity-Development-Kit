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
import com.sphereon.core.api.Encoding
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.DateTimeUtils
import com.sphereon.crypto.core.ManagedKeyInfo
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.cose.CoseHeaderCbor
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.mdoc.MdocSignService
import com.sphereon.mdoc.data.device.DataElementIdentifier
import com.sphereon.mdoc.data.device.DocType
import com.sphereon.mdoc.data.device.IssuerSigned
import com.sphereon.mdoc.data.device.IssuerSignedItem
import com.sphereon.mdoc.data.device.NameSpace
import com.sphereon.mdoc.data.mso.DigestID
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerMdocSigningRequest
import kotlinx.coroutines.CancellationException

/**
 * Builds the ISO 18013-5 MSO for [request] around [issuerKeyInfo] and signs it with
 * [mdocSignService]; returns the CBOR-encoded IssuerSigned. Called only by the credential signer,
 * inside the signing session that read [issuerKeyInfo].
 */
@Suppress("UNCHECKED_CAST")
internal suspend fun buildAndSignIssuerSigned(
    request: IssuerMdocSigningRequest,
    issuerKeyInfo: ManagedKeyInfoType<*>,
    mdocSignService: MdocSignService,
): IdkResult<ByteArray, IdkError> {
    val kmsX5c = issuerKeyInfo.x5c ?: (issuerKeyInfo.key as? Jwk)?.x5c
    val configuredX5c = request.key.configuredX5c
    val x5cChain =
        when {
            !kmsX5c.isNullOrEmpty() -> normalizeX5c(kmsX5c).getOrElse { return Err(it) }
            configuredX5c != null -> normalizeX5c(configuredX5c).getOrElse { return Err(it) }
            else -> null
        }
            ?: return Err(
                IdkError.fromString(
                    code = "signing_certificate_chain_unavailable",
                    message = "mso_mdoc signing requires an X.509 certificate chain",
                ),
            )
    val signingKeyInfo =
        ManagedKeyInfo(
            alias = issuerKeyInfo.alias,
            providerId = issuerKeyInfo.providerId,
            resolvedKeyInfo =
                ResolvedKeyInfo(
                    key = issuerKeyInfo.key,
                    kid = null,
                    opts = issuerKeyInfo.opts,
                    keyVisibility = issuerKeyInfo.keyVisibility,
                    signatureAlgorithm = issuerKeyInfo.signatureAlgorithm,
                    alias = issuerKeyInfo.alias,
                    x5c = x5cChain,
                    providerId = issuerKeyInfo.providerId,
                    keyType = issuerKeyInfo.keyType,
                    keyEncoding = issuerKeyInfo.keyEncoding,
                    noCache = issuerKeyInfo.noCache,
                ),
        )

    // A claimless mdoc is never a valid fallback. All issuer-signed items must come from the
    // resolved design/pipeline attributes for this request.
    val effectiveAttributes = MsoMdocFormatHandler.requireMdocAttributes(request.attributes).getOrElse { return Err(it) }
    val namespacedAttributes = MsoMdocFormatHandler.groupAttributesByNamespace(effectiveAttributes, request.doctype)

    // ISO 18013-5 §9.1.2.4 MSO validity timestamps. Apply clock-skew tolerance and
    // round to the hour so a batch does not carry a precise shared issuance instant.
    // The whole-day validity duration keeps `validUntil` on the same coarse boundary.
    val validityWindow =
        calculateMdocCertificateValidityWindow(
            encodedCertificate = x5cChain.first(),
            nowEpochSeconds = kotlin.time.Clock.System.now().epochSeconds,
            issuanceClockSkewInSeconds = request.issuanceClockSkewInSeconds,
            expirationInDays = request.expirationInDays,
        ).getOrElse { return Err(it) }

    val signed = DateTimeUtils.DEFAULTS.dateTimeLocal(epochSeconds = validityWindow.signedEpochSeconds.toInt())
    val validFrom = DateTimeUtils.DEFAULTS.dateTimeLocal(epochSeconds = validityWindow.validFromEpochSeconds.toInt())
    val validUntil = DateTimeUtils.DEFAULTS.dateTimeLocal(epochSeconds = validityWindow.validUntilEpochSeconds.toInt())

    val builder =
        IssuerSigned
            .MsoBuilder(issuerSignedItemCborCodec = request.issuerSignedItemCborCodec)
            .withDocType(DocType(request.doctype))
            .withSigningKeyInfo(signingKeyInfo)
            .withSigned(signed)
            .withValidFrom(validFrom)
            .withValidUntil(validUntil)
            .withStatus(request.status)

    // Device key from holder's proof of possession (required by ISO 18013-5)
    val holderJwk =
        request.holderBindingKey?.let { key ->
            try {
                val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
                json.decodeFromJsonElement(Jwk.serializer(), key)
            } catch (_: Exception) {
                null
            }
        }
    if (holderJwk != null) {
        builder.withDeviceKeyInfo(ResolvedKeyInfo(key = holderJwk, kid = holderJwk.kid))
    }

    var digestCounter = 0u
    for ((namespace, elements) in namespacedAttributes) {
        val items =
            elements.map { (elementName, value) ->
                val nativeValue =
                    MsoMdocFormatHandler.jsonElementToMdocValue(elementName, value).getOrElse { return Err(it) }
                IssuerSignedItem.create(
                    digestID = DigestID(digestCounter++),
                    elementIdentifier = DataElementIdentifier(elementName),
                    elementValue = nativeValue,
                ) as IssuerSignedItem<Any>
            }
        builder.addNameSpace(NameSpace(namespace), *items.toTypedArray())
    }

    // ISO 18013-5 requires x5chain in the COSE unprotected header.
    // The certificate chain is on the ManagedKeyInfo but the signing service
    // reads it from the inner key type which may not carry it. Pass it explicitly.
    val unprotectedHeader =
        CoseHeaderCbor().also { header ->
            header.x5chain = x5cChain.encodeToCborByteArray(Encoding.BASE64)
        }

    // Resolve the signing algorithm: prefer key's algorithm, then credential config, then default ES256 for EC keys
    val sigAlg =
        issuerKeyInfo.signatureAlgorithm
            ?: request.configuredSignatureAlgorithm
            ?: SignatureAlgorithm.ECDSA_SHA256

    val document =
        try {
            builder.buildAndSignMdoc(
                mdocSignService = mdocSignService,
                signatureAlgorithm = sigAlg,
                requireDeviceX5Chain = false,
                unprotectedHeader = unprotectedHeader,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (expected: Exception) {
            return Err(IdkError.fromString(message = "Failed to build and sign mdoc: ${expected.message}"))
        }

    // OID4VCI mso_mdoc: credential is CBOR-encoded IssuerSigned (not full Document)
    val issuerSignedBytes =
        request.issuerSignedCborCodec.encode(document.issuerSigned).getOrElse {
            return Err(IdkError.fromString(message = "Failed to CBOR-encode IssuerSigned: ${it.message.defaultMessage}"))
        }
    return Ok(issuerSignedBytes)
}
