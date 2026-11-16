/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.wallet.credential

import kotlin.time.Instant

/**
 * What a seal check established about one sealed credential file.
 *
 * [signatureValid] is true when the signature verifies over the exact payload with the signing
 * certificate the seal carries. [valid] is true when, in addition, every protected seal header is
 * acceptable. [errors] explains a failed check. [signingTime] is the signing time the seal claims.
 */
data class CredentialSealSignatureCheck(
    val signatureValid: Boolean,
    val valid: Boolean,
    val errors: List<String> = emptyList(),
    val signingTime: Instant? = null,
)

/**
 * Checks the JAdES seal (ETSI TS 119 182-1) over a sealed credential file, such as a Europass
 * European Digital Credential.
 *
 * Verifying the seal signature is a key-manager operation. Holder-facing wallet code never calls
 * the key manager itself, so the implementation sits on the secure-component side of the wallet
 * (wallet -> WSCA -> WSCD -> KMS) and file importers depend only on this contract.
 *
 * The check covers the signature with the signing certificate in the seal's `x5c` header and the
 * protected seal headers. It does not validate the certificate chain: whether the chain is trusted
 * is decided separately, through the wallet's trust domains.
 */
interface CredentialSealVerifier {
    suspend fun verifyJadesSeal(sealedFile: ByteArray): CredentialSealSignatureCheck
}
