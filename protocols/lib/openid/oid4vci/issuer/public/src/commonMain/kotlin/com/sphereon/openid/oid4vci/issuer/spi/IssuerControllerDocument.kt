/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vci.issuer.spi

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/** Public CID v1 document for an HTTPS OID4VCI credential issuer. */
@Serializable
data class IssuerControllerDocument(
    @SerialName("@context")
    val context: String = CID_V1_CONTEXT,
    val id: String,
    val verificationMethod: List<IssuerControllerVerificationMethod>,
    val assertionMethod: List<String>,
) {
    companion object {
        const val CID_V1_CONTEXT: String = "https://www.w3.org/ns/cid/v1"
    }
}

/** Public Multikey material embedded in [IssuerControllerDocument]. */
@Serializable
data class IssuerControllerVerificationMethod(
    val id: String,
    val type: String = "Multikey",
    val controller: String,
    val publicKeyMultibase: String,
)
