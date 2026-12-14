package com.sphereon.wallet.unit.attestation

import kotlinx.serialization.EncodeDefault
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.contentOrNull

/** Token Status List reference inside EUDI TS3 `key_storage_status.status`. */
@Serializable
data class Oid4vciStatusListReference(
    val idx: Int,
    val uri: String,
) {
    init {
        require(idx >= 0) { "key_storage_status.status.status_list.idx must be non-negative" }
        require(uri.isNotBlank()) { "key_storage_status.status.status_list.uri must be non-blank" }
    }
}

/** EUDI TS3 `key_storage_status.status` wrapper per OpenID4VCI 1.0 Appendix D.1. */
@Serializable
data class Oid4vciKeyStorageStatusReference(
    @SerialName("status_list") val statusList: Oid4vciStatusListReference,
)

/** EUDI TS3 v1.5 §2.3.2 `key_storage_status` claim. */
@Serializable
data class Oid4vciKeyStorageStatus(
    val status: Oid4vciKeyStorageStatusReference,
    val exp: Long,
) {
    init {
        require(exp > 0) { "key_storage_status.exp must be positive" }
    }
}

/** OpenID4VCI 1.0 Appendix D.1 & EUDI TS3 Wallet Unit Attestation key attestation claims. */
@Serializable
data class Oid4vciKeyAttestationClaims(
    val iss: String,
    val iat: Long,
    val exp: Long,
    val nonce: String,
    @SerialName("attested_keys") val attestedKeys: List<JsonObject>,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("key_storage") val keyStorage: List<String>? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("user_authentication") val userAuthentication: List<String>? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    val certification: String? = null,
    @EncodeDefault(EncodeDefault.Mode.NEVER)
    @SerialName("key_storage_status") val keyStorageStatus: Oid4vciKeyStorageStatus? = null,
) {
    init {
        require(iss.isNotBlank() && nonce.isNotBlank() && exp > iat)
        require(attestedKeys.isNotEmpty())
        require(attestedKeys.all { key ->
            key["kty"]?.jsonPrimitive?.contentOrNull in setOf("EC", "RSA", "OKP") && key.keys.none { it in PRIVATE_JWK_MEMBERS }
        }) { "OID4VCI key attestation requires public asymmetric JWKs" }
        keyStorage?.let { values -> require(values.isNotEmpty() && values.all(String::isNotBlank)) { "key_storage values must be non-blank" } }
        userAuthentication?.let { values -> require(values.isNotEmpty() && values.all(String::isNotBlank)) { "user_authentication values must be non-blank" } }
        certification?.let { value -> require(value.isNotBlank()) { "certification must be non-blank" } }
        keyStorageStatus?.let { status -> require(status.exp >= exp) { "key_storage_status.exp must be >= exp" } }
    }

    companion object {
        private val PRIVATE_JWK_MEMBERS = setOf("d", "p", "q", "dp", "dq", "qi", "oth", "k")
    }
}
