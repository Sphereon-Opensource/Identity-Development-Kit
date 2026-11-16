package com.sphereon.openid.oid4vp.verifier.spi

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.StringResult
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.oauth2.client.command.CreateSignedJarArgs

/** Server composition seam, never a command or caller-selectable key provider. */
interface VerifierRequestObjectCrypto {
    suspend fun material(tenantId: String, verifierInstanceId: String, expectedKeyAlias: String): IdkResult<VerifierRequestObjectKeyMaterial, IdkError>
    suspend fun sign(tenantId: String, verifierInstanceId: String, expectedKeyAlias: String, args: CreateSignedJarArgs): IdkResult<StringResult, IdkError>
}

/** Contains only public material and an opaque canonical signing reference, never a private key. */
data class VerifierRequestObjectKeyMaterial(val publicJwk: Jwk, val signingKey: KeyInfoType<*>)
