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

package com.sphereon.openid.oid4vci.issuer.impl.proof

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.resolution.IIdentifierMethod
import com.sphereon.crypto.resolution.extern.DIDDocument
import com.sphereon.crypto.resolution.extern.DIDResolutionResult
import com.sphereon.crypto.resolution.extern.ExternalIdentifierDidOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierOptsOrResult
import com.sphereon.crypto.resolution.extern.ExternalIdentifierResult
import com.sphereon.crypto.resolution.extern.MultiExternalIdentifierService
import com.sphereon.crypto.resolution.extern.VerificationMethod

/** A DID resolver backed by fixed documents; an unknown DID URL does not resolve. */
internal class StubDidResolver(
    private val results: Map<String, ExternalIdentifierResult.Did>,
) : MultiExternalIdentifierService {
    override val supportedIdentifierMethods: List<IIdentifierMethod> = emptyList()

    override suspend fun isSupportedIdentifier(identifier: Any): Boolean = true

    override suspend fun isSupportedIdentifierMethod(identifierMethod: IIdentifierMethod): Boolean = true

    override suspend fun isSupportedOpts(opts: ExternalIdentifierOptsOrResult): Boolean = true

    override suspend fun asSupportedOpts(opts: ExternalIdentifierOptsOrResult): IdkResult<ExternalIdentifierOpts, IdkErrorType> =
        Err(IdkError.fromString(code = "unused_test_operation", message = "not used"))

    override suspend fun resolve(opts: ExternalIdentifierOptsOrResult): IdkResult<ExternalIdentifierResult, IdkErrorType> {
        val identifier = (opts as? ExternalIdentifierDidOpts)?.identifier
        val result = results[identifier]
        return if (result != null) Ok(result) else Err(IdkError.fromString(code = "did_not_found", message = "DID does not resolve: $identifier"))
    }
}

/**
 * The resolution result of a DID URL whose single verification method carries [jwk]; the method is
 * listed in the relationships given.
 */
internal fun didResolution(
    kid: String,
    jwk: Jwk,
    authentication: Boolean,
    assertionMethod: Boolean,
): ExternalIdentifierResult.Did {
    val did = kid.substringBefore('#')
    return ExternalIdentifierResult.Did(
        identifierOpts = ExternalIdentifierDidOpts(kid),
        jwks = arrayOf(ResolvedKeyInfo(kid = kid, key = jwk)),
        keyInfo = ResolvedKeyInfo(kid = kid, key = jwk),
        did = did,
        didDocument =
            DIDDocument(
                id = did,
                verificationMethod = listOf(VerificationMethod(kid, "JsonWebKey", did, publicKeyJwk = jwk)),
                authentication = if (authentication) listOf(kid) else null,
                assertionMethod = if (assertionMethod) listOf(kid) else null,
            ),
        didResolutionResult = DIDResolutionResult(),
        didParsed = null,
    )
}
