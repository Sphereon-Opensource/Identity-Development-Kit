/*
 * Copyright 2026 Sphereon International B.V.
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

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.dataintegrity.command.AddProofInput
import com.sphereon.crypto.dataintegrity.command.AddProofOutput
import com.sphereon.openid.oid4vci.issuer.format.GovernedCredentialTransformContext
import com.sphereon.openid.oid4vci.issuer.format.PreparedGovernedCredentialTransformer
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCoseSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerDataIntegrityProofSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerMdocSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSdJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.sdjwt.IssueSdJwtResult
import kotlinx.serialization.json.JsonObject

/** A governed transformer that records what it was handed and delegates the rewrite to [block]. */
internal fun recordingGovernedTransformer(
    seen: MutableList<Pair<JsonObject, GovernedCredentialTransformContext>>? = null,
    block: (JsonObject) -> IdkResult<JsonObject, IdkError>,
): PreparedGovernedCredentialTransformer =
    object : PreparedGovernedCredentialTransformer {
        override suspend fun transform(
            unsigned: JsonObject,
            context: GovernedCredentialTransformContext,
        ): IdkResult<JsonObject, IdkError> {
            seen?.add(unsigned to context)
            return block(unsigned)
        }
    }

/** A signer that fails the test when asked to sign anything; counts the attempts. */
internal class NeverSigningIssuerCredentialSigner : IssuerCredentialSigner {
    var attempts = 0
        private set

    private fun unexpected(): Nothing {
        attempts++
        error("this handler must refuse before it signs")
    }

    override suspend fun addDataIntegrityProof(request: IssuerDataIntegrityProofSigningRequest): IdkResult<AddProofOutput, IdkError> = unexpected()

    override suspend fun addDataIntegrityProof(key: IssuerSigningKey, input: AddProofInput): IdkResult<AddProofOutput, IdkError> = unexpected()

    override suspend fun signJwtCredential(request: IssuerJwtSigningRequest): IdkResult<String, IdkError> = unexpected()

    override suspend fun issueSdJwtCredential(request: IssuerSdJwtSigningRequest): IdkResult<IssueSdJwtResult, IdkError> = unexpected()

    override suspend fun signMdoc(request: IssuerMdocSigningRequest): IdkResult<ByteArray, IdkError> = unexpected()

    override suspend fun signCoseCredential(request: IssuerCoseSigningRequest): IdkResult<ByteArray, IdkError> = unexpected()
}
