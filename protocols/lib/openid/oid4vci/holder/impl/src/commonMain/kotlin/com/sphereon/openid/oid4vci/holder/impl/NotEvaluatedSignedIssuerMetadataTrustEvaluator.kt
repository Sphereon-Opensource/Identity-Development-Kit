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

package com.sphereon.openid.oid4vci.holder.impl

import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataEvidence
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataTrustEvaluator
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataTrustResult
import com.sphereon.openid.oid4vci.holder.SignedIssuerMetadataTrustStatus
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding

/**
 * Default signer evaluation of signed issuer metadata: none. The metadata signer then has to anchor in the configured
 * X.509 trust anchors. Wallets replace it with `@ContributesBinding(replaces = [...])` to evaluate issuer access
 * certificates through their trust domains.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<SignedIssuerMetadataTrustEvaluator>())
class NotEvaluatedSignedIssuerMetadataTrustEvaluator : SignedIssuerMetadataTrustEvaluator {
    override suspend fun evaluate(evidence: SignedIssuerMetadataEvidence): SignedIssuerMetadataTrustResult =
        SignedIssuerMetadataTrustResult(SignedIssuerMetadataTrustStatus.NOT_EVALUATED, "No signed issuer metadata trust evaluator is configured")
}
