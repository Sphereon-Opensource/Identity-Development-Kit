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

package com.sphereon.oauth2.server.authorization.wallet

/**
 * Session-scoped provider of X.509 trust anchors (PEM-encoded certificates) admitted specifically
 * for HAIP §4.4.1 / OAuth Attestation-Based Client Authentication (`attest_jwt_client_auth` `x5c`).
 *
 * Kept purpose-separated from generic [com.sphereon.trust.x509.X509TrustAnchorLoader] so
 * `WALLET_PROVIDER_ESTABLISHMENT` trust anchors never leak into unrelated X.509/mDoc/TLS paths.
 */
interface ClientAttestationTrustAnchorProvider {
    suspend fun loadTrustedCerts(): List<String>
}
