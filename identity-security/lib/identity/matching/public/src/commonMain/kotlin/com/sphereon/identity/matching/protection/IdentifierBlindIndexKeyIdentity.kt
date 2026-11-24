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

package com.sphereon.identity.matching.protection

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/**
 * Identity of the key a tenant's blind indexes are currently derived from.
 *
 * A caller that remembers blind indexes of public protocol identifiers (issuer URLs, federation
 * entity identifiers, domain-bound DIDs) puts this value in its cache key, so a blind index derived
 * from one key is never served once the tenant's blind-index key alias, provider, key id or key
 * version changes.
 *
 * The value carries key metadata only (alias, provider, key id and version label), never key
 * material. Implementations resolve it from their key metadata, without a MAC operation.
 */
interface IdentifierBlindIndexKeyIdentity {
    /** The current blind-index key identity of [tenantId], or an error when the tenant has no key. */
    suspend fun blindIndexKeyIdentity(tenantId: String): IdkResult<String, IdkError>
}
