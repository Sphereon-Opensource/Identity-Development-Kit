/* © 2026 Sphereon International B.V. */
package com.sphereon.oauth2.server.authorization.storage

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.server.authorization.model.IaeSession

/** Tenant and hosted AS scoped, immutable pending challenge. No rotation or KV fallback. */
interface IaePendingChallengeStorage {
    suspend fun create(session: IaeSession): IdkResult<Boolean, IdkError>
    suspend fun find(authSession: String): IdkResult<IaeSession?, IdkError>
}
