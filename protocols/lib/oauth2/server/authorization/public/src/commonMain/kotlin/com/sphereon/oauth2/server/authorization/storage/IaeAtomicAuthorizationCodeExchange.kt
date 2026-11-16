/*
 * © 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */
package com.sphereon.oauth2.server.authorization.storage

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.server.authorization.model.AuthorizationCodeData
import com.sphereon.oauth2.server.authorization.model.IaeSession

/**
 * Atomic transition from a verified authorization challenge to an ordinary OAuth code.
 *
 * Implementations are scoped by the authenticated tenant and hosted authorization server;
 * callers must not supply either scope. In a single transaction, lock the current challenge,
 * require that it is unexpired and exactly equal to [expectedSession], insert [code] into the
 * ordinary authorization-code namespace, and consume the challenge. A mismatch, expiry,
 * replay, or code collision returns false without any mutation. Failures must roll back both
 * changes. The standard authorization-code creation checks must run before this operation.
 * Tokens, challenge data, and code payloads must never be logged.
 *
 * No default implementation exists: discovery must remain disabled until a durable adapter,
 * verified-presentation bridge, and authorization-code creation path are all configured.
 */
interface IaeAtomicAuthorizationCodeExchange {
    suspend fun exchange(
        authSession: String,
        expectedSession: IaeSession,
        code: AuthorizationCodeData,
    ): IdkResult<Boolean, IdkError>
}
