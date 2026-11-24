/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.impl.command

import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError

/**
 * A grant lifecycle hook's refusal of the authorization code: FORBIDDEN is `access_denied` with the hook's own reason,
 * anything else `server_error`. A failure that is not a deliberate refusal may describe an internal system, so its
 * message stays on the server and the client gets a fixed text.
 */
internal fun IdkError.toGrantRefusal(): AuthorizationServerError =
    if (category == ErrorCategory.FORBIDDEN) {
        AuthorizationServerError.AccessDenied(reason = message.defaultMessage)
    } else {
        AuthorizationServerError.ServerError(details = "Authorization grant step failed", exception = null)
    }

/**
 * A grant lifecycle hook's refusal of the token: FORBIDDEN is `invalid_grant` with the hook's own reason, anything else
 * `server_error` with a fixed text.
 */
internal fun IdkError.toTokenRefusal(): AuthorizationServerError =
    if (category == ErrorCategory.FORBIDDEN) {
        AuthorizationServerError.InvalidGrant(details = message.defaultMessage)
    } else {
        AuthorizationServerError.ServerError(details = "Token grant step failed", exception = null)
    }
