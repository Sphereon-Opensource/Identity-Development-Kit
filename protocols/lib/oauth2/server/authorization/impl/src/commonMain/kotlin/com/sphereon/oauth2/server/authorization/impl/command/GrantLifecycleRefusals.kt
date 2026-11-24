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

/** A grant lifecycle hook's refusal of the authorization code: FORBIDDEN is `access_denied`, anything else `server_error`. */
internal fun IdkError.toGrantRefusal(): AuthorizationServerError =
    if (category == ErrorCategory.FORBIDDEN) {
        AuthorizationServerError.AccessDenied(reason = message.defaultMessage)
    } else {
        AuthorizationServerError.ServerError(details = "Authorization grant step failed: ${message.defaultMessage}", exception = null)
    }

/** A grant lifecycle hook's refusal of the token: FORBIDDEN is `invalid_grant`, anything else `server_error`. */
internal fun IdkError.toTokenRefusal(): AuthorizationServerError =
    if (category == ErrorCategory.FORBIDDEN) {
        AuthorizationServerError.InvalidGrant(details = message.defaultMessage)
    } else {
        AuthorizationServerError.ServerError(details = "Token grant step failed: ${message.defaultMessage}", exception = null)
    }
