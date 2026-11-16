/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.oauth2.server.authorization.impl.storage.memory

import com.sphereon.oauth2.common.model.PreAuthorizedAnonymousAccess
import com.sphereon.oauth2.server.authorization.error.AuthorizationServerError

/** RFC 7591 section 3.2.2 error code for client metadata the authorization server refuses to register. */
internal const val INVALID_CLIENT_METADATA = "invalid_client_metadata"

/**
 * The refusal for a registration, import or configuration that claims the reserved anonymous pre-authorized client id
 * ([PreAuthorizedAnonymousAccess.CLIENT_ID]). RFC 9068 section 5: a client must not be able to register a `client_id`
 * that impersonates another party, here the "no client" every anonymous pre-authorized token names.
 */
internal fun reservedClientIdRefusal(operation: String): AuthorizationServerError.StorageError =
    AuthorizationServerError.StorageError(
        operation = operation,
        details = "client_id '${PreAuthorizedAnonymousAccess.CLIENT_ID}' is reserved and cannot be registered",
        code = INVALID_CLIENT_METADATA,
    )
