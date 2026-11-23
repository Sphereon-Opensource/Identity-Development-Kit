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

package com.sphereon.oauth2.server.authorization.impl.authzdetails

import com.sphereon.oauth2.server.authorization.command.AuthorizationRequestData
import kotlinx.serialization.json.JsonObject

/**
 * Parameter name of RFC 9396, and the key under which a request, session and authorization code carry the details:
 * on a verified request and its session the validated requested details, on an authorization code the granted ones.
 * Always a JSON array.
 */
internal const val AUTHORIZATION_DETAILS: String = "authorization_details"

/** Key under which a session and an authorization code carry the OID4VCI credential configurations they authorize. */
internal const val CREDENTIAL_CONFIGURATION_IDS: String = "credential_configuration_ids"

/** The request with its `authorization_details` replaced by the validated [details], or removed when there are none. */
internal fun AuthorizationRequestData.withAuthorizationDetails(details: List<JsonObject>): AuthorizationRequestData {
    val encoded = AuthorizationDetailsProcessor.encode(details)
    return copy(
        additionalParameters =
            if (encoded == null) additionalParameters - AUTHORIZATION_DETAILS else additionalParameters + (AUTHORIZATION_DETAILS to encoded),
    )
}
