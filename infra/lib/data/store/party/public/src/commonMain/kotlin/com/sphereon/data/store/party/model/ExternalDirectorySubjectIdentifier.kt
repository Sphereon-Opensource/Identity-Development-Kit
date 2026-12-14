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
 *
 */

package com.sphereon.data.store.party.model

import com.sphereon.core.api.json.jcs.Jcs
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive

/**
 * The value of an [IdentifierType.EXTERNAL_DIRECTORY_SUBJECT] identifier: the RFC 8785 (JCS) canonical JSON of the
 * directory that issued the subject, the kind of directory object and the subject id within that directory, for example
 * `{"iss":"scim-okta","sub":"00u1abc","typ":"user"}`.
 *
 * A directory subject id (such as a SCIM `externalId`) is only unique within its directory and object kind, so all
 * three parts are stored together. Parts are compared exactly, without normalisation. Callers pass non-blank parts.
 */
fun externalDirectorySubjectValue(issuer: String, objectKind: String, subject: String): String =
    Jcs.canonicalString(
        buildJsonObject {
            put("iss", JsonPrimitive(issuer))
            put("sub", JsonPrimitive(subject))
            put("typ", JsonPrimitive(objectKind))
        },
    )

/** The subject id inside an [externalDirectorySubjectValue], or null when [value] is not one. */
fun externalDirectorySubjectOf(value: String): String? =
    runCatching { Json.parseToJsonElement(value) as? JsonObject }
        .getOrNull()
        ?.get("sub")
        ?.jsonPrimitive
        ?.contentOrNull
