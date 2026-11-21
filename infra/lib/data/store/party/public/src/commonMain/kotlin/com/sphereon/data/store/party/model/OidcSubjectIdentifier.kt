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
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject

/**
 * The value of an [IdentifierType.OIDC_SUBJECT] identifier: the RFC 8785 (JCS) canonical JSON of an
 * RFC 9493 section 3.2.2 Issuer and Subject identifier, for example
 * `{"format":"iss_sub","iss":"https://idp.example","sub":"user-1"}`.
 *
 * A subject is only unique within its issuer, so it is stored together with the issuer that
 * asserted it. Canonicalization gives one string per (issuer, subject) pair, so the value can be
 * stored and looked up by exact match. Both parts are compared exactly, without normalisation (no
 * case folding, no trailing-slash handling). Callers pass non-blank parts; a blank part would
 * produce a value that identifies nobody.
 */
fun oidcSubjectValue(issuer: String, subject: String): String =
    Jcs.canonicalString(
        buildJsonObject {
            put("format", JsonPrimitive("iss_sub"))
            put("iss", JsonPrimitive(issuer))
            put("sub", JsonPrimitive(subject))
        },
    )
