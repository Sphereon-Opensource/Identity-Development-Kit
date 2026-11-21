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

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class OidcSubjectIdentifierTest {
    @Test
    fun valueIsTheCanonicalIssSubSubjectIdentifier() {
        assertEquals(
            """{"format":"iss_sub","iss":"https://idp.example/realms/x","sub":"user-1"}""",
            oidcSubjectValue("https://idp.example/realms/x", "user-1"),
        )
    }

    @Test
    fun valueEscapesTheSubjectAndRoundTripsAsJson() {
        val subject = "a\"b\\c#d\u0001é"
        val value = oidcSubjectValue("https://idp.example", subject)
        assertEquals("""{"format":"iss_sub","iss":"https://idp.example","sub":"a\"b\\c#d\u0001é"}""", value)
        val parsed = Json.parseToJsonElement(value).jsonObject
        assertEquals("iss_sub", parsed.getValue("format").jsonPrimitive.content)
        assertEquals("https://idp.example", parsed.getValue("iss").jsonPrimitive.content)
        assertEquals(subject, parsed.getValue("sub").jsonPrimitive.content)
    }

    @Test
    fun partsAreComparedExactly() {
        val value = oidcSubjectValue("https://idp.example/realms/x", "abc")
        assertNotEquals(value, oidcSubjectValue("https://idp.example/realms/x", "ABC"))
        assertNotEquals(value, oidcSubjectValue("https://idp.example/realms/x/", "abc"))
        assertNotEquals(value, oidcSubjectValue("https://other.example/realms/x", "abc"))
    }
}
