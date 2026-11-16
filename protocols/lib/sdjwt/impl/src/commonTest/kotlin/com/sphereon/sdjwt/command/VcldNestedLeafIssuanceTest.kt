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

package com.sphereon.sdjwt.command

import com.sphereon.sdjwt.dsl.SdJwtPayload
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class VcldNestedLeafIssuanceTest {
    @Test fun nestedArrayLeavesAreSeparateDisclosures() {
        val ld = Json.parseToJsonElement("""{"@context":["https://www.w3.org/ns/credentials/v2"],"credentialSubject":{"fullName":{"nl":"Alice","en":"Alicia"},"contactPoint":[{"emailAddress":[{"id":"alice@example.invalid","label":"private"}]}],"occupation":"nurse"}}""")
        val paths = setOf("ld.credentialSubject.fullName.nl", "ld.credentialSubject.fullName.en",
            "ld.credentialSubject.contactPoint.0.emailAddress.0.id",
            "ld.credentialSubject.contactPoint.0.emailAddress.0.label", "ld.credentialSubject.occupation")
        val payload = Json.parseToJsonElement("""{"iss":"https://issuer.invalid","vct":"https://issuer.invalid/elm"}""").jsonObject
        val result = SdJwtIssuer().issue(SdJwtPayload(kotlinx.serialization.json.JsonObject(payload + ("ld" to ld)), paths))
        val clear = result.jwtPayload.toString()
        listOf("Alice", "Alicia", "alice@example.invalid", "private", "nurse").forEach { assertFalse(clear.contains(it), it) }
        assertEquals(5, result.disclosures.size)
        assertTrue(result.disclosures.any { it.key == "id" })
        assertTrue(result.disclosures.any { it.key == "occupation" })
    }
}
