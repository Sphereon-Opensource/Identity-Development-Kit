/*
 * Copyright 2026 Sphereon International B.V.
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

package com.sphereon.identity.idv.oidc

import com.sphereon.identity.idv.model.AuthAssuranceLevel
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class OidcAssertedLevelsTest {
    @Test
    fun nothingAssertedMeansNoLevels() {
        assertNull(OidcAssertedLevels.identityAssurance(null, emptyMap()))
        assertNull(OidcAssertedLevels.authenticationAssurance(null, emptyList()))
    }

    @Test
    fun identityComesFromVerifiedClaimsOrAnEidasAcr() {
        val claims =
            Json.parseToJsonElement(
                """{"verified_claims":{"verification":{"trust_framework":"eidas","assurance_level":"substantial"},"claims":{}}}""",
            ).jsonObject
        assertEquals(EidasAssuranceLevel.SUBSTANTIAL, OidcAssertedLevels.identityAssurance(null, claims))
        assertEquals(EidasAssuranceLevel.HIGH, OidcAssertedLevels.identityAssurance("http://eidas.europa.eu/LoA/high", emptyMap()))
        val otherFramework = Json.parseToJsonElement("""{"verified_claims":{"verification":{"trust_framework":"de_aml","assurance_level":"high"}}}""").jsonObject
        assertNull(OidcAssertedLevels.identityAssurance(null, otherFramework))
    }

    @Test
    fun onlyRegisteredEidasAcrValuesNameAnIdentityLevel() {
        assertNull(OidcAssertedLevels.identityAssurance("urn:eidas:LoA:high", emptyMap()))
        assertNull(OidcAssertedLevels.identityAssurance("https://eidas.europa.eu/LoA/high", emptyMap()))
        assertNull(OidcAssertedLevels.identityAssurance("urn:nist:sp:800-63:aal3", emptyMap()))
        assertNull(OidcAssertedLevels.identityAssurance("some-custom-acr", emptyMap()))
        assertNull(OidcAssertedLevels.identityAssurance("", emptyMap()))
        assertEquals(EidasAssuranceLevel.SUBSTANTIAL, OidcAssertedLevels.identityAssurance("http://eidas.europa.eu/LoA/substantial", emptyMap()))
    }

    @Test
    fun authenticationComesFromAcrThenAmr() {
        assertEquals(AuthAssuranceLevel.AAL3, OidcAssertedLevels.authenticationAssurance("urn:nist:sp:800-63:aal3", listOf("pwd")))
        assertEquals(AuthAssuranceLevel.AAL2, OidcAssertedLevels.authenticationAssurance("http://idmanagement.gov/ns/assurance/aal/2", emptyList()))
        assertEquals(AuthAssuranceLevel.AAL2, OidcAssertedLevels.authenticationAssurance(null, listOf("pwd", "otp", "mfa")))
        assertEquals(AuthAssuranceLevel.AAL1, OidcAssertedLevels.authenticationAssurance(null, listOf("pwd")))
        assertNull(OidcAssertedLevels.authenticationAssurance("some-custom-acr", listOf("kba")))
    }

    @Test
    fun onlyRegisteredAmrValuesPass() {
        assertEquals(listOf("pwd", "mfa"), OidcAssertedLevels.registeredAmr(listOf("pwd", "email", "mfa", "pwd", "google-sso")))
    }

    @Test
    fun theMethodCapLimitsTheAssertedLevel() {
        assertEquals(EidasAssuranceLevel.SUBSTANTIAL, OidcAssertedLevels.capped(EidasAssuranceLevel.HIGH, EidasAssuranceLevel.SUBSTANTIAL))
        assertNull(OidcAssertedLevels.capped(null, EidasAssuranceLevel.HIGH))
        assertNull(OidcAssertedLevels.capped(EidasAssuranceLevel.HIGH, null))
    }
}
