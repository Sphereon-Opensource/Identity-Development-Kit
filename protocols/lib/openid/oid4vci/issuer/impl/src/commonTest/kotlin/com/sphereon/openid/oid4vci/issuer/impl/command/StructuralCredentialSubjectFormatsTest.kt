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

package com.sphereon.openid.oid4vci.issuer.impl.command

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class StructuralCredentialSubjectFormatsTest {
    @Test
    fun everyIssuedVcdmFormatCarriesAStructuralCredentialSubject() {
        for (format in listOf("ldp_vc", "vc", "jwt_vc_json", "jwt_vc_json-ld", "vc+jwt", "vc+sd-jwt", "vc+cose", "dc+sd-jwt")) {
            assertTrue(supportsStructuralCredentialSubject(format), "$format")
        }
    }

    @Test
    fun formatsWithNamespaceKeysAreNotStructural() {
        assertFalse(supportsStructuralCredentialSubject("mso_mdoc"))
    }
}
