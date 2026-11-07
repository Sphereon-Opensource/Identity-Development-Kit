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

package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.statuslist.CredentialStatusDecision
import com.sphereon.statuslist.CredentialStatusEvaluation
import com.sphereon.statuslist.CredentialStatusPolicy
import com.sphereon.statuslist.CredentialStatusReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class VerifiedCredentialStatusTest {
    @Test
    fun shouldStoreTheCertificateAndDropTheTrustedRootsOfAResolvedReference() {
        val reference = CredentialStatusReference(
            mechanism = "token_status_list",
            uri = "https://issuer.example/status/1",
            index = 5,
            certificate = byteArrayOf(9, 9),
            trustedCertificates = listOf("-----BEGIN CERTIFICATE-----"),
        )
        val evaluation = CredentialStatusEvaluation(CredentialStatusDecision.ACCEPT, references = listOf(reference))

        val stored = verifiedCredentialStatus(evaluation, CredentialStatusPolicy()).references.single()

        assertEquals(listOf<Byte>(9, 9), stored.certificate?.toList())
        assertNull(stored.trustedCertificates)
    }
}
