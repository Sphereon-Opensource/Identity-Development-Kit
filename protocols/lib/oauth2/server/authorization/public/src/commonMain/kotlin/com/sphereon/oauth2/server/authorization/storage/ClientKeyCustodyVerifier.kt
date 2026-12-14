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

package com.sphereon.oauth2.server.authorization.storage

import com.sphereon.oauth2.server.authorization.model.ClientKeyHardwareBinding
import com.sphereon.oauth2.server.authorization.model.ClientRegistration

/**
 * Proves, when a client is registered or its keys change, that the client's registered keys are
 * held in hardware. Registries and hosted client administration persist only the resulting
 * [ClientRegistration.keyHardwareBinding], never the supplied evidence.
 *
 * Fail closed: anything not proven is [ClientKeyCustodyVerification.Refused].
 */
interface ClientKeyCustodyVerifier {
    /**
     * Verifies [ClientRegistration.keyCustodyEvidence] against [ClientRegistration.jwks] for the
     * tenant of the current request.
     */
    suspend fun verify(registration: ClientRegistration): ClientKeyCustodyVerification

    /** Verifies the evidence only if this verifier is scoped to the explicitly addressed tenant. */
    suspend fun verifyForTenant(tenantId: String, registration: ClientRegistration): ClientKeyCustodyVerification =
        ClientKeyCustodyVerification.Refused("tenant-scoped verification is unavailable")
}

/** Outcome of [ClientKeyCustodyVerifier.verify]. */
sealed interface ClientKeyCustodyVerification {
    data class Verified(
        val binding: ClientKeyHardwareBinding,
    ) : ClientKeyCustodyVerification

    /** The evidence did not prove hardware custody. [reason] is diagnostic only and never sent to a client. */
    data class Refused(
        val reason: String,
    ) : ClientKeyCustodyVerification
}
