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

package com.sphereon.crypto.core.agility

import com.sphereon.core.compat.JsExportCompat
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import kotlin.experimental.ExperimentalObjCName
import kotlin.js.JsStatic
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.native.ObjCName

/**
 * Explicit opt-in resolver for **draft** SLH-DSA JOSE identifiers from
 * `draft-ietf-cose-sphincs-plus` (currently in IESG review / pending IANA registration).
 *
 * Standard [AlgorithmCatalog], [com.sphereon.crypto.core.jose.JwaAlgorithm], and
 * [com.sphereon.crypto.core.cose.CoseAlgorithm] expose ONLY IANA-registered identifiers
 * (such as RFC 9964 `ML-DSA-44`/`65`/`87` and `AKP`).
 *
 * Draft SLH-DSA JOSE names are disabled by default ([allowDraftIdentifiers] = `false`).
 * COSE numeric algorithm identifiers remain unassigned (`null`) until IANA publishes them;
 * no provisional COSE integers are invented here.
 */
@JsExportCompat
@OptIn(ExperimentalObjCName::class)
@ObjCName("DraftSlhDsaJoseCose", exact = true)
object DraftSlhDsaJoseCose {
    const val DRAFT_REFERENCE: String = "draft-ietf-cose-sphincs-plus-11"

    private val algToDraftJose: Map<SignatureAlgorithm, String> =
        mapOf(
            SignatureAlgorithm.SLH_DSA_SHA2_128S to "SLH-DSA-SHA2-128s",
            SignatureAlgorithm.SLH_DSA_SHA2_128F to "SLH-DSA-SHA2-128f",
            SignatureAlgorithm.SLH_DSA_SHA2_192S to "SLH-DSA-SHA2-192s",
            SignatureAlgorithm.SLH_DSA_SHA2_192F to "SLH-DSA-SHA2-192f",
            SignatureAlgorithm.SLH_DSA_SHA2_256S to "SLH-DSA-SHA2-256s",
            SignatureAlgorithm.SLH_DSA_SHA2_256F to "SLH-DSA-SHA2-256f",
            SignatureAlgorithm.SLH_DSA_SHAKE_128S to "SLH-DSA-SHAKE-128s",
            SignatureAlgorithm.SLH_DSA_SHAKE_128F to "SLH-DSA-SHAKE-128f",
            SignatureAlgorithm.SLH_DSA_SHAKE_192S to "SLH-DSA-SHAKE-192s",
            SignatureAlgorithm.SLH_DSA_SHAKE_192F to "SLH-DSA-SHAKE-192f",
            SignatureAlgorithm.SLH_DSA_SHAKE_256S to "SLH-DSA-SHAKE-256s",
            SignatureAlgorithm.SLH_DSA_SHAKE_256F to "SLH-DSA-SHAKE-256f",
        )

    private val draftJoseToAlg: Map<String, SignatureAlgorithm> =
        algToDraftJose.entries.associate { (alg, name) -> name to alg }

    /**
     * Returns the draft JOSE `alg` name for an SLH-DSA [SignatureAlgorithm] ONLY when
     * [allowDraftIdentifiers] is explicitly `true`. Returns `null` by default.
     */
    @JvmStatic
    @JsStatic
    @JvmOverloads
    fun joseIdentifier(
        algorithm: SignatureAlgorithm,
        allowDraftIdentifiers: Boolean = false,
    ): String? {
        if (!allowDraftIdentifiers) return null
        return algToDraftJose[algorithm]
    }

    /**
     * Resolves a draft SLH-DSA JOSE `alg` name back to [SignatureAlgorithm] ONLY when
     * [allowDraftIdentifiers] is explicitly `true`. Returns `null` by default.
     */
    @JvmStatic
    @JsStatic
    @JvmOverloads
    fun signatureAlgorithmFromDraftJose(
        joseAlg: String,
        allowDraftIdentifiers: Boolean = false,
    ): SignatureAlgorithm? {
        if (!allowDraftIdentifiers) return null
        return draftJoseToAlg[joseAlg]
    }

    /**
     * COSE algorithm numbers for SLH-DSA are not yet assigned by IANA; always returns `null`
     * rather than inventing unallocated integers.
     */
    @JvmStatic
    @JsStatic
    @JvmOverloads
    fun coseIdentifier(
        algorithm: SignatureAlgorithm,
        allowDraftIdentifiers: Boolean = false,
    ): Int? = null
}
