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

package com.sphereon.wallet.credential.profile

import com.sphereon.wallet.credential.RecognisedCredentialProfile
import kotlinx.serialization.json.JsonObject

/** How the credential document handed to a [CredentialProfileRecogniser] is secured. */
enum class CredentialSecuringMechanism {
    /** An embedded Data Integrity proof (`ldp_vc` for VCDM 1.1, `vc` for VCDM 2.0); the document carries its own `proof`. */
    DATA_INTEGRITY,

    /** An enveloping JWT: `jwt_vc_json` or `jwt_vc_json-ld` (VCDM 1.1, the document is the `vc` claim) or `vc+jwt` (VCDM 2.0, the document is the payload). */
    ENVELOPING_JWT,

    /** An enveloping COSE_Sign1: `vc+cose` (VCDM 2.0, the document is the COSE payload). */
    ENVELOPING_COSE,

    /** A JAdES seal over the unencoded document (`jades_vc_json`, for example a Europass file); the document is the sealed payload. */
    JADES_SEAL,
}

/** Outcome of recognising a received W3C credential document against the known public profiles. */
sealed interface CredentialProfileRecognition {
    /** The document does not claim any profile the recogniser knows. */
    data object NotApplicable : CredentialProfileRecognition

    /** The document claims a known profile and satisfies its rules at the given level. */
    data class Recognised(val profile: RecognisedCredentialProfile) : CredentialProfileRecognition

    /**
     * The document claims a known profile but breaks one of its rules. [rule] is a stable,
     * content-free identifier of the failed rule, safe for diagnostics; [reason] explains it.
     */
    data class Rejected(
        val profileId: String,
        val profileVersion: String,
        val rule: String,
        val reason: String,
    ) : CredentialProfileRecognition
}

/** Per-proof evidence returned by the cryptographic verifier for this exact credential instance. */
data class AuthenticatedCredentialProof(
    val verificationMethod: String,
    val authenticatedController: String,
    /** The canonical W3C proof-purpose value returned by the cryptographic verifier. */
    val proofPurpose: String,
)

/**
 * Recognises public credential profiles (for example Open Badges 3.0.3 or the European Learning
 * Model EDC 3.3) in a received W3C credential document. Implementations work from the document
 * alone and never fetch remote resources.
 */
fun interface CredentialProfileRecogniser {
    fun recognise(
        document: JsonObject,
        securing: CredentialSecuringMechanism,
    ): CredentialProfileRecognition

    /**
     * Contextual recognition for a credential whose proofs have already been cryptographically
     * verified. The evidence is scoped to this document/instance and is never inferred from the
     * verification-method URI. Implementations that do not use authenticated proof metadata keep
     * their document-only behavior by default.
     */
    fun recognise(
        document: JsonObject,
        securing: CredentialSecuringMechanism,
        authenticatedProofs: List<AuthenticatedCredentialProof>,
    ): CredentialProfileRecognition = recognise(document, securing)
}
