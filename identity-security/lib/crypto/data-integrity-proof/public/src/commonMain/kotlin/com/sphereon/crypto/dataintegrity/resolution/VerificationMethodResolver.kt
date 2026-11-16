/*
 * Copyright (c) 2026 Sphereon International B.V.
 * Licensed under the Apache License, Version 2.0.
 */

package com.sphereon.crypto.dataintegrity.resolution

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.crypto.core.jose.AlgorithmType
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkType
import com.sphereon.crypto.core.jose.JoseKeyOperations
import com.sphereon.crypto.core.jose.generateJwkThumbprintUri
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.crypto.core.jose.hasWellFormedPublicJwkMaterial
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.crypto.resolution.IdentifierOptsOrResult
import com.sphereon.crypto.resolution.extern.ExternalIdentifierJwkOpts
import com.sphereon.crypto.resolution.extern.ExternalIdentifierCidOpts
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject

/**
 * Identifier-neutral verification-method resolution for VC Data Integrity.
 *
 * Implementations may use DID, HTTPS/JWKS, X.509, managed KMS, or another
 * registered identifier method. A cryptosuite must not infer controller or
 * proof-purpose authorization from the spelling of an identifier.
 */
interface VerificationMethodResolver {
    suspend fun resolve(reference: String): IdkResult<VerificationMethodResolution, IdkErrorType>

    /**
     * Resolve a non-DID verification method using an explicitly trusted,
     * exact-reference policy entry.
     *
     * HTTPS/JWKS, X.509, OIDF and managed identifiers do not carry an
     * authenticated controller/proof-purpose relationship in their spelling.
     * Callers therefore have to supply the canonical identifier options and
     * trusted relationship metadata out of their verifier configuration. The
     * proof itself must never be used to construct this policy.
     *
     * The default keeps source compatibility for resolver implementations that
     * only support their own one-argument resolution path. Implementations
     * which resolve identifier-backed methods must override it.
     */
    suspend fun resolve(
        reference: String,
        policy: VerificationMethodResolutionPolicy,
    ): IdkResult<VerificationMethodResolution, IdkErrorType> = resolve(reference)
}

/**
 * Trusted configuration for one verification method reference.
 *
 * [reference] is the exact value that may occur in a Data Integrity proof;
 * prefix, host and fragment substitutions are not permitted. [identifierOpts]
 * is the canonical, unresolved [IdentifierOptsOrResult] selected by the
 * application (for example a JWKS URL with an explicit kid, an X.509 chain,
 * or a managed alias). It is intentionally not inferred from [reference].
 */
data class TrustedVerificationMethod(
    val reference: String,
    val identifierOpts: IdentifierOptsOrResult,
    val controller: String,
    val authorizedProofPurposes: Set<ProofPurpose>,
) {
    init {
        require(reference.isNotBlank()) { "verification method reference must not be blank" }
        require(controller.isNotBlank()) { "verification method controller must not be blank" }
        require(authorizedProofPurposes.isNotEmpty()) { "at least one proof purpose must be authorized" }
        require(!identifierOpts.isResolved) {
            "trusted verification method configuration must contain unresolved identifier options"
        }
    }
}

/**
 * Exact-reference trusted verification-method policy.
 *
 * This type is deliberately immutable and rejects duplicate references. A
 * verifier should construct it from its trusted issuer/holder configuration,
 * never from proof or token input.
 */
class VerificationMethodResolutionPolicy private constructor(
    private val entries: Map<String, TrustedVerificationMethod>,
) {
    fun entry(reference: String): TrustedVerificationMethod? = entries[reference]

    /** Exact trusted entries belonging to one admitted controller, for per-credential resolution. */
    fun entriesForController(controller: String): List<TrustedVerificationMethod> =
        entries.values.filter { it.controller == controller }

    companion object {
        fun of(entries: Iterable<TrustedVerificationMethod>): VerificationMethodResolutionPolicy {
            val configured = entries.toList()
            require(configured.map { it.reference }.distinct().size == configured.size) {
                "trusted verification method references must be unique"
            }
            return VerificationMethodResolutionPolicy(configured.associateBy { it.reference })
        }

        /**
         * Builds exact thumbprint-URN verification methods from public keys belonging to an
         * already-admitted issuer. Callers must establish issuer admission before passing keys
         * here; this factory creates only key-reference policy and never creates a trust decision.
         *
         * Each key must be asymmetric public signing material. Private or symmetric members,
         * malformed public parameters, non-signing `use`, and `key_ops` that omit `verify` are
         * rejected. Accepted inputs are reduced to their canonical public key members before the
         * thumbprint and local `ExternalIdentifierJwkOpts` are created.
         */
        fun fromAdmittedIssuerPublicKeys(
            controller: String,
            publicKeys: Iterable<JwkType>,
        ): VerificationMethodResolutionPolicy {
            require(controller.isNotBlank()) { "admitted issuer controller must not be blank" }
            val entries = publicKeys.map { supplied ->
                val publicJwk = canonicalPublicSigningJwk(supplied)
                val reference = generateJwkThumbprintUri(publicJwk)
                TrustedVerificationMethod(
                    reference = reference,
                    identifierOpts = ExternalIdentifierJwkOpts(publicJwk),
                    controller = controller,
                    authorizedProofPurposes = setOf(ProofPurpose.ASSERTION_METHOD),
                )
            }
            require(entries.isNotEmpty()) { "at least one admitted issuer public key is required" }
            return of(entries)
        }

        /**
         * Builds exact HTTPS CID verification-method policies from public
         * keys belonging to an already-admitted issuer. The controller URL is
         * kept byte-for-byte as supplied and must be a fragment-free HTTPS
         * primary resource URL. Admission remains the caller's responsibility.
         */
        fun fromAdmittedIssuerCidDocument(
            controllerUrl: String,
            admittedPublicKeys: Iterable<JwkType>,
        ): VerificationMethodResolutionPolicy {
            require(isCanonicalHttpsPrimaryUrl(controllerUrl)) {
                "admitted issuer CID controller must be a canonical fragment-free HTTPS URL"
            }
            val entries = admittedPublicKeys.map { supplied ->
                val publicJwk = canonicalPublicSigningJwk(supplied)
                val reference = "$controllerUrl#key-${generateJwkThumbprint(publicJwk)}"
                TrustedVerificationMethod(
                    reference = reference,
                    identifierOpts = ExternalIdentifierCidOpts(controllerUrl, reference, publicJwk),
                    controller = controllerUrl,
                    authorizedProofPurposes = setOf(ProofPurpose.ASSERTION_METHOD),
                )
            }
            require(entries.isNotEmpty()) { "at least one admitted issuer public key is required" }
            return of(entries)
        }

        fun empty(): VerificationMethodResolutionPolicy = VerificationMethodResolutionPolicy(emptyMap())
    }
}

private fun isCanonicalHttpsPrimaryUrl(value: String): Boolean {
    if (value.isBlank() || value != value.trim() || !value.startsWith("https://") || value.any(Char::isWhitespace)) return false
    if ('#' in value || '?' in value) return false
    val authority = value.removePrefix("https://").substringBefore('/')
    return authority.isNotBlank() && '@' !in authority && authority != "." && authority != ".."
}

private fun canonicalPublicSigningJwk(supplied: JwkType): Jwk {
    require(supplied.kty != JwaKeyType.oct) { "symmetric keys cannot authorize issuer signatures" }
    require(
        supplied.d == null && supplied.k == null && supplied.p == null && supplied.q == null &&
            supplied.dP == null && supplied.dQ == null && supplied.qInv == null,
    ) { "private JWK material is not permitted in issuer verification policy" }
    require(supplied.use == null || supplied.use == "sig") { "issuer verification key use must be sig" }
    val keyOperations = supplied.key_ops
    require(keyOperations == null || keyOperations.contains(JoseKeyOperations.VERIFY)) {
        "issuer verification key key_ops must include verify when present"
    }
    supplied.alg?.let { algorithm ->
        require(algorithm.type == AlgorithmType.SIGNATURE && algorithm.keyType == supplied.kty) {
            "issuer verification key alg must be a compatible signing algorithm"
        }
    }

    val encoded = Json.encodeToJsonElement(Jwk.serializer(), Jwk.from(supplied)).jsonObject
    require(hasWellFormedPublicJwkMaterial(encoded)) { "issuer verification key public material is malformed" }
    if (supplied.kty == JwaKeyType.OKP) {
        require(supplied.crv?.value == "Ed25519" || supplied.crv?.value == "Ed448") {
            "issuer verification keys must use a signing curve"
        }
    }
    return Jwk.from(supplied).tryToMinimalJwk().getOrElse {
        throw IllegalArgumentException("issuer verification key public material is unsupported")
    }
}

/** Key material and authenticated relationship metadata for a verification method. */
data class VerificationMethodResolution(
    val reference: String,
    val key: JwkType,
    /** Authenticated controller, when supplied by the resolution source. */
    val controller: String?,
    /** Proof purposes explicitly authorized by the resolution source. */
    val authorizedProofPurposes: Set<ProofPurpose>,
    /**
     * True when [key] is public verification material supplied by an external identifier (a DID document, a JWKS, a
     * validated X.509 leaf, a federation entity), not a managed KMS key reference. Such material is verified in
     * process; a managed key keeps the KMS signature command and its authorization. False unless the resolver states it.
     */
    val externalPublicMaterial: Boolean = false,
)
