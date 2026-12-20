/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.jsonld.processor.JsonLdProcessor
import com.sphereon.openid.oid4vc.common.vcdm.VcdmUris
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.port.FinalClaimsPermitContext
import com.sphereon.openid.oid4vci.issuer.port.FinalClaimsPermitGrant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlin.time.Instant

/** Error code for a prepared credential that a handler cannot or will not sign. */
internal const val INVALID_PREPARED_CREDENTIAL: String = "invalid_prepared_credential"

internal fun invalidPreparedCredential(message: String): IdkError =
    IdkError.fromString(code = INVALID_PREPARED_CREDENTIAL, message = message)

/**
 * A prepared credential is an unsigned VCDM document that only the Data Integrity (`ldp_vc`, `vc`) handlers knows how to
 * check and sign. Every other handler calls this first and returns the error, so a supplied
 * document is refused instead of being ignored and replaced by a credential built from
 * configuration.
 */
internal fun refusePreparedCredential(
    context: IssuanceContext,
    format: String,
): IdkError? =
    if (context.preparedCredential == null) {
        null
    } else {
        invalidPreparedCredential("a prepared credential can only be issued as ldp_vc or vc (Data Integrity), not as $format")
    }

/**
 * Extracts a canonical flat map of logical claim paths to their exact frozen JSON values from
 * either a top-level claims map or a VCDM credential document (flattening `credentialSubject`
 * fields as both bare keys and nested dot-paths).
 */
private val CONFLICTING_MULTI_SUBJECT_CLAIM = JsonObject(
    mapOf("\$sphereon_conflicting_multi_subject_claim" to JsonPrimitive(true)),
)

internal fun extractFinalClaimsByPath(
    source: Map<String, JsonElement>,
    includeCredentialSubjectRoot: Boolean = true,
): Map<String, JsonElement> {
    val result = LinkedHashMap<String, JsonElement>()
    fun record(prefix: String, element: JsonElement, detectConflict: Boolean) {
        if (prefix.isEmpty()) return
        val existing = result[prefix]
        if (existing == null) {
            result[prefix] = element
        } else if (detectConflict && existing != element) {
            // Multiple credentialSubject entries disagree on this claim path: mark as conflicting
            // so attestation permit verification fails closed rather than checking only the first subject.
            result[prefix] = CONFLICTING_MULTI_SUBJECT_CLAIM
        }
    }
    fun flatten(prefix: String, element: JsonElement, detectConflict: Boolean) {
        record(prefix, element, detectConflict)
        if (element is JsonObject) {
            for ((k, v) in element) {
                val next = if (prefix.isEmpty()) k else "$prefix.$k"
                flatten(next, v, detectConflict)
            }
        }
    }
    if (includeCredentialSubjectRoot) {
        when (val cs = source["credentialSubject"]) {
            is JsonObject -> {
                for ((k, v) in cs) {
                    flatten(k, v, detectConflict = false)
                }
            }
            is JsonArray -> {
                for (entry in cs) {
                    if (entry is JsonObject) {
                        for ((k, v) in entry) {
                            flatten(k, v, detectConflict = true)
                        }
                    }
                }
            }
            else -> Unit
        }
    }
    for ((k, v) in source) {
        flatten(k, v, detectConflict = false)
    }
    return result
}

/**
 * Enforces post-transform, pre-sign final-claims attestation permit reservation, consumption, and
 * reconciliation across every credential format handler (immediate, deferred, and prepared).
 *
 * Fails closed whenever [IssuanceContext.requiredVerifiedClaimPaths] is non-empty and
 * [IssuanceContext.finalClaimsAttestationPermitPort] is absent, or when permit validation fails.
 */
internal suspend fun <T> withFinalClaimsAttestationPermit(
    context: IssuanceContext,
    format: String,
    finalClaimsByPath: Map<String, JsonElement>,
    signAndBuild: suspend () -> IdkResult<T, IdkError>,
): IdkResult<T, IdkError> {
    val requiredPaths = context.requiredVerifiedClaimPaths.filter { it.isNotBlank() }.toSet()
    val permitPort = context.finalClaimsAttestationPermitPort
    if (requiredPaths.isEmpty() && permitPort == null) {
        return signAndBuild()
    }
    if (permitPort == null) {
        return Err(
            IdkError.ILLEGAL_ARGUMENT_ERROR(
                message = "Format '$format' requires verified source claims $requiredPaths but no FinalClaimsAttestationPermitPort is configured",
            ),
        )
    }
    val attestationOpId = context.attestationOperationId?.takeIf { it.isNotBlank() }
        ?: return Err(
            IdkError.ILLEGAL_ARGUMENT_ERROR(
                message = "attestationOperationId is required when finalClaimsAttestationPermitPort is enforced (format='$format')",
            ),
        )
    val conflictingPaths = requiredPaths.filter { path ->
        finalClaimsByPath[path] == CONFLICTING_MULTI_SUBJECT_CLAIM
    }
    if (conflictingPaths.isNotEmpty()) {
        return Err(
            IdkError.ILLEGAL_ARGUMENT_ERROR(
                message = "Credential contains conflicting values across multiple credentialSubject entries for required verified claim paths $conflictingPaths (format='$format')",
            ),
        )
    }
    val holderThumbprints = verifiedHolderThumbprintsForPermit(context).getOrElse { return Err(it) }
    val sessionId = context.issuanceSessionId?.takeIf { it.isNotBlank() } ?: context.subject
    var reservedPermit: FinalClaimsPermitGrant? = null
    var permitConsumed = false
    try {
        reservedPermit = permitPort.validateAndReserve(
            FinalClaimsPermitContext(
                tenantId = context.tenantId ?: "",
                issuerId = context.issuerIdentifier,
                issuanceSessionId = sessionId,
                credentialConfigurationId = context.credentialConfigurationId,
                uniqueIssuanceOperationId = attestationOpId,
                formatId = format,
                holderKeyThumbprints = holderThumbprints,
                credentialCount = 1,
                finalTransformedClaimsByPath = finalClaimsByPath,
                requiredVerifiedClaimPaths = requiredPaths,
            ),
        ).getOrElse { return Err(it) }

        val signed = signAndBuild().getOrElse { return Err(it) }

        permitPort.markConsumed(reservedPermit.permitId, reservedPermit.fencingToken, attestationOpId)
            .getOrElse { return Err(it) }
        permitConsumed = true
        return Ok(signed)
    } finally {
        if (!permitConsumed && reservedPermit != null) {
            try {
                withContext(NonCancellable) {
                    permitPort.markReconciliationRequired(reservedPermit.permitId, reservedPermit.fencingToken)
                }
            } catch (_: Exception) {
                // Reconciliation failure must never mask the primary signing or consumption error.
            }
        }
    }
}

/**
 * Computes canonical RFC 7638 JWK SHA-256 thumbprint (base64url, no padding) from a public JWK JSON object.
 */
internal fun computeRfc7638JwkThumbprint(jwkElement: JsonElement): IdkResult<String, IdkError> {
    val obj = jwkElement as? JsonObject
        ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Holder binding key must be a JSON object JWK"))
    val kty = (obj["kty"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Holder binding JWK missing required string 'kty'"))
    val requiredKeys = when (kty) {
        "EC" -> listOf("crv", "kty", "x", "y")
        "OKP" -> listOf("crv", "kty", "x")
        "RSA" -> listOf("e", "kty", "n")
        "oct" -> listOf("k", "kty")
        else -> return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Unsupported JWK kty '$kty' for RFC 7638 thumbprint"))
    }
    val canonicalMembers = LinkedHashMap<String, JsonElement>(requiredKeys.size)
    for (key in requiredKeys) {
        val value = (obj[key] as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }
            ?: return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Holder binding JWK (kty=$kty) missing required string '$key'"))
        canonicalMembers[key] = value
    }
    val canonicalJson = Json.encodeToString(JsonObject.serializer(), JsonObject(canonicalMembers))
    val digest = com.sphereon.crypto.core.generic.hash(
        canonicalJson.encodeToByteArray(),
        com.sphereon.crypto.core.generic.DigestAlg.SHA256,
    )
    return Ok(digest.encodeToBase64Url())
}

/**
 * Resolves verified holder binding thumbprints/identifiers for attestation permit enforcement.
 * Never trusts unverified [IssuanceContext.holderKeyId] on its own; fails closed when no verified
 * holder binding key or verified holder DID is present.
 */
internal fun verifiedHolderThumbprintsForPermit(context: IssuanceContext): IdkResult<List<String>, IdkError> {
    val result = mutableListOf<String>()
    context.holderBindingKey?.let { key ->
        val jktRes = computeRfc7638JwkThumbprint(key)
        if (jktRes.isErr) return Err(jktRes.error)
        result.add(jktRes.value)
    }
    val verifiedDid = context.verifiedHolderDid ?: context.holderDid
    if (!verifiedDid.isNullOrBlank()) {
        if (!isDid(verifiedDid)) {
            return Err(IdkError.ILLEGAL_ARGUMENT_ERROR(message = "Verified holder DID is malformed"))
        }
        result.add(verifiedDid)
    }
    if (result.isEmpty()) {
        return Err(
            IdkError.ILLEGAL_ARGUMENT_ERROR(
                message = "Attestation permit requires verified holder binding material (holderBindingKey or verifiedHolderDid)",
            ),
        )
    }
    return Ok(result)
}

/**
 * The DID that the holder proved at the credential request, for holder binding of a prepared
 * credential. It comes only from the proof, never from the access-token subject or the issuance
 * subject:
 *
 * - a DID that the proof verifier resolved and verified the signature with
 *   ([IssuanceContext.verifiedHolderDid]); a `kid` that was not resolved, such as the `kid` of an
 *   attested key, is never trusted;
 * - a DID `kid` that was not verified is refused; it never falls back to another identifier;
 * - otherwise (a proof without a DID kid) the `did:jwk` derived from the verified proof key ([IssuanceContext.holderBindingKey]),
 *   with the same public-member canonicalisation as the IDK `did:jwk` provider;
 * - otherwise (no proof, or a deferred re-execution, which keeps no proof key) the issuance is
 *   refused, because no DID is proven.
 */
internal fun holderDidFromProof(context: IssuanceContext): IdkResult<String, IdkError> {
    // Deferred re-execution: the DID was derived from the original proof and stored on the transaction.
    context.holderDid?.let { stored ->
        return if (isDid(stored)) {
            Ok(stored)
        } else {
            Err(invalidPreparedCredential("the stored holder DID is not a DID; a DID-bound proof is required to bind the holder"))
        }
    }
    return holderDidFromProof(context.verifiedHolderDid, context.holderKeyId, context.holderBindingKey)
}

/**
 * The holder DID of a verified proof, or null when the proof is neither DID-bound nor
 * did:jwk-derivable. Used at deferral time to store the DID (never the key) on the transaction.
 */
internal fun holderDidFromProofOrNull(
    verifiedHolderDid: String?,
    holderKeyId: String?,
    holderBindingKey: JsonElement?,
): String? = holderDidFromProof(verifiedHolderDid, holderKeyId, holderBindingKey).let { if (it.isOk) it.value else null }

private fun isDid(value: String): Boolean {
    val parts = value.split(':')
    return value.startsWith("did:") && VcdmUris.isValid(value) && parts.size >= 3 && parts.none { it.isEmpty() } &&
        !value.contains('#') && !value.contains('?') && !value.contains('/')
}

private fun holderDidFromProof(
    verifiedHolderDid: String?,
    holderKeyId: String?,
    holderBindingKey: JsonElement?,
): IdkResult<String, IdkError> {
    verifiedHolderDid?.let { did ->
        if (!isDid(did)) {
            return Err(invalidPreparedCredential("the verified holder DID is not a DID; a DID-bound proof is required to bind the holder"))
        }
        return Ok(did)
    }
    // A DID kid that the proof verifier did not verify never falls back to another identifier.
    if (holderKeyId?.startsWith("did:") == true) {
        return Err(invalidPreparedCredential("the DID key id of the proof was not verified; a DID-bound proof is required to bind the holder"))
    }
    val key = holderBindingKey as? JsonObject
    val jwk = key?.let { runCatching { Jwk.fromJsonObject(it) }.getOrNull() }
    if (jwk == null) {
        return Err(invalidPreparedCredential("a DID-bound proof is required to bind the holder: the credential request proves no DID or key"))
    }
    val json = Json { encodeDefaults = false }
    val full = json.parseToJsonElement(json.encodeToString(Jwk.serializer(), jwk)) as JsonObject
    val canonical = buildJsonObject { full.forEach { (name, value) -> if (name in DID_JWK_PUBLIC_MEMBERS) put(name, value) } }
    if (!canonical.containsKey("kty")) {
        return Err(invalidPreparedCredential("a DID-bound proof is required to bind the holder: the proof key is not a public JWK"))
    }
    return Ok("did:jwk:" + json.encodeToString(JsonObject.serializer(), canonical).encodeToByteArray().encodeToBase64Url())
}

private val DID_JWK_PUBLIC_MEMBERS = setOf("kty", "crv", "x", "y", "n", "e")

/**
 * Sets `credentialSubject.id` of a prepared credential to the proven holder DID. The document must
 * carry exactly one credentialSubject object (as an object or a one-element array); an existing
 * `id` must equal the holder DID.
 */
internal fun bindPreparedHolder(
    prepared: JsonObject,
    holderDid: String,
): IdkResult<JsonObject, IdkError> {
    val raw = prepared["credentialSubject"]
    val subject =
        when (raw) {
            is JsonObject -> raw
            is JsonArray -> raw.singleOrNull() as? JsonObject
            else -> null
        } ?: return Err(invalidPreparedCredential("holder binding requires exactly one credentialSubject object"))
    val existing = subject["id"]
    if (existing != null) {
        val value = (existing as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (value != holderDid) {
            return Err(invalidPreparedCredential("credentialSubject.id must equal the holder DID proven at the credential request"))
        }
    }
    val bound = JsonObject(subject + ("id" to JsonPrimitive(holderDid)))
    return Ok(JsonObject(prepared + ("credentialSubject" to if (raw is JsonArray) JsonArray(listOf(bound)) else bound)))
}

private const val CREDENTIALS_NS = "https://www.w3.org/2018/credentials#"
private const val SECURITY_PROOF = "https://w3id.org/security#proof"

/**
 * Expands the prepared credential with JSON-LD (through the injected document loader) and checks the
 * server-controlled properties on the expanded top-level node, so that an extension context term
 * mapped onto a VCDM IRI cannot add a second issuer, status, proof, identifier, type or date:
 *
 * - `credentials#issuer` has exactly one value whose `@id` is [issuer];
 * - there is no `credentials#credentialStatus` and no `security#proof`;
 * - `@id` equals the document `id`, and is absent when the document has none;
 * - the `@type` set equals the expansion of [types];
 * - `credentials#validFrom`, `#validUntil`, `#issuanceDate` and `#expirationDate` have at most one
 *   value, equal to the date of the literal key of the same name that the date checks validated
 *   (VCDM 1.1 validates all four, VCDM 2.0 only `validFrom` and `validUntil`; an alias cannot supply
 *   the others).
 *
 * The whole expanded document is inspected, not only the top-level node, because in RDF every node
 * object with the credential's `@id` merges into the credential node. Every node found anywhere
 * (nested properties, `@included`, `@reverse`, `@list`, named graphs) whose `@id` equals the
 * credential id is merged into the credential node, and the checks above run on the merged node, so
 * a nested object cannot add a status, a second issuer, a type or a date. A top-level `@graph`, and a
 * `@reverse` property that is one of the server-controlled IRIs (issuer, credentialStatus, proof, the
 * four dates) on any node, are refused. Without a document id no node can merge with the
 * credential (its blank node is generated), so only the top-level node is checked.
 *
 * The IRIs are identical in the VCDM 1.1 and 2.0 contexts. A context that cannot be loaded, or any
 * other expansion failure, refuses the issuance.
 */
internal suspend fun checkPreparedExpansion(
    processor: JsonLdProcessor,
    prepared: JsonObject,
    types: List<String>,
    issuer: String,
    v11: Boolean,
): IdkResult<Unit, IdkError> {
    fun refuse(message: String) = Err(invalidPreparedCredential("JSON-LD expansion of the prepared credential: $message"))

    val expanded: JsonArray
    val expandedTypes: JsonArray
    try {
        expanded = processor.expand(prepared)
        expandedTypes =
            processor.expand(
                buildJsonObject {
                    put("@context", prepared["@context"]!!)
                    put("@type", JsonArray(types.map(::JsonPrimitive)))
                },
            )
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: Exception) {
        return refuse("expansion failed (${failure.message})")
    }
    val root = expanded.singleOrNull() as? JsonObject ?: return refuse("the document does not expand to exactly one node")
    if (root.containsKey("@graph")) return refuse("a top-level @graph is not allowed")

    val declaredId = (prepared["id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
    val nested = mutableListOf<JsonObject>()
    root.forEach { (_, value) -> collectNodeObjects(value, nested) }
    for (candidate in listOf(root) + nested) {
        val reverse = candidate["@reverse"] as? JsonObject ?: continue
        if (reverse.keys.any { it in SERVER_CONTROLLED_IRIS }) {
            return refuse("a @reverse property must not use a server-controlled IRI")
        }
    }
    val sameId = if (declaredId == null) emptyList() else nested.filter { (it["@id"] as? JsonPrimitive)?.takeIf { p -> p.isString }?.content == declaredId }
    val node = if (sameId.isEmpty()) root else mergeCredentialNodes(root, sameId)

    val issuers = node[CREDENTIALS_NS + "issuer"] as? JsonArray
    val issuerId = ((issuers?.singleOrNull() as? JsonObject)?.get("@id") as? JsonPrimitive)?.takeIf { it.isString }?.content
    if (issuerId != issuer) return refuse("issuer must be exactly one value, the configured issuer identifier")
    if (node.containsKey(CREDENTIALS_NS + "credentialStatus") || node.containsKey(SECURITY_PROOF)) {
        return refuse("credentialStatus and proof must be absent; the issuer adds them")
    }

    val expandedId = (node["@id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
    if (expandedId != declaredId) return refuse("the credential identifier must equal the document id")

    val expectedTypes = expandedTypeSet(expandedTypes.singleOrNull() as? JsonObject)
    val actualTypes = expandedTypeSet(node)
    if (actualTypes != expectedTypes) return refuse("the types must equal the expansion of credential_definition.type")

    val validatedDateKeys = if (v11) listOf("validFrom", "validUntil", "issuanceDate", "expirationDate") else listOf("validFrom", "validUntil")
    for (name in listOf("validFrom", "validUntil", "issuanceDate", "expirationDate")) {
        val values = node[CREDENTIALS_NS + name] as? JsonArray ?: continue
        if (values.size != 1) return refuse("$name must have at most one value")
        val actual = expandedInstant(values.single())
        val literal =
            prepared[name].takeIf { name in validatedDateKeys }
                ?.let { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                ?.let { runCatching { Instant.parse(it) }.getOrNull() }
        if (actual == null || literal == null || actual != literal) {
            return refuse("$name must equal the $name property of the document")
        }
    }
    return Ok(Unit)
}

private val SERVER_CONTROLLED_IRIS: Set<String> =
    setOf("issuer", "credentialStatus", "validFrom", "validUntil", "issuanceDate", "expirationDate").map { CREDENTIALS_NS + it }.toSet() + SECURITY_PROOF

/** Every node-like object below [element] (value objects excluded), through arrays and all keywords. */
private fun collectNodeObjects(
    element: JsonElement,
    out: MutableList<JsonObject>,
) {
    when (element) {
        is JsonArray -> element.forEach { collectNodeObjects(it, out) }
        is JsonObject -> {
            if (!element.containsKey("@value")) out.add(element)
            element.forEach { (_, value) -> collectNodeObjects(value, out) }
        }
        else -> Unit
    }
}

/** The credential node with the properties of every other node of the same `@id` merged in. */
private fun mergeCredentialNodes(
    root: JsonObject,
    others: List<JsonObject>,
): JsonObject {
    val merged = LinkedHashMap<String, MutableList<JsonElement>>()
    for (source in listOf(root) + others) {
        for ((key, value) in source) {
            if (key == "@id" || key == "@reverse" || key == "@included") continue
            merged.getOrPut(key) { mutableListOf() }.addAll(value as? JsonArray ?: listOf(value))
        }
    }
    return JsonObject(
        buildMap {
            root["@id"]?.let { put("@id", it) }
            merged.forEach { (key, values) -> put(key, JsonArray(values)) }
        },
    )
}

private fun expandedTypeSet(node: JsonObject?): Set<String> =
    (node?.get("@type") as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }.toSet()

private fun expandedInstant(value: JsonElement): Instant? =
    ((value as? JsonObject)?.get("@value") as? JsonPrimitive)?.takeIf { it.isString }?.content?.let { runCatching { Instant.parse(it) }.getOrNull() }
