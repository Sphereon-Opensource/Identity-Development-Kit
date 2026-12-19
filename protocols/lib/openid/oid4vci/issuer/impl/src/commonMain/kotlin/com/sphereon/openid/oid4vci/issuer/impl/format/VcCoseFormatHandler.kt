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

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.di.session.SessionScope
import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.WellKnownContexts
import com.sphereon.jsonld.WellKnownCredentialTypes
import com.sphereon.jsonld.command.JsonLdContextValidator
import com.sphereon.jsonld.command.JsonLdSchemaValidator
import com.sphereon.jsonld.command.ValidateJsonLdContextInput
import com.sphereon.jsonld.command.ValidateJsonLdSchemaInput
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcCose
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vc.common.vcdm.VcdmUris
import com.sphereon.openid.oid4vc.common.vcdm.VcdmVersion
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.common.model.signingAlgorithms
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCoseSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.statuslist.StatusListSpec
import com.sphereon.statuslist.spi.CredentialStatusEnricher
import com.sphereon.statuslist.spi.StatusClaimMergeTarget
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * `vc+cose` format handler: a VCDM 2.0 credential secured with COSE per W3C VC-JOSE-COSE section 3.3
 * (`application/vc+cose`). The VCDM 2.0 document is the attached payload of a COSE_Sign1.
 *
 * Pipeline on issuance, as for `vc+jwt` ([VcLdJsonJwtFormatHandler]):
 *
 * 1. Build the VCDM 2.0 credential body (`validFrom`/`validUntil`, no JWT claims).
 * 2. Validate its `@context` chain and its JSON Schema; failures abort issuance.
 * 3. Apply a governed transform, reserve and merge the status entry.
 * 4. Sign the document as a COSE_Sign1 with `typ` `application/vc+cose`, content type
 *    `application/vc` and the issuer key identifier in the protected header.
 *
 * The credential response value is the base64url of the COSE_Sign1 bytes ([VcCose.wireValue]).
 *
 * Holder binding: COSE has no JWT `cnf` claim here, so the proven holder DID is named as the credential
 * subject `id` (VCDM 2.0 section 4.8), exactly as for a prepared credential: the DID the proof verifier
 * verified, or the `did:jwk` of the verified proof key. An unverified DID `kid` is refused, and so is a
 * subject that already names another `id`, rather than issuing an unbound credential.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<CredentialFormatHandler>())
@OptIn(ExperimentalUuidApi::class)
class VcCoseFormatHandler(
    private val signer: IssuerCredentialSigner,
    private val contextValidator: JsonLdContextValidator,
    private val schemaValidator: JsonLdSchemaValidator,
    private val statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
) : CredentialFormatHandler {
    override val supportedFormat: String = CredentialFormat.VC_COSE.value
    override val mayDefer: Boolean = false

    override suspend fun canHandle(
        request: CredentialRequest,
        configuration: CredentialConfigurationSupported,
    ): Boolean = configuration.format == CredentialFormat.VC_COSE.value

    override suspend fun issueCredential(
        request: CredentialRequest,
        context: IssuanceContext,
    ): IdkResult<CredentialEnvelope, IdkError> = issueCredentialAt(Clock.System.now(), context)

    /** Internal deterministic seam used by tests to exercise validity periods. */
    internal suspend fun issueCredentialAt(
        now: Instant,
        context: IssuanceContext,
    ): IdkResult<CredentialEnvelope, IdkError> {
        refusePreparedCredential(context, supportedFormat)?.let { return Err(it) }
        if (context.credentialConfiguration.credentialDefinition?.context?.contains(VcdmProfiles.V1_1_CONTEXT) == true) {
            return Err(invalidVcdm("vc+cose carries VCDM 2.0; a credential definition with the VCDM 1.1 base context is not a vc+cose credential"))
        }
        val suppliedProperties = mergeVcdmIssuanceProperties(context, VcdmVersion.V2_0).getOrElse { return Err(it) }
        if (context.statusListBinding?.spec == StatusListSpec.TOKEN_STATUS_LIST) {
            return Err(invalidVcdm("VCDM 2.0 COSE credentials require a Bitstring Status List credentialStatus"))
        }
        val credentialTypes = vcdmCredentialTypes(context.credentialConfiguration.credentialDefinition?.type).getOrElse { return Err(it) }
        val primaryType = credentialTypes.firstOrNull { it != WellKnownCredentialTypes.VERIFIABLE_CREDENTIAL } ?: credentialTypes.first()
        val validFrom = context.validFrom ?: now
        val validUntil = context.validUntil ?: context.expirationInDays?.let { days ->
            Instant.fromEpochSeconds(validFrom.epochSeconds + days.toLong() * SECONDS_PER_DAY)
        }
        if (context.credentialSubjects.isNotEmpty() && context.attributes.isNotEmpty()) {
            return Err(invalidVcdm("credentialSubjects and attributes cannot both be supplied"))
        }
        context.credentialId?.let {
            if (!VcdmUris.isValid(it)) return Err(invalidVcdmIdentifier("credentialId must be a URI"))
        }
        // Only a proven holder is bound: the DID the proof verifier verified, or the did:jwk of the verified proof key.
        // An unverified DID kid is refused; a request without any proof issues an unbound credential.
        val provesHolder =
            context.holderDid != null || context.verifiedHolderDid != null || context.holderBindingKey != null ||
                context.holderKeyId?.startsWith("did:") == true
        val holderDid = if (provesHolder) holderDidFromProof(context).getOrElse { return Err(it) } else null
        val credentialSubjects =
            bindHolderSubject(context.credentialSubjects.ifEmpty { listOf(JsonObject(context.attributes)) }, holderDid)
                .getOrElse { return Err(it) }
        val credentialIssuer = credentialIssuerIdentifier(context).getOrElse { return Err(it) }

        // Validate all caller-controlled properties before reserving a status entry.
        val builtVcBody =
            buildVcBody(
                credentialTypes = credentialTypes,
                issuer = credentialIssuer,
                credentialSubjects = credentialSubjects,
                validFrom = validFrom,
                validUntil = validUntil,
                extraContexts = context.credentialConfiguration.credentialDefinition?.context?.filter { it.isNotBlank() }.orEmpty(),
                properties = suppliedProperties,
            )
        validateContextChain(builtVcBody).getOrElse { return Err(it) }
        validateAgainstSchema(builtVcBody, primaryType).getOrElse { return Err(it) }

        val governedTransformer = context.governedCredentialTransformer
        val unsignedVcBody =
            applyGovernedVcdmTransform(
                transformer = governedTransformer,
                unsigned =
                    if (governedTransformer != null && context.credentialId != null) {
                        JsonObject(builtVcBody + ("id" to JsonPrimitive(context.credentialId!!)))
                    } else {
                        builtVcBody
                    },
                context = context,
                issuer = credentialIssuer,
                now = now,
                errorCode = "invalid_vcdm_credential",
            ) { document ->
                validateVcdm2Document(document).getOrElse { return@applyGovernedVcdmTransform Err(it) }
                validateContextChain(document).getOrElse { return@applyGovernedVcdmTransform Err(it) }
                validateAgainstSchema(document, primaryType)
            }.getOrElse { return Err(it) }
        // The transformer must not undo the holder binding.
        if (holderDid != null && !namesSubject(unsignedVcBody, holderDid)) {
            return Err(invalidVcdm("the governed transform removed the credential subject id that binds the holder"))
        }

        val statusEnricher = statusEnricherProvider?.invoke()
        val reservedStatus = reserveCredentialStatus(statusEnricher, context).getOrElse { return Err(it) }
        var statusBound = reservedStatus == null
        try {
            if (reservedStatus?.mergeTarget != null && reservedStatus.mergeTarget != StatusClaimMergeTarget.VC_CREDENTIAL_STATUS) {
                return Err(invalidVcdm("VCDM 2.0 COSE credentials require a credentialStatus-compatible status list"))
            }
            val credentialId = context.credentialId ?: reservedStatus?.let { "urn:uuid:${Uuid.random()}" }
            val vcBody =
                if (credentialId != null || reservedStatus != null) {
                    val statusProperties: Map<String, JsonElement> =
                        reservedStatus?.let { mapOf("credentialStatus" to it.claim) } ?: emptyMap()
                    JsonObject(unsignedVcBody + mapOf("id" to JsonPrimitive(checkNotNull(credentialId))) + statusProperties)
                } else {
                    unsignedVcBody
                }
            if (credentialId != null || reservedStatus != null) {
                validateAgainstSchema(vcBody, primaryType).getOrElse { return Err(it) }
            }
            validateVcdm2Document(vcBody).getOrElse { return Err(it) }

            val keyAlias = context.requireSigningKeyName().getOrElse { return Err(it) }
            val signed =
                withFinalClaimsAttestationPermit(
                    context = context,
                    format = supportedFormat,
                    finalClaimsByPath = extractFinalClaimsByPath(vcBody),
                ) {
                    signer.signCoseCredential(
                        IssuerCoseSigningRequest(
                            key = IssuerSigningKey(context.credentialConfigurationId, keyAlias, context.signingKeyMode, context.signingVerificationMethodId, context.signingX5c),
                            payload = vcBody,
                            typ = VcCose.MEDIA_TYPE,
                            contentType = VcCose.CONTENT_TYPE,
                            configuredSignatureAlgorithm =
                                context.credentialConfiguration.signingAlgorithms.firstOrNull()
                                    ?.let { runCatching { SignatureAlgorithm.fromJose(it) }.getOrNull() },
                        ),
                    )
                }.getOrElse { return Err(it) }
            reservedStatus?.let { reserved ->
                checkNotNull(statusEnricher)
                    .bind(reserved.handle, credentialId = credentialId, credentialHash = null)
                    .getOrElse { return Err(it) }
            }
            statusBound = true
            return Ok(
                CredentialEnvelope(
                    credential = JsonPrimitive(VcCose.wireValue(signed)),
                    format = context.credentialConfiguration.format,
                ),
            )
        } finally {
            if (!statusBound && reservedStatus != null) {
                try {
                    withContext(NonCancellable) { checkNotNull(statusEnricher).cancel(reservedStatus.handle) }
                } catch (_: Exception) {
                    // Cleanup must never replace the validation/signing/bind error that caused it.
                }
            }
        }
    }

    private fun bindHolderSubject(
        subjects: List<JsonObject>,
        holderDid: String?,
    ): IdkResult<List<JsonObject>, IdkError> {
        if (holderDid == null) return Ok(subjects)
        if (subjects.size != 1) {
            return Err(invalidVcdm("vc+cose binds the holder through one credentialSubject.id; ${subjects.size} subjects were supplied"))
        }
        val subject = subjects.single()
        return when (val id = subject["id"]) {
            null -> Ok(listOf(JsonObject(mapOf("id" to JsonPrimitive(holderDid)) + subject)))
            is JsonPrimitive ->
                if (id.isString && id.content == holderDid) {
                    Ok(subjects)
                } else {
                    Err(invalidVcdm("vc+cose binds the holder through credentialSubject.id, which already names another identifier"))
                }
            else -> Err(invalidVcdm("credentialSubject.id must be a string"))
        }
    }

    private fun namesSubject(document: JsonObject, holderDid: String): Boolean {
        val subjects = when (val subject = document["credentialSubject"]) {
            is JsonObject -> listOf(subject)
            is JsonArray -> subject.filterIsInstance<JsonObject>()
            else -> emptyList()
        }
        return subjects.any { (it["id"] as? JsonPrimitive)?.takeIf { id -> id.isString }?.content == holderDid }
    }

    private suspend fun validateContextChain(vcBody: JsonObject): IdkResult<Unit, IdkError> {
        val verdict = contextValidator.validate(ValidateJsonLdContextInput(context = vcBody["@context"] ?: JsonArray(emptyList())))
        return if (verdict.isErr) Err(IdkError.fromDTO(verdict.error)) else Ok(Unit)
    }

    /** Unknown types (no bundled schema) are a soft pass, as for `vc+jwt`. */
    private suspend fun validateAgainstSchema(
        vcBody: JsonObject,
        primaryType: String,
    ): IdkResult<Unit, IdkError> {
        val verdict = schemaValidator.validate(ValidateJsonLdSchemaInput(payload = vcBody, credentialType = primaryType))
        return when {
            verdict.isOk -> Ok(Unit)
            verdict.error is JsonLdError.NoSchemaRegistered -> Ok(Unit)
            else -> Err(IdkError.fromDTO(verdict.error))
        }
    }

    /** OID4VCI 1.0 §14.4: a DID-signed credential names the signing DID as issuer; other modes the HTTPS identifier. */
    private suspend fun credentialIssuerIdentifier(context: IssuanceContext): IdkResult<String, IdkError> {
        if (context.signingKeyMode !is SigningKeyMode.Did) return Ok(context.issuerIdentifier)
        context.requireSigningKeyName().getOrElse { return Err(it) }
        val selected =
            context.signingVerificationMethodId
                ?: return Err(
                    IdkError.fromString(
                        code = "invalid_signing_verification_method",
                        message = "DID signing requires an exact assertionMethod verification method",
                    ),
                )
        return didOfVerificationMethod(selected)
    }

    private fun buildVcBody(
        credentialTypes: List<String>,
        issuer: String,
        credentialSubjects: List<JsonObject>,
        validFrom: Instant,
        validUntil: Instant?,
        extraContexts: List<String>,
        properties: JsonObject,
    ): JsonObject =
        buildJsonObject {
            putJsonArray("@context") {
                add(JsonPrimitive(WellKnownContexts.VCDM_2_0))
                extraContexts.filter { it != WellKnownContexts.VCDM_2_0 }.forEach { add(JsonPrimitive(it)) }
            }
            putJsonArray("type") { credentialTypes.forEach { add(JsonPrimitive(it)) } }
            put("issuer", issuer)
            put("validFrom", validFrom.toString())
            validUntil?.let { put("validUntil", it.toString()) }
            properties.forEach { (name, value) -> put(name, value) }
            put("credentialSubject", if (credentialSubjects.size == 1) credentialSubjects.single() else JsonArray(credentialSubjects))
        }

    private companion object {
        const val SECONDS_PER_DAY = 24L * 60L * 60L
    }
}

private fun invalidVcdm(message: String): IdkError =
    IdkError.fromString(code = "invalid_vcdm_credential", message = message)

private fun invalidVcdmIdentifier(message: String): IdkError =
    IdkError.fromString(code = "invalid_vcdm_identifier", message = message)
