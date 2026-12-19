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
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.di.session.SessionScope
import com.sphereon.jsonld.JsonLdError
import com.sphereon.jsonld.WellKnownContexts
import com.sphereon.jsonld.WellKnownCredentialTypes
import com.sphereon.jsonld.command.JsonLdContextValidator
import com.sphereon.jsonld.command.JsonLdSchemaValidator
import com.sphereon.jsonld.command.ValidateJsonLdContextInput
import com.sphereon.jsonld.command.ValidateJsonLdSchemaInput
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vc.common.vcdm.VcdmUris
import com.sphereon.openid.oid4vc.common.vcdm.VcdmVersion
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SdPolicy
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.InSessionIssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerKeyIdResolver
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSdJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.sdjwt.IssueSdJwtResult
import com.sphereon.sdjwt.SdJwtService
import com.sphereon.sdjwt.dsl.SdJwtPayload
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
import kotlinx.serialization.json.putJsonObject
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * `vc+sd-jwt` format handler: a VCDM 2.0 credential secured with SD-JWT (RFC 9901) as defined by W3C
 * "Securing Verifiable Credentials using JOSE and COSE" section 3.2.1 (media type `application/vc+sd-jwt`).
 *
 * The VCDM 2.0 credential document is the input JWT Claims Set, exactly as for `vc+jwt`, and is then issued as an SD-JWT:
 * an issuer-signed JWT whose selectively disclosable claims are replaced by `_sd` digests, serialized as
 * `<jwt>~<disclosure>~...~`. The JWT header carries `typ: vc+sd-jwt` and `cty: vc`.
 *
 * This is not IETF SD-JWT VC (`dc+sd-jwt`, [SdJwtVcFormatHandler]): there is no `vct` claim, the `typ` differs and the
 * claims are the VCDM document. The existing SD-JWT issuance library does the digest and disclosure work.
 *
 * Which claims are selectively disclosable: the same [IssuanceContext.sdPolicies] the `dc+sd-jwt` handler consumes, applied
 * to the claim paths of the credential subject. A policy key is the dotted path of a claim relative to `credentialSubject`
 * (`name`, `address.street`), as the credential design binds claim paths to the subject. A top-level subject claim with no
 * policy is selectively disclosable, like a `dc+sd-jwt` attribute, except the subject `id` and `type`. A nested claim is
 * disclosable only when a policy says so and its parent is disclosed in the clear. Array values are disclosed or hidden as
 * a whole. [SdPolicy.NEVER_DISCLOSED] omits the claim, as in `dc+sd-jwt`.
 *
 * Nothing outside `credentialSubject` is ever selectively disclosable: `@context`, `type`, `issuer`, `id`, `validFrom`,
 * `validUntil`, `credentialStatus` and every other document-level property stay in the signed JWT payload, as do the
 * issuer-authoritative `iss`, `jti`, `iat`, `exp` and the holder binding `cnf`.
 *
 * Pipeline: build the VCDM 2.0 document, validate its `@context` chain and schema, apply the governed profile transform
 * ([applyGovernedVcdmTransform]), reserve a Bitstring Status List entry (`credentialStatus` of the document, as for `vc+jwt`),
 * merge the JWT claims, validate the complete payload, choose the disclosable paths and issue the SD-JWT.
 *
 * VCDM 1.1 is not carried: a credential definition with the VCDM 1.1 base context is refused.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<CredentialFormatHandler>())
@OptIn(ExperimentalUuidApi::class)
class VcSdJwtFormatHandler(
    private val signer: IssuerCredentialSigner,
    private val contextValidator: JsonLdContextValidator,
    private val schemaValidator: JsonLdSchemaValidator,
    private val statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
) : CredentialFormatHandler {
    /** Signs in the caller's own session with the given services; for composition outside a graph. */
    constructor(
        sdJwtService: SdJwtService,
        kms: KeyManagerService,
        issuerKeyIdResolver: IssuerKeyIdResolver,
        contextValidator: JsonLdContextValidator,
        schemaValidator: JsonLdSchemaValidator,
        statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
    ) : this(
        InSessionIssuerCredentialSigner.of(sdJwtService = sdJwtService, kms = kms, issuerKeyIdResolver = issuerKeyIdResolver),
        contextValidator,
        schemaValidator,
        statusEnricherProvider,
    )

    override val supportedFormat: String = CredentialFormat.W3C_VC_SD_JWT.value
    override val mayDefer: Boolean = false

    override suspend fun canHandle(
        request: CredentialRequest,
        configuration: CredentialConfigurationSupported,
    ): Boolean = configuration.format == CredentialFormat.W3C_VC_SD_JWT.value

    override suspend fun issueCredential(
        request: CredentialRequest,
        context: IssuanceContext,
    ): IdkResult<CredentialEnvelope, IdkError> = issueCredentialAt(Clock.System.now(), request, context)

    /** Internal deterministic seam used by tests. */
    @Suppress("UNUSED_PARAMETER")
    internal suspend fun issueCredentialAt(
        now: Instant,
        request: CredentialRequest,
        context: IssuanceContext,
    ): IdkResult<CredentialEnvelope, IdkError> {
        refusePreparedCredential(context, supportedFormat)?.let { return Err(it) }
        if (context.credentialConfiguration.credentialDefinition?.context?.contains(VcdmProfiles.V1_1_CONTEXT) == true) {
            return Err(invalidVcdm("vc+sd-jwt carries VCDM 2.0; a credential definition with the VCDM 1.1 base context is not issued under this format"))
        }
        val suppliedProperties = mergeVcdmIssuanceProperties(context, VcdmVersion.V2_0).getOrElse { return Err(it) }
        if (context.statusListBinding?.spec == StatusListSpec.TOKEN_STATUS_LIST) {
            return Err(invalidVcdm("VCDM 2.0 SD-JWT credentials require a Bitstring Status List credentialStatus"))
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
        val credentialSubjects = context.credentialSubjects.ifEmpty { listOf(JsonObject(context.attributes)) }
        val credentialIssuer = credentialIssuerIdentifier(context).getOrElse { return Err(it) }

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
                extraProtectedKeys = JWT_REGISTERED_CLAIM_KEYS,
            ) { document ->
                validateVcdm2Document(document).getOrElse { return@applyGovernedVcdmTransform Err(it) }
                validateContextChain(document).getOrElse { return@applyGovernedVcdmTransform Err(it) }
                validateAgainstSchema(document, primaryType)
            }.getOrElse { return Err(it) }

        val statusEnricher = statusEnricherProvider?.invoke()
        val reservedStatus = reserveCredentialStatus(statusEnricher, context).getOrElse { return Err(it) }
        var statusBound = reservedStatus == null
        try {
            if (reservedStatus?.mergeTarget != null && reservedStatus.mergeTarget != StatusClaimMergeTarget.VC_CREDENTIAL_STATUS) {
                return Err(invalidVcdm("VCDM 2.0 SD-JWT credentials require a credentialStatus-compatible status list"))
            }
            val credentialId = context.credentialId ?: reservedStatus?.let { "urn:uuid:${Uuid.random()}" }
            val vcBody =
                if (credentialId != null || reservedStatus != null) {
                    JsonObject(
                        unsignedVcBody +
                            mapOf("id" to JsonPrimitive(checkNotNull(credentialId))) +
                            (reservedStatus?.let { mapOf("credentialStatus" to it.claim) } ?: emptyMap()),
                    )
                } else {
                    unsignedVcBody
                }
            if (credentialId != null || reservedStatus != null) {
                validateAgainstSchema(vcBody, primaryType).getOrElse { return Err(it) }
            }

            val claims = buildClaims(vcBody, context, credentialIssuer, now, credentialId)
            validateVcdm2JwtPayload(claims).getOrElse { return Err(it) }
            val selection = vcdmSelectiveDisclosure(claims, context.sdPolicies).getOrElse { return Err(it) }
            val issued =
                withFinalClaimsAttestationPermit(
                    context = context,
                    format = supportedFormat,
                    finalClaimsByPath = extractFinalClaimsByPath(vcBody),
                ) {
                    issueSdJwt(selection, context)
                }.getOrElse { return Err(it) }
            reservedStatus?.let { reserved ->
                checkNotNull(statusEnricher)
                    .bind(reserved.handle, credentialId = credentialId, credentialHash = null)
                    .getOrElse { return Err(it) }
            }
            statusBound = true
            return Ok(CredentialEnvelope(credential = JsonPrimitive(issued.sdJwt), format = context.credentialConfiguration.format))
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

    private suspend fun validateContextChain(vcBody: JsonObject): IdkResult<Unit, IdkError> {
        val verdict = contextValidator.validate(ValidateJsonLdContextInput(context = vcBody["@context"] ?: JsonArray(emptyList())))
        if (verdict.isErr) return Err(IdkError.fromDTO(verdict.error))
        return Ok(Unit)
    }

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
                for (ctx in extraContexts) if (ctx != WellKnownContexts.VCDM_2_0) add(JsonPrimitive(ctx))
            }
            putJsonArray("type") { credentialTypes.forEach { add(JsonPrimitive(it)) } }
            put("issuer", issuer)
            put("validFrom", validFrom.toString())
            validUntil?.let { put("validUntil", it.toString()) }
            properties.forEach { (name, value) -> put(name, value) }
            put("credentialSubject", if (credentialSubjects.size == 1) credentialSubjects.single() else JsonArray(credentialSubjects))
        }

    /** The VCDM document at the root of the claims set, plus the issuer-authoritative JWT claims and the holder binding. */
    private fun buildClaims(
        vcBody: JsonObject,
        context: IssuanceContext,
        credentialIssuer: String,
        now: Instant,
        credentialId: String?,
    ): JsonObject =
        buildJsonObject {
            for ((k, v) in vcBody) put(k, v)
            put("iss", credentialIssuer)
            credentialId?.let { put("jti", it) }
            // Rounded to the hour (RFC 9901 section 10.1), like the dc+sd-jwt handler, so credentials issued together do not
            // share a precise issuance instant.
            val iat =
                roundedCredentialIssuanceEpochSeconds(
                    nowEpochSeconds = now.epochSeconds,
                    issuanceClockSkewInSeconds = context.issuanceClockSkewInSeconds,
                )
            put("iat", iat)
            context.expirationInDays?.let { days ->
                val signatureStart = context.validFrom?.epochSeconds ?: now.epochSeconds
                put("exp", maxOf(iat, signatureStart + days.toLong() * SECONDS_PER_DAY))
            }
            // cnf carries exactly one of kid (DID verification method URL) or jwk.
            context.holderBindingKey?.let { key ->
                val didKid = context.holderKeyId?.takeIf { it.startsWith("did:") }
                putJsonObject("cnf") {
                    if (didKid != null) put("kid", JsonPrimitive(didKid)) else put("jwk", key)
                }
            }
        }

    private suspend fun issueSdJwt(
        selection: VcdmSdSelection,
        context: IssuanceContext,
    ): IdkResult<IssueSdJwtResult, IdkError> {
        val keyAlias = context.requireSigningKeyName().getOrElse { return Err(it) }
        return signer.issueSdJwtCredential(
            IssuerSdJwtSigningRequest(
                key = IssuerSigningKey(context.credentialConfigurationId, keyAlias, context.signingKeyMode, context.signingVerificationMethodId, context.signingX5c),
                baseProtectedHeader =
                    buildJsonObject {
                        put("typ", JsonPrimitive(CredentialFormat.W3C_VC_SD_JWT.value))
                        put("cty", JsonPrimitive("vc"))
                    },
                payload = SdJwtPayload(claims = selection.claims, sdClaims = selection.sdClaims),
            ),
        )
    }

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

    private companion object {
        const val SECONDS_PER_DAY = 24L * 60L * 60L
    }
}

/** The claims set to issue and the dotted paths (as the SD-JWT issuer reads them) that become disclosures. */
internal data class VcdmSdSelection(
    val claims: JsonObject,
    val sdClaims: Set<String>,
)

/** Subject claims that identify the subject or its type and are disclosed unless a policy explicitly says otherwise. */
private val SUBJECT_CLAIMS_DISCLOSED_BY_DEFAULT: Set<String> = setOf("id", "type")

/**
 * Decides the selectively disclosable paths of a VCDM claims set. Only claims below `credentialSubject` are ever candidates;
 * see [VcSdJwtFormatHandler] for the policy rules. Returns the claims set with [SdPolicy.NEVER_DISCLOSED] claims removed.
 */
internal fun vcdmSelectiveDisclosure(
    claims: JsonObject,
    policies: Map<String, SdPolicy>,
): IdkResult<VcdmSdSelection, IdkError> {
    val sdPaths = mutableSetOf<String>()
    val subject = claims["credentialSubject"] ?: return Err(invalidVcdm("credentialSubject is required"))
    val rewritten: JsonElement =
        when (subject) {
            is JsonObject -> walkSubject(subject, "credentialSubject", policies, sdPaths).getOrElse { return Err(it) }
            is JsonArray ->
                JsonArray(
                    subject.mapIndexed { index, element ->
                        val obj = element as? JsonObject ?: return Err(invalidVcdm("credentialSubject entries must be objects"))
                        walkSubject(obj, "credentialSubject.$index", policies, sdPaths).getOrElse { return Err(it) }
                    },
                )
            else -> return Err(invalidVcdm("credentialSubject must be an object or an array of objects"))
        }
    return Ok(VcdmSdSelection(JsonObject(claims + ("credentialSubject" to rewritten)), sdPaths))
}

private fun walkSubject(
    subject: JsonObject,
    documentPath: String,
    policies: Map<String, SdPolicy>,
    sdPaths: MutableSet<String>,
): IdkResult<JsonObject, IdkError> = walk(subject, documentPath, "", policies, sdPaths)

private fun walk(
    obj: JsonObject,
    documentPath: String,
    relativePath: String,
    policies: Map<String, SdPolicy>,
    sdPaths: MutableSet<String>,
): IdkResult<JsonObject, IdkError> {
    val result = mutableMapOf<String, JsonElement>()
    for ((name, value) in obj) {
        // Paths are dotted, so a dot inside a claim name would make two different claims share one path.
        if (name.contains('.')) {
            return Err(invalidVcdm("credentialSubject claim names must not contain '.' when selective disclosure is applied: $name"))
        }
        val relative = if (relativePath.isEmpty()) name else "$relativePath.$name"
        val policy =
            policies[relative]
                ?: if (relativePath.isEmpty() && name !in SUBJECT_CLAIMS_DISCLOSED_BY_DEFAULT) SdPolicy.SELECTIVELY_DISCLOSABLE else null
        when (policy) {
            SdPolicy.NEVER_DISCLOSED -> Unit
            SdPolicy.SELECTIVELY_DISCLOSABLE -> {
                sdPaths += "$documentPath.$name"
                result[name] = value
            }
            SdPolicy.ALWAYS_DISCLOSED, null ->
                result[name] =
                    if (value is JsonObject) {
                        walk(value, "$documentPath.$name", relative, policies, sdPaths).getOrElse { return Err(it) }
                    } else {
                        value
                    }
        }
    }
    return Ok(JsonObject(result))
}

private fun invalidVcdm(message: String): IdkError = IdkError.fromString(code = "invalid_vcdm_credential", message = message)

private fun invalidVcdmIdentifier(message: String): IdkError = IdkError.fromString(code = "invalid_vcdm_identifier", message = message)
