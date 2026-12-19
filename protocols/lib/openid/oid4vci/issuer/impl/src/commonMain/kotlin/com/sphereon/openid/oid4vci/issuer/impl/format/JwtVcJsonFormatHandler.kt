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
import com.sphereon.crypto.core.sign.SignatureService
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vc.common.vcdm.VcdmUris
import com.sphereon.openid.oid4vc.common.vcdm.VcdmVersion
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.InSessionIssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerJwtSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerKeyIdResolver
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.statuslist.spi.CredentialStatusEnricher
import com.sphereon.statuslist.spi.ReservedStatus
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * JWT VC JSON format handler (`jwt_vc_json`, OID4VCI 1.0 Appendix A.1.1): a VCDM 1.1 credential as a JWT,
 * without JSON-LD processing.
 *
 * Issues W3C Verifiable Credentials as JWTs using [SignatureService].
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<CredentialFormatHandler>())
class JwtVcJsonFormatHandler(
    signer: IssuerCredentialSigner,
    statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
) : Vcdm11JwtFormatHandler(signer, statusEnricherProvider, CredentialFormat.JWT_VC_JSON) {
    /** Signs in the caller's own session with the given services; for composition outside a graph. */
    constructor(
        signatureService: SignatureService,
        kms: KeyManagerService,
        issuerKeyIdResolver: IssuerKeyIdResolver,
        statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
    ) : this(
        InSessionIssuerCredentialSigner.of(signatureService = signatureService, kms = kms, issuerKeyIdResolver = issuerKeyIdResolver),
        statusEnricherProvider,
    )

    override fun credentialContexts(context: IssuanceContext): IdkResult<List<String>, IdkError> = Ok(listOf(VCDM_1_1_CONTEXT))
}

/**
 * JWT VC JSON-LD format handler (`jwt_vc_json-ld`, OID4VCI 1.0 Appendix A.1.3): the VCDM 1.1 JWT encoding with
 * JSON-LD processing.
 *
 * The credential is encoded exactly as for `jwt_vc_json`: the VCDM 1.1 document travels in the `vc` claim and the
 * registered JWT claims map to the VCDM 1.1 properties. What differs is the credential definition: metadata and
 * authorization follow `ldp_vc` (A.1.2.2 and A.1.2.3), so `credential_definition.@context` is required and lists the
 * JSON-LD contexts of the document, starting with the VCDM 1.1 base context. A VCDM 2.0 context is refused; a
 * VCDM 2.0 JWT is issued under `vc+jwt` by [VcLdJsonJwtFormatHandler].
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<CredentialFormatHandler>())
class JwtVcJsonLdFormatHandler(
    signer: IssuerCredentialSigner,
    statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
) : Vcdm11JwtFormatHandler(signer, statusEnricherProvider, CredentialFormat.JWT_VC_JSON_LD) {
    /** Signs in the caller's own session with the given services; for composition outside a graph. */
    constructor(
        signatureService: SignatureService,
        kms: KeyManagerService,
        issuerKeyIdResolver: IssuerKeyIdResolver,
        statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
    ) : this(
        InSessionIssuerCredentialSigner.of(signatureService = signatureService, kms = kms, issuerKeyIdResolver = issuerKeyIdResolver),
        statusEnricherProvider,
    )

    override fun credentialContexts(context: IssuanceContext): IdkResult<List<String>, IdkError> {
        val contexts =
            context.credentialConfiguration.credentialDefinition?.context
                ?: return Err(invalidJsonLdDefinition("credential_definition.@context is required for jwt_vc_json-ld"))
        if (contexts.isEmpty() || contexts.any { it.isBlank() || !VcdmUris.isValid(it) }) {
            return Err(invalidJsonLdDefinition("credential_definition.@context must be a non-empty list of IRIs"))
        }
        if (VCDM_2_0_CONTEXT in contexts) {
            return Err(
                invalidJsonLdDefinition(
                    "jwt_vc_json-ld carries VCDM 1.1; a credential definition with the VCDM 2.0 base context is issued as vc+jwt",
                ),
            )
        }
        if (contexts.first() != VCDM_1_1_CONTEXT || contexts.count { it == VCDM_1_1_CONTEXT } != 1) {
            return Err(invalidJsonLdDefinition("credential_definition.@context must start with the VCDM 1.1 base context $VCDM_1_1_CONTEXT"))
        }
        return Ok(contexts)
    }

    private fun invalidJsonLdDefinition(message: String): IdkError = IdkError.fromString(code = "invalid_vcdm_credential", message = message)
}

private const val VCDM_1_1_CONTEXT = "https://www.w3.org/2018/credentials/v1"
private const val VCDM_2_0_CONTEXT = "https://www.w3.org/ns/credentials/v2"

/**
 * The VCDM 1.1 JWT encoding shared by `jwt_vc_json` and `jwt_vc_json-ld`: the credential is the `vc` claim of the JWT
 * and the registered claims (`iss`, `sub`, `jti`, `nbf`, `iat`, `exp`) map to the VCDM 1.1 properties. The two formats
 * differ only in the JSON-LD contexts of the document, which a subclass supplies through [credentialContexts].
 */
@OptIn(ExperimentalUuidApi::class)
abstract class Vcdm11JwtFormatHandler protected constructor(
    private val signer: IssuerCredentialSigner,
    private val statusEnricherProvider: Provider<CredentialStatusEnricher>?,
    private val format: CredentialFormat,
) : CredentialFormatHandler {
    override val supportedFormat: String = format.value
    override val mayDefer: Boolean = false

    /** The ordered `@context` of the unsigned document, before the status vocabulary is appended when a status list is bound. */
    protected abstract fun credentialContexts(context: IssuanceContext): IdkResult<List<String>, IdkError>

    override suspend fun canHandle(
        request: CredentialRequest,
        configuration: CredentialConfigurationSupported,
    ): Boolean = configuration.format == format.value

    override suspend fun issueCredential(
        request: CredentialRequest,
        context: IssuanceContext,
    ): IdkResult<CredentialEnvelope, IdkError> {
        refusePreparedCredential(context, supportedFormat)?.let { return Err(it) }
        val baseContexts = credentialContexts(context).getOrElse { return Err(it) }
        val credentialTypes =
            vcdmCredentialTypes(context.credentialConfiguration.credentialDefinition?.type)
                .getOrElse { return Err(it) }
        val suppliedProperties =
            mergeVcdmIssuanceProperties(context, VcdmVersion.V1_1)
                .getOrElse { return Err(it) }
        if (context.credentialSubjects.isNotEmpty() && context.attributes.isNotEmpty()) {
            return Err(
                IdkError.fromString(
                    code = "invalid_vcdm_credential",
                    message = "credentialSubjects and attributes cannot both be supplied",
                ),
            )
        }
        context.credentialId?.let {
            if (!VcdmUris.isValid(it)) {
                return Err(IdkError.fromString(code = "invalid_vcdm_identifier", message = "credentialId must be a URI"))
            }
        }
        val credentialSubjects = context.credentialSubjects.ifEmpty { listOf(JsonObject(context.attributes)) }
        if (credentialSubjects.size != 1) {
            return Err(
                IdkError.fromString(
                    code = "invalid_vcdm_credential",
                    message = "VCDM 1.1 $supportedFormat requires exactly one credentialSubject object",
                ),
            )
        }
        // Cryptographic Holder Binding (OID4VCI 1.0 section 8.1, OID4VP 1.0): VCDM 1.1 JWTs define no
        // `cnf`; the only binding is the subject identifier, `sub` = `credentialSubject.id`
        // (VCDM 1.1 section 6.3.1). The proof's key must therefore be a DID verification method
        // (OID4VCI Appendix A.1.1 binds jwt_vc_json to DIDs), and that DID becomes the subject.
        val credentialSubject = holderBoundCredentialSubject(credentialSubjects.single(), context, supportedFormat).getOrElse { return Err(it) }

        val now = Clock.System.now()
        val nowEpochSeconds = now.epochSeconds
        val validityStart = context.validFrom ?: Instant.fromEpochSeconds(nowEpochSeconds)
        val validityEnd = context.validUntil ?: context.expirationInDays?.let { days ->
            Instant.fromEpochSeconds(validityStart.epochSeconds + days.toLong() * 24L * 60L * 60L)
        }
        // NumericDate has second precision. Use that same instant for the semantic issuanceDate
        // so the mandatory VCDM 1.1 nbf mapping is exact rather than approximately equal.
        val issuanceInstant = Instant.fromEpochSeconds(validityStart.epochSeconds)

        // The complete unsigned VCDM 1.1 document, as it is wrapped into the JWT `vc` claim.
        fun buildVcDocument(issuerId: String, id: String?, status: ReservedStatus?): JsonObject =
            buildJsonObject {
                putJsonArray("@context") {
                    baseContexts.forEach { add(JsonPrimitive(it)) }
                    if (status != null && STATUS_CONTEXT !in baseContexts) add(JsonPrimitive(STATUS_CONTEXT))
                }
                putJsonArray("type") {
                    credentialTypes.forEach { add(JsonPrimitive(it)) }
                }
                put("issuer", issuerId)
                put("issuanceDate", issuanceInstant.toString())
                validityEnd?.let { put("expirationDate", it.toString()) }
                id?.let { put("id", it) }
                suppliedProperties.forEach { (name, value) -> put(name, value) }
                status?.let { put("credentialStatus", it.claim) }
                put("credentialSubject", credentialSubject)
            }

        // A governed profile may rewrite the unsigned VCDM document before it is wrapped into the JWT. This runs before
        // the status entry is reserved, so a refused transform consumes no allocation; the nbf/iat/exp/jti/sub claims are
        // derived afterwards from the issuance's own values and from the (unchanged) credentialSubject.id.
        val governedTransformer = context.governedCredentialTransformer
        val governedIdentity =
            if (governedTransformer != null) resolveSigningIdentity(context).getOrElse { return Err(it) } else null
        val governedDocument: JsonObject? =
            if (governedTransformer != null) {
                val unsignedDocument = buildVcDocument(checkNotNull(governedIdentity).credentialIssuer, context.credentialId, null)
                validateVcdm11Document(unsignedDocument).getOrElse { return Err(it) }
                applyGovernedVcdmTransform(
                    transformer = governedTransformer,
                    unsigned = unsignedDocument,
                    context = context,
                    issuer = governedIdentity.credentialIssuer,
                    now = now,
                    errorCode = "invalid_vcdm_credential",
                    extraCheck = { before, after -> checkTransformKeepsSingleSubjectId(before, after, supportedFormat) },
                ) { validateVcdm11Document(it) }.getOrElse { return Err(it) }
            } else {
                null
            }

        // Pre-sign: reserve a status-list entry (if configured) so its `credentialStatus` reference
        // is embedded into the signed credential.
        val statusEnricher = statusEnricherProvider?.invoke()
        val reservedStatus =
            reserveCredentialStatus(statusEnricher, context).getOrElse { return Err(it) }
        var statusBound = reservedStatus == null
        try {
        // VCDM credential identifiers are URIs. Use the same URI for the semantic VC id, the JWT
        // jti mapping, and the status-store binding so all three identify the issued credential.
        val credentialId = context.credentialId ?: reservedStatus?.let { "urn:uuid:${Uuid.random()}" }

        // Server-resolved signing key; a credential is never signed under a name derived from a
        // caller-visible identifier. The signing-key identifier header (kid / x5c) is derived from
        // `signingKeyMode` so verifiers can discover the public key — mirrors SdJwtVcFormatHandler.
        val identity = governedIdentity ?: resolveSigningIdentity(context).getOrElse { return Err(it) }
        val keyAlias = identity.keyAlias
        val signingVerificationMethodId = identity.signingVerificationMethodId
        val credentialIssuer = identity.credentialIssuer

        // Build the W3C VC payload
        val vcPayload =
            if (governedDocument == null) {
                buildVcDocument(credentialIssuer, credentialId, reservedStatus)
            } else {
                finalizeGovernedVcDocument(governedDocument, credentialId, reservedStatus)
            }

        validateVcdm11Document(vcPayload).getOrElse { return Err(it) }

        // Build the full JWT payload with vc claim
        val jwtPayload =
            buildJsonObject {
                put("vc", vcPayload)
                put("iss", credentialIssuer)
                put("nbf", validityStart.epochSeconds)
                credentialId?.let { put("jti", it) }
                ((vcPayload["credentialSubject"] as? JsonObject)?.get("id") as? JsonPrimitive)
                    ?.takeIf { it.isString }
                    ?.let { put("sub", it.content) }
                // Shift iat backward by the configured clock-skew so wallets with slightly-
                // ahead clocks still accept the credential on receipt.
                val iat = nowEpochSeconds - context.issuanceClockSkewInSeconds
                put("iat", iat)
                // Only emit `exp` when the configuration specifies a validity window.
                validityEnd?.let { put("exp", it.epochSeconds) }
            }

        // VCDM 1.1 requires typ=JWT when typ is present. Emit it consistently so generic
        // JOSE processors do not confuse this legacy wrapper with VCDM 2.0 vc+jwt.
        val jwt =
            withFinalClaimsAttestationPermit(
                context = context,
                format = supportedFormat,
                finalClaimsByPath = extractFinalClaimsByPath(vcPayload),
            ) {
                signer.signJwtCredential(
                    IssuerJwtSigningRequest(
                        key = IssuerSigningKey(context.credentialConfigurationId, keyAlias, context.signingKeyMode, signingVerificationMethodId, context.signingX5c),
                        baseProtectedHeader = buildJsonObject { put("typ", JsonPrimitive("JWT")) },
                        payload = jwtPayload,
                        alwaysOmitManagedIdentifier = true,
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
                credential = JsonPrimitive(jwt),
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

    private class SigningIdentity(
        val keyAlias: String,
        val signingVerificationMethodId: String?,
        val credentialIssuer: String,
    )

    private suspend fun resolveSigningIdentity(context: IssuanceContext): IdkResult<SigningIdentity, IdkError> {
        val keyAlias = context.requireSigningKeyName().getOrElse { return Err(it) }
        // The selected DID assertion method is validated against the signing key inside the signing
        // operation, before anything is signed, so a mismatch still refuses the credential.
        val signingVerificationMethodId =
            if (context.signingKeyMode is SigningKeyMode.Did) {
                context.signingVerificationMethodId
                    ?: return Err(
                        IdkError.fromString(
                            code = "invalid_signing_verification_method",
                            message = "DID signing requires an exact assertionMethod verification method",
                        ),
                    )
            } else {
                null
            }
        // OID4VCI 1.0 §14.4: the Credential Issuer Identifier is always the HTTPS URL, while the
        // issuer identifier in the credential follows the signing key. A DID-signed credential
        // names its DID as `issuer`/`iss`, rooted in the same DID as the header `kid`, so the key
        // resolves through the DID document. Other modes keep the HTTPS identifier (X.509 keys
        // travel in `x5c`; otherwise issuer metadata). Mirrors SdJwtVcFormatHandler.
        val credentialIssuer =
            signingVerificationMethodId?.let { didOfVerificationMethod(it).getOrElse { error -> return Err(error) } }
                ?: context.issuerIdentifier
        return Ok(SigningIdentity(keyAlias, signingVerificationMethodId, credentialIssuer))
    }
}

private const val STATUS_CONTEXT = "https://www.w3.org/ns/credentials/status/v1"

private fun validateVcdm11Document(document: JsonObject): IdkResult<Unit, IdkError> {
    val profileValidation = VcdmProfiles.v1_1.validateCredential(document)
    if (profileValidation.valid) return Ok(Unit)
    val error = profileValidation.errors.firstOrNull()
    return Err(
        if (error != null) IdkError.fromDTO(error)
        else IdkError.fromString(
            code = "invalid_vcdm_credential",
            message = "VCDM 1.1 credential profile validation failed",
        ),
    )
}

/**
 * A VCDM 1.1 JWT carries exactly one credentialSubject object, and `sub` is that subject's id (VCDM 1.1 section 6.3.1),
 * which for a holder-bound credential is the proven holder DID. A governed transform must therefore keep one subject
 * object and must not change an existing subject id.
 */
private fun checkTransformKeepsSingleSubjectId(before: JsonObject, after: JsonObject, format: String): IdkError? {
    val transformed = after["credentialSubject"] as? JsonObject
        ?: return IdkError.fromString(
            code = "invalid_vcdm_credential",
            message = "VCDM 1.1 $format requires exactly one credentialSubject object",
        )
    val originalId = (before["credentialSubject"] as? JsonObject)?.get("id")
    if (originalId != null && transformed["id"] != originalId) {
        return IdkError.fromString(
            code = "invalid_vcdm_credential",
            message = "a governed profile transform must not change 'credentialSubject.id'",
        )
    }
    return null
}

/**
 * Adds the issuance-owned `id` and the reserved `credentialStatus` (with its context) to a transformed document,
 * at the positions the untransformed document carries them, so an identity transform signs the same bytes.
 */
private fun finalizeGovernedVcDocument(document: JsonObject, credentialId: String?, reservedStatus: ReservedStatus?): JsonObject =
    buildJsonObject {
        var idPending = credentialId != null && !document.containsKey("id")
        val idFollows = if (document.containsKey("expirationDate")) "expirationDate" else "issuanceDate"
        for ((key, value) in document) {
            if (key == "credentialSubject" && reservedStatus != null) put("credentialStatus", reservedStatus.claim)
            if (key == "@context" && reservedStatus != null && value is JsonArray && JsonPrimitive(STATUS_CONTEXT) !in value) {
                put(key, JsonArray(value + JsonPrimitive(STATUS_CONTEXT)))
            } else {
                put(key, value)
            }
            if (idPending && key == idFollows) {
                put("id", checkNotNull(credentialId))
                idPending = false
            }
        }
        if (idPending) put("id", checkNotNull(credentialId))
    }

/**
 * The credential subject bound to the proof's holder DID, or the supplied subject when the request
 * carries no key proof. A bare JWK proof cannot be bound by a VCDM 1.1 JWT, and a supplied subject
 * id for someone other than the holder would leave the credential unbound; both are refused.
 */
private fun holderBoundCredentialSubject(subject: JsonObject, context: IssuanceContext, format: String): IdkResult<JsonObject, IdkError> {
    val holderKeyId = context.holderKeyId
    if (holderKeyId == null && context.holderBindingKey == null) return Ok(subject)
    if (holderKeyId == null || !holderKeyId.startsWith("did:")) {
        return Err(
            IdkError.fromString(
                code = "invalid_proof",
                message = "$format holder binding requires a key proof for a DID verification method",
            ),
        )
    }
    val holderDid = holderKeyId.substringBefore('#')
    val suppliedId = subject["id"]
    if (suppliedId != null && (suppliedId as? JsonPrimitive)?.takeIf { it.isString }?.content != holderDid) {
        return Err(
            IdkError.fromString(
                code = "invalid_vcdm_credential",
                message = "VCDM 1.1 holder binding requires credentialSubject.id to be the holder DID",
            ),
        )
    }
    return Ok(JsonObject(subject + ("id" to JsonPrimitive(holderDid))))
}
