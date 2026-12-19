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

package com.sphereon.openid.oid4vci.issuer.impl.format

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.crypto.dataintegrity.command.AddProofServiceCommand
import com.sphereon.crypto.dataintegrity.model.ProofPurpose
import com.sphereon.di.session.SessionScope
import com.sphereon.jsonld.WellKnownContexts
import com.sphereon.jsonld.loader.LinkedDataDocumentLoader
import com.sphereon.jsonld.processor.JsonLdProcessor
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcdmClassifier
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfile
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vc.common.vcdm.VcdmUris
import com.sphereon.openid.oid4vc.common.vcdm.VcdmVersion
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.CredentialDefinition
import com.sphereon.openid.oid4vci.common.model.CredentialRequest
import com.sphereon.openid.oid4vci.issuer.format.CredentialEnvelope
import com.sphereon.openid.oid4vci.issuer.format.CredentialFormatHandler
import com.sphereon.openid.oid4vci.issuer.format.IssuanceContext
import com.sphereon.openid.oid4vci.issuer.impl.command.preparedCredentialSubjects
import com.sphereon.openid.oid4vci.issuer.impl.signing.InSessionIssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerCredentialSigner
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerDataIntegrityProofSigningRequest
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerSigningKey
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.store.IssuanceFailureCause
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
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonArray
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
 * OID4VCI 1.0 Final `ldp_vc` issuer handler: a VCDM 1.1 credential secured with Data Integrity.
 *
 * `ldp_vc` carries VCDM 1.1 only. A credential definition whose base context is VCDM 2.0 is refused;
 * a VCDM 2.0 Data Integrity credential is issued under `vc` by [VcFormatHandler].
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<CredentialFormatHandler>())
class LdpVcFormatHandler(
    signer: IssuerCredentialSigner,
    linkedDataDocumentLoader: LinkedDataDocumentLoader,
    statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
) : DataIntegrityVcFormatHandler(signer, linkedDataDocumentLoader, statusEnricherProvider, CredentialFormat.LDP_VC) {
    /** Signs in the caller's own session with [addProofCommand]; for composition outside a graph. */
    constructor(
        addProofCommand: AddProofServiceCommand,
        linkedDataDocumentLoader: LinkedDataDocumentLoader,
        statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
    ) : this(InSessionIssuerCredentialSigner.of(addProofCommand = addProofCommand), linkedDataDocumentLoader, statusEnricherProvider)
}

/**
 * `vc` issuer handler: a VCDM 2.0 credential with an embedded Data Integrity proof (`application/vc`).
 *
 * The same Data Integrity engine as [LdpVcFormatHandler], bound to VCDM 2.0: a credential definition whose
 * base context is VCDM 1.1 is refused.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoSet(SessionScope::class, binding = binding<CredentialFormatHandler>())
class VcFormatHandler(
    signer: IssuerCredentialSigner,
    linkedDataDocumentLoader: LinkedDataDocumentLoader,
    statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
) : DataIntegrityVcFormatHandler(signer, linkedDataDocumentLoader, statusEnricherProvider, CredentialFormat.VC) {
    /** Signs in the caller's own session with [addProofCommand]; for composition outside a graph. */
    constructor(
        addProofCommand: AddProofServiceCommand,
        linkedDataDocumentLoader: LinkedDataDocumentLoader,
        statusEnricherProvider: Provider<CredentialStatusEnricher>? = null,
    ) : this(InSessionIssuerCredentialSigner.of(addProofCommand = addProofCommand), linkedDataDocumentLoader, statusEnricherProvider)
}

/**
 * The shared Data Integrity VCDM issuer behind `ldp_vc` (VCDM 1.1) and `vc` (VCDM 2.0).
 *
 * The credential is a bare JSON-LD VCDM credential. Its `credential_definition` supplies the
 * complete context/type contract; the shared VCDM profile validates that contract for the VCDM
 * version the [format] carries. Proof creation is delegated to the Data Integrity service command so
 * cryptosuite selection and KMS key resolution remain explicit and provider-neutral.
 *
 * [linkedDataDocumentLoader] resolves the JSON-LD contexts when a prepared credential is expanded
 * to check its server-controlled properties; bundled contexts resolve offline.
 */
@OptIn(ExperimentalUuidApi::class)
abstract class DataIntegrityVcFormatHandler protected constructor(
    private val signer: IssuerCredentialSigner,
    private val linkedDataDocumentLoader: LinkedDataDocumentLoader,
    private val statusEnricherProvider: Provider<CredentialStatusEnricher>?,
    private val format: CredentialFormat,
) : CredentialFormatHandler, com.sphereon.openid.oid4vci.issuer.format.GovernedContentValidatingFormatHandler {
    override val supportedFormat: String = format.value
    override val mayDefer: Boolean = false
    private val jsonLdProcessor: JsonLdProcessor by lazy { JsonLdProcessor(linkedDataDocumentLoader) }

    override suspend fun canHandle(
        request: CredentialRequest,
        configuration: CredentialConfigurationSupported,
    ): Boolean = configuration.format == supportedFormat

    override suspend fun issueCredential(
        request: CredentialRequest,
        context: IssuanceContext,
    ): IdkResult<CredentialEnvelope, IdkError> {
        if (context.credentialConfiguration.format != supportedFormat) {
            return Err(invalidConfiguration("credential configuration format must be $supportedFormat"))
        }
        if (context.statusListBinding?.spec == StatusListSpec.TOKEN_STATUS_LIST) {
            return Err(invalidConfiguration("$supportedFormat credentials require a Bitstring Status List credentialStatus"))
        }

        val profile = resolveProfile(context.credentialConfiguration.credentialDefinition).getOrElse { return Err(it) }
        val prepared = context.preparedCredential
        if (context.bindHolderToCredentialSubject && prepared == null) {
            return Err(invalidPrepared("bindHolderToCredentialSubject requires a prepared credential"))
        }
        val credentialIssuerIdentifier =
            if (context.signingKeyMode == SigningKeyMode.JwkThumbprint) {
                context.dataIntegrityControllerUrl
                    ?: return Err(invalidSigning("a server-resolved HTTPS controller URL is required for JWK-thumbprint Data Integrity"))
            } else {
                context.issuerIdentifier
            }
        val issuerIdentifier = requireUri(credentialIssuerIdentifier, "issuer identifier").getOrElse { return Err(it) }
        val verificationMethod = context.signingVerificationMethodId
        val issuer = when (context.signingKeyMode) {
            is SigningKeyMode.Did -> {
                val selected = requireUri(verificationMethod, "signing verification method").getOrElse { return Err(it) }
                didOfVerificationMethod(selected).getOrElse { return Err(it) }
            }
            SigningKeyMode.JwkThumbprint -> {
                if (verificationMethod != null) return Err(invalidSigning("JWK thumbprint signing derives its verification method from the configured key"))
                issuerIdentifier
            }
            else -> {
                requireUri(verificationMethod, "signing verification method").getOrElse { return Err(it) }
                issuerIdentifier
            }
        }
        val signingKeyRef =
            context.signingKeyAlias?.takeIf { it.isNotBlank() }
                ?: return Err(invalidSigning("an explicit signing key/KMS reference is required"))
        val cryptosuite =
            context.dataIntegrityCryptosuite?.takeIf { it.isNotBlank() }
                ?: return Err(invalidSigning("an explicit Data Integrity cryptosuite is required"))
        context.credentialId?.let {
            if (!VcdmUris.isValid(it)) {
                return Err(invalidConfiguration("credentialId must be an absolute URI"))
            }
        }

        val transformer = context.governedCredentialTransformer
        refuseGovernedTransformWithPrepared(transformer, prepared, "invalid_ldp_vc_configuration")?.let { return Err(it) }

        val now = Clock.System.now()
        val rawDidJwkBinding = prepared == null && supportedFormat == CredentialFormat.VC.value &&
            context.credentialConfiguration.cryptographicBindingMethodsSupported == listOf("did:jwk")
        val rawHolderDid = if (rawDidJwkBinding) {
            val did = holderDidFromProof(context).getOrElse { return Err(it) }
            if (!did.startsWith("did:jwk:")) return Err(invalidConfiguration("vc did:jwk binding requires a proven did:jwk holder"))
            did
        } else null
        val assembled =
            if (prepared != null) {
                checkPreparedCredential(prepared, profile, context.credentialConfiguration.credentialDefinition!!, issuer, context, now)
                    .getOrElse { return Err(it) }
            } else {
                buildConfiguredCredential(profile, context, issuer, now).getOrElse { return Err(it) }
            }
        val built = if (rawHolderDid != null) {
            bindPreparedHolder(assembled, rawHolderDid).getOrElse { return Err(it) }
        } else assembled
        // A governed profile writes the credential id into the content it produces, so the id exists before the
        // transform runs. The transform may not change it, and the status binding below reuses it.
        val untransformed =
            if (transformer != null && !built.containsKey("id")) {
                JsonObject(built + ("id" to JsonPrimitive("urn:uuid:${Uuid.random()}")))
            } else {
                built
            }
        validateCredential(profile, untransformed).getOrElse { return Err(it) }

        // A governed design's content check runs on every credentialSubject object exactly as it will be signed.
        context.governedContentValidator?.let { validator ->
            val subjects = preparedCredentialSubjects(untransformed)
                ?: return Err(invalidConfiguration("credentialSubject must be an object or an array of objects"))
            for (subject in subjects) validator.validate(subject).getOrElse { return Err(it) }
        }

        // A governed profile may rewrite the unsigned document, but never issuer authority, ids, dates, status or proofs.
        val transformed =
            applyGovernedVcdmTransform(
                transformer = transformer,
                unsigned = untransformed,
                context = context,
                issuer = issuer,
                now = now,
                errorCode = "invalid_ldp_vc_configuration",
            ) { validateCredential(profile, it) }.getOrElse { return Err(it) }
        val credential = applyConfiguredCredentialSchema(transformed, context).getOrElse { return Err(it) }

        if (rawHolderDid != null) {
            val rebound = bindPreparedHolder(credential, rawHolderDid).getOrElse { return Err(it) }
            if (rebound != credential) return Err(invalidConfiguration("governed transform must preserve the proven holder binding"))
        }

        val statusEnricher = statusEnricherProvider?.invoke()
        val reservedStatus =
            reserveCredentialStatus(statusEnricher, context).getOrElse { return Err(it) }
        var statusBound = reservedStatus == null
        try {
            if (reservedStatus?.mergeTarget != null &&
                reservedStatus.mergeTarget != StatusClaimMergeTarget.VC_CREDENTIAL_STATUS
            ) {
                return Err(invalidConfiguration("$supportedFormat credentials require a credentialStatus-compatible status list"))
            }

            // VCDM credential identifiers are URIs. Use the same URI for the semantic credential
            // id and the status-store binding so both identify the issued credential.
            val credentialId =
                context.credentialId
                    ?: (credential["id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: reservedStatus?.let { "urn:uuid:${Uuid.random()}" }
            val credentialWithStatus =
                if (reservedStatus != null) {
                    val contexts = credential["@context"] as JsonArray
                    val statusContext = JsonPrimitive("https://www.w3.org/ns/credentials/status/v1")
                    JsonObject(
                        credential +
                            mapOf(
                                "id" to JsonPrimitive(checkNotNull(credentialId)),
                                "credentialStatus" to reservedStatus.claim,
                                "@context" to if (profile.version == VcdmVersion.V1_1 && statusContext !in contexts) JsonArray(contexts + statusContext) else contexts,
                            ),
                    )
                } else {
                    credential
                }

            // Status is part of the signed VCDM document, so validate the complete document again
            // before handing it to AddProof. This catches malformed enricher output and ensures
            // VCDM 1.1 and 2.0 cardinality/required-property rules are both enforced.
            if (reservedStatus != null) {
                validateCredential(profile, credentialWithStatus).getOrElse { return Err(it) }
            }

            // An RDF-canonicalisation suite signs the credential's RDF dataset, so every term must have an IRI.
            // Refuse a credential whose claims or types no context defines, instead of failing deep in the signer
            // or signing a dataset that silently lacks them.
            val signable =
                if (requiresRdfCanonicalization(cryptosuite)) {
                    withDataIntegrityProofTerms(profile, credentialWithStatus, cryptosuite).getOrElse { return Err(it) }
                } else {
                    credentialWithStatus
                }
            if (requiresRdfCanonicalization(cryptosuite)) {
                // The issuer's own document loader resolves the contexts, so a credential it cannot expand never signs.
                val undefined = termsWithoutAbsoluteIri(jsonLdProcessor, signable)
                    .getOrElse { return Err(it.endingOffer(IssuanceFailureCause.ISSUER_CONFIGURATION)) }
                if (undefined.isNotEmpty()) {
                    return Err(
                        configurationFault(
                            "the $cryptosuite cryptosuite canonicalises the credential as RDF, but its @context defines no IRI for " +
                                "${undefined.joinToString()}; add a context that defines them or use a JCS cryptosuite such as eddsa-jcs-2022",
                        ),
                    )
                }
            }

            val secured =
                withFinalClaimsAttestationPermit(
                    context = context,
                    format = supportedFormat,
                    finalClaimsByPath = extractFinalClaimsByPath(signable),
                ) {
                    signer.addDataIntegrityProof(
                        IssuerDataIntegrityProofSigningRequest(
                            key = IssuerSigningKey(
                                credentialConfigurationId = context.credentialConfigurationId,
                                keyAlias = signingKeyRef,
                                mode = context.signingKeyMode,
                                signingVerificationMethodId = verificationMethod,
                                configuredX5c = context.signingX5c,
                            ),
                            controllerDocumentUrl = issuerIdentifier.takeIf { context.signingKeyMode == SigningKeyMode.JwkThumbprint },
                            unsecuredDocument = signable,
                            cryptosuite = cryptosuite,
                            proofPurpose = ProofPurpose.ASSERTION_METHOD,
                            created = now.toString(),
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
                    credential = secured.securedDocument,
                    format = supportedFormat,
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

    /**
     * An RDF-canonicalisation suite hashes the proof configuration under the credential's own `@context`, so that
     * context must define the Data Integrity proof vocabulary. The VCDM 2.0 base context does. A VCDM 1.1 credential
     * gets the Data Integrity context appended when its contexts do not define the vocabulary already, the same way
     * the status context joins a 1.1 credential that carries a status entry. A credential whose contexts still leave
     * the proof terms without an IRI is refused before signing.
     */
    private suspend fun withDataIntegrityProofTerms(
        profile: VcdmProfile,
        credential: JsonObject,
        cryptosuite: String,
    ): IdkResult<JsonObject, IdkError> {
        val contexts = credential["@context"] as JsonArray
        if (definesDataIntegrityProofTerms(jsonLdProcessor, contexts, cryptosuite).getOrElse { return Err(it) }) {
            return Ok(credential)
        }
        val extended = JsonArray(contexts + JsonPrimitive(WellKnownContexts.VC_DATA_INTEGRITY_V2))
        if (!definesDataIntegrityProofTerms(jsonLdProcessor, extended, cryptosuite).getOrElse { return Err(it) }) {
            return Err(
                configurationFault(
                    "the $cryptosuite cryptosuite canonicalises the proof as RDF, but the credential @context does not define the " +
                        "Data Integrity proof terms and conflicts with ${WellKnownContexts.VC_DATA_INTEGRITY_V2}",
                ),
            )
        }
        val withContext = JsonObject(credential + ("@context" to extended))
        validateCredential(profile, withContext).getOrElse { return Err(it) }
        return Ok(withContext)
    }

    /**
     * The configuration-driven build: the credential is assembled from the attributes and
     * properties supplied through the issuance context, exactly as before prepared credentials
     * existed.
     */
    private fun buildConfiguredCredential(
        profile: VcdmProfile,
        context: IssuanceContext,
        issuer: String,
        now: Instant,
    ): IdkResult<JsonObject, IdkError> {
        val suppliedProperties =
            mergeVcdmIssuanceProperties(context, profile.version, jsonLdTerms = true)
                .getOrElse { return Err(it) }
        if (context.credentialSubjects.isNotEmpty() && context.attributes.isNotEmpty()) {
            return Err(invalidConfiguration("credentialSubjects and attributes cannot both be supplied"))
        }
        if (context.attributes.containsKey("id")) {
            return Err(invalidConfiguration("credentialSubject.id must not be supplied as an ordinary attribute"))
        }
        val credentialSubjects = context.credentialSubjects.ifEmpty { listOf(JsonObject(context.attributes)) }
        credentialSubjects.forEachIndexed { index, credentialSubject ->
            credentialSubject["id"]?.let { id ->
                val primitive = id as? JsonPrimitive
                val value = if (primitive?.isString == true) primitive.content else null
                if (value == null || !VcdmUris.isValid(value)) {
                    return Err(invalidConfiguration("credentialSubjects[$index].id must be an absolute URI string"))
                }
            }
        }

        val validFrom = context.validFrom ?: now
        val validUntil = context.validUntil ?: expiry(context.expirationInDays, validFrom)
        return Ok(
            buildCredential(
                profile = profile,
                definition = context.credentialConfiguration.credentialDefinition!!,
                issuer = issuer,
                credentialSubjects = credentialSubjects,
                credentialId = context.credentialId,
                validFrom = validFrom,
                validUntil = validUntil,
                properties = suppliedProperties,
            ),
        )
    }

    private fun applyConfiguredCredentialSchema(
        credential: JsonObject,
        context: IssuanceContext,
    ): IdkResult<JsonObject, IdkError> {
        val schema = context.credentialConfiguration.issuanceCredentialSchema ?: return Ok(credential)
        val declaration = buildJsonObject {
            put("id", schema.id)
            put("type", schema.type)
        }
        val supplied = credential["credentialSchema"]
        if (supplied != null && supplied != declaration && supplied != JsonArray(listOf(declaration))) {
            return Err(invalidConfiguration("credentialSchema conflicts with the configured credential schema"))
        }
        return Ok(JsonObject(credential + ("credentialSchema" to JsonArray(listOf(declaration)))))
    }

    /**
     * Checks a ready-made unsigned VCDM document supplied by an upper layer and returns the
     * document to sign. The handler keeps ownership of every server-controlled field: the
     * document may carry them only when they agree with the configuration, and `proof` and
     * `credentialStatus` are always the handler's to add. Content that the document alone defines,
     * such as the credential subject claims and extension terms, is not interpreted.
     *
     * A prepared credential is the complete content: the attributes offered, accumulated or
     * pre-seeded for the issuance are not merged into it, and the caller passes no attributes,
     * credentialSubjects or vcdmProperties alongside it.
     *
     * At the top level, every key that starts with `@` other than `@context` and every key that
     * contains a colon (a compact IRI such as `cred:issuer` or an absolute IRI) is refused. These
     * cheap literal checks are followed by an expansion check (see [checkPreparedExpansion]): the
     * document is expanded with JSON-LD through the injected document loader, after holder binding
     * and before status and proof are added, and the expanded top-level node must carry exactly one
     * issuer equal to the configured issuer identifier, no credentialStatus and no proof, the
     * document `id` as its `@id`, the expansion of credential_definition.type as its `@type` set,
     * and at most one value for each of validFrom, validUntil, issuanceDate and expirationDate,
     * equal to the literal-key date validated below. An extension context term mapped onto one of
     * these VCDM IRIs is therefore refused, and so is a context that cannot be loaded.
     *
     * Holder binding: when [IssuanceContext.bindHolderToCredentialSubject] is set, the document must
     * carry exactly one credentialSubject object, and `credentialSubject.id` is set to the DID proven
     * by the holder's proof (see [holderDidFromProof]); an existing `id` must equal it. The
     * identifier is never taken from the access-token or issuance subject.
     *
     * Dates: when the issuance fixes a validity window the document dates must equal it. When an
     * expiration period is configured the document must carry a data-validity end that is not later
     * than its data-validity start (the issuance time when it has none) plus that period. The end
     * must never precede the start. The start is semantic content, for example an award decision
     * date in the past, and is not forced to the issuance time.
     */
    private suspend fun checkPreparedCredential(
        prepared: JsonObject,
        profile: VcdmProfile,
        definition: CredentialDefinition,
        issuer: String,
        context: IssuanceContext,
        now: Instant,
    ): IdkResult<JsonObject, IdkError> {
        if (context.attributes.isNotEmpty() || context.credentialSubjects.isNotEmpty() || context.vcdmProperties.isNotEmpty()) {
            return Err(invalidPrepared("a prepared credential cannot be combined with attributes, credentialSubjects or vcdmProperties"))
        }
        val aliased = prepared.keys.filter { (it.startsWith("@") && it != "@context") || it.contains(':') }
        if (aliased.isNotEmpty()) {
            return Err(
                invalidPrepared(
                    "a prepared credential must not carry JSON-LD keywords or IRI-valued keys at the top level: ${aliased.sorted().joinToString()}",
                ),
            )
        }
        val forbidden = prepared.keys intersect PREPARED_FORBIDDEN_KEYS
        if (forbidden.isNotEmpty()) {
            return Err(invalidPrepared("a prepared credential must not carry ${forbidden.sorted().joinToString()}; the issuer adds status and proof"))
        }

        val contexts = (prepared["@context"] as? JsonArray)?.map { (it as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content }
        if (contexts == null || contexts != definition.context) {
            return Err(invalidPrepared("@context must equal credential_definition.@context exactly, in order"))
        }
        val types =
            when (val declared = prepared["type"]) {
                is JsonArray -> declared.map { (it as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content }
                else -> null
            }
        if (types == null || types != definition.type) {
            return Err(invalidPrepared("type must equal credential_definition.type exactly, in order"))
        }

        val preparedIssuer =
            when (val declared = prepared["issuer"]) {
                is JsonPrimitive -> declared.takeIf { it.isString }?.content
                is JsonObject -> (declared["id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                else -> null
            }
        if (preparedIssuer != issuer) {
            return Err(invalidPrepared("issuer must be the configured issuer identifier, as a string or as an object whose id is that identifier"))
        }

        prepared["id"]?.let { id ->
            val value = (id as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (value == null || !VcdmUris.isValid(value)) {
                return Err(invalidPrepared("id must be an absolute URI string"))
            }
            if (context.credentialId != null && value != context.credentialId) {
                return Err(invalidPrepared("id must equal the credential id of the issuance"))
            }
        }

        checkPreparedDates(prepared, profile.version == VcdmVersion.V1_1, context, now).getOrElse { return Err(it) }

        val bound =
            if (context.bindHolderToCredentialSubject) {
                val holderDid = holderDidFromProof(context).getOrElse { return Err(it) }
                bindPreparedHolder(prepared, holderDid).getOrElse { return Err(it) }
            } else {
                prepared
            }

        val subjects =
            preparedCredentialSubjects(bound)
                ?: return Err(invalidPrepared("credentialSubject must be an object or an array of objects"))
        subjects.forEachIndexed { index, subject ->
            subject["id"]?.let { id ->
                val value = (id as? JsonPrimitive)?.takeIf { it.isString }?.content
                if (value == null || !VcdmUris.isValid(value)) {
                    return Err(invalidPrepared("credentialSubject[$index].id must be an absolute URI string"))
                }
            }
        }

        val termsOfUse =
            context.federationEntityIdentifier?.let { entityIdentifier ->
                federationTermsOfUse(bound[TERMS_OF_USE], entityIdentifier, jsonLd = true).getOrElse { return Err(it) }
            }
        val credential = if (termsOfUse == null) bound else JsonObject(bound + (TERMS_OF_USE to termsOfUse))
        checkPreparedExpansion(jsonLdProcessor, credential, definition.type!!, issuer, profile.version == VcdmVersion.V1_1)
            .getOrElse { return Err(it) }
        return Ok(credential)
    }

    /**
     * Checks the core VCDM dates of a prepared credential. VCDM 1.1 documents may carry both the
     * 1.1 terms (`issuanceDate`, `expirationDate`) and the base-context `validFrom`/`validUntil`;
     * when both of a pair are present they must be equal.
     */
    private fun checkPreparedDates(
        prepared: JsonObject,
        v11: Boolean,
        context: IssuanceContext,
        now: Instant,
    ): IdkResult<Unit, IdkError> {
        val startNames = if (v11) listOf("issuanceDate", "validFrom") else listOf("validFrom")
        val endNames = if (v11) listOf("expirationDate", "validUntil") else listOf("validUntil")
        val requiredNames = if (v11) setOf("issuanceDate") else emptySet()

        fun read(names: List<String>, expected: Instant?): IdkResult<Instant?, IdkError> {
            var found: Instant? = null
            for (name in names) {
                val raw = prepared[name]
                if (raw == null) {
                    if (name in requiredNames) return Err(invalidPrepared("$name is required"))
                    continue
                }
                val actual =
                    (raw as? JsonPrimitive)?.takeIf { it.isString }?.content?.let { runCatching { Instant.parse(it) }.getOrNull() }
                        ?: return Err(invalidPrepared("$name must be an XML Schema dateTimeStamp string"))
                if (expected != null && actual != expected) {
                    return Err(invalidPrepared("$name must equal the validity window of the issuance ($expected)"))
                }
                if (found != null && found != actual) {
                    return Err(invalidPrepared("${names.joinToString(" and ")} must be equal when both are present"))
                }
                found = actual
            }
            if (found == null && expected != null) return Err(invalidPrepared("${names.first()} is required"))
            return Ok(found)
        }

        val start = read(startNames, context.validFrom).getOrElse { return Err(it) }
        val end = read(endNames, context.validUntil).getOrElse { return Err(it) }
        if (start != null && end != null && end < start) {
            return Err(invalidPrepared("${endNames.first()} must not precede ${startNames.first()}"))
        }
        val days = context.expirationInDays
        if (days != null && context.validUntil == null) {
            val validityEnd =
                end ?: return Err(invalidPrepared("${endNames.first()} is required because the issuance configures an expiration period"))
            val limit = Instant.fromEpochSeconds((start ?: now).epochSeconds + days.toLong() * SECONDS_PER_DAY)
            if (validityEnd > limit) {
                return Err(invalidPrepared("${endNames.first()} must not be later than the validity start plus $days days"))
            }
        }
        return Ok(Unit)
    }

    private fun resolveProfile(definition: CredentialDefinition?): IdkResult<VcdmProfile, IdkError> {
        if (definition == null) {
            return Err(invalidConfiguration("credential_definition is required for $supportedFormat"))
        }
        val contexts = definition.context
            ?: return Err(invalidConfiguration("credential_definition.@context is required for $supportedFormat"))
        if (contexts.isEmpty() || contexts.any { it.isBlank() || !VcdmUris.isValid(it) }) {
            return Err(invalidConfiguration("credential_definition.@context must be a non-empty list of IRIs"))
        }
        val types = definition.type
            ?: return Err(invalidConfiguration("credential_definition.type is required for $supportedFormat"))
        if (types.isEmpty() || types.any { it.isBlank() }) {
            return Err(invalidConfiguration("credential_definition.type must be a non-empty list"))
        }
        if (VERIFIABLE_CREDENTIAL_TYPE !in types || types.none { it != VERIFIABLE_CREDENTIAL_TYPE }) {
            return Err(
                invalidConfiguration(
                    "credential_definition.type must contain $VERIFIABLE_CREDENTIAL_TYPE and at least one specific type",
                ),
            )
        }

        val baseContexts = contexts.filter { it == VcdmProfiles.V1_1_CONTEXT || it == VcdmProfiles.V2_0_CONTEXT }
        if (baseContexts.size != 1) {
            return Err(invalidConfiguration("credential_definition.@context must identify exactly one VCDM 1.1 or 2.0 base context"))
        }
        val profile = if (baseContexts.single() == VcdmProfiles.V1_1_CONTEXT) VcdmProfiles.v1_1 else VcdmProfiles.v2_0
        // ldp_vc carries VCDM 1.1 and vc carries VCDM 2.0; a definition of the other version is refused, never re-labelled.
        VcdmClassifier.requireFormatMatchesVersion(format, profile.version).getOrElse { return Err(it) }
        return Ok(profile)
    }

    private fun buildCredential(
        profile: VcdmProfile,
        definition: CredentialDefinition,
        issuer: String,
        credentialSubjects: List<JsonObject>,
        credentialId: String?,
        validFrom: Instant,
        validUntil: Instant?,
        properties: kotlinx.serialization.json.JsonObject,
    ): JsonObject =
        buildJsonObject {
            putJsonArray("@context") {
                definition.context!!.forEach { add(JsonPrimitive(it)) }
            }
            putJsonArray("type") {
                definition.type!!.forEach { add(JsonPrimitive(it)) }
            }
            put("issuer", issuer)
            credentialId?.let { put("id", it) }
            if (profile.version == VcdmVersion.V1_1) {
                put("issuanceDate", validFrom.toString())
                validUntil?.let { put("expirationDate", it.toString()) }
            } else {
                put("validFrom", validFrom.toString())
                validUntil?.let { put("validUntil", it.toString()) }
            }
            properties.forEach { (name, value) -> put(name, value) }
            if (credentialSubjects.size == 1) {
                put("credentialSubject", credentialSubjects.single())
            } else {
                putJsonArray("credentialSubject") {
                    credentialSubjects.forEach(::add)
                }
            }
        }

    private fun validateCredential(
        profile: VcdmProfile,
        credential: JsonObject,
    ): IdkResult<Unit, IdkError> {
        val validation = profile.validateCredential(credential)
        if (!validation.valid) {
            val error = validation.errors.firstOrNull()
            return Err(
                if (error != null) IdkError.fromDTO(error)
                else invalidConfiguration("credential_definition does not describe a valid ${profile.version.value} credential"),
            )
        }
        return Ok(Unit)
    }

    private fun requireUri(
        value: String?,
        label: String,
    ): IdkResult<String, IdkError> {
        val identifier = value?.takeIf { it.isNotBlank() }
            ?: return Err(invalidSigning("$label is required"))
        return if (VcdmUris.isValid(identifier)) Ok(identifier)
        else Err(invalidSigning("$label must be an absolute URI"))
    }

    private fun expiry(days: Int?, now: Instant): Instant? =
        days?.let { Instant.fromEpochSeconds(now.epochSeconds + it.toLong() * SECONDS_PER_DAY) }

    private companion object {
        const val SECONDS_PER_DAY = 24L * 60L * 60L

        fun invalidConfiguration(message: String): IdkError =
            IdkError.fromString(code = "invalid_ldp_vc_configuration", message = message)

        /**
         * A refusal that follows from the issuer's own configuration of the credential, its contexts and its signing suite.
         * The offered data is not at fault and no later request of the offer can succeed, so it ends the offer.
         */
        fun configurationFault(message: String): IdkError =
            invalidConfiguration(message).endingOffer(IssuanceFailureCause.ISSUER_CONFIGURATION)

        fun invalidPrepared(message: String): IdkError = invalidPreparedCredential(message)

        /** Keys the handler adds itself; a prepared credential carrying them is refused. */
        val PREPARED_FORBIDDEN_KEYS: Set<String> = setOf("proof", "credentialStatus", "vc", "vp")

        fun invalidSigning(message: String): IdkError =
            IdkError.fromString(code = "invalid_ldp_vc_signing", message = message)
    }
}
