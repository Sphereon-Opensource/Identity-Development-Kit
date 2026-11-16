/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.openid.oid4vci.issuer.impl.http.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.command.HttpEndpointCommand
import com.sphereon.core.api.http.command.HttpEndpointCommandAdapter
import com.sphereon.core.api.http.describe.EndpointAuthPolicy
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.crypto.core.generic.Multikey
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.generateJwkThumbprint
import com.sphereon.di.session.SessionScope
import com.sphereon.openid.oid4vci.issuer.config.Oid4vciIssuerConfigProvider
import com.sphereon.openid.oid4vci.issuer.format.SigningKeyMode
import com.sphereon.openid.oid4vci.issuer.impl.signing.IssuerKeyIdResolver
import com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocument
import com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerDocumentUrlResolver
import com.sphereon.openid.oid4vci.issuer.spi.IssuerControllerVerificationMethod
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive

/** Public root document binding an HTTPS credential issuer to its assertion verification methods. */
interface GetIssuerControllerDocumentEndpointCommand : HttpEndpointCommand {
    companion object {
        const val COMMAND_ID = "oid4vci.protocol.controller-document"

        val ENDPOINT =
            HttpEndpointDescriptor(
                method = HttpMethod.GET,
                // The issuer may be hosted at the protocol root or at one issuer path segment.
                // Do not use a tail wildcard: it could overlap nested offer and protocol routes.
                pathPatterns = listOf("/", "/{issuerId}"),
                produces = setOf(MediaType.ApplicationJson),
                operationId = "getIssuerControllerDocument",
                commandId = COMMAND_ID,
                handlerCommandId = COMMAND_ID,
                tags = setOf("oid4vci-issuer", "controller-document"),
                summary = "Get the credential issuer's controlled identifier document",
                authPolicy = EndpointAuthPolicy.PUBLIC,
            )
    }
}

/**
 * Serves the issuer's controlled identifier document from its server-configured HTTPS URL.
 * The key list is read from active Data Integrity (`ldp_vc` and `vc`) signing configuration through the existing issuer
 * public-key resolver; this endpoint does not generate or provision keys.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesIntoMap(SessionScope::class, binding = binding<HttpEndpointCommand>())
@StringKey(GetIssuerControllerDocumentEndpointCommand.COMMAND_ID)
class GetIssuerControllerDocumentEndpointCommandImpl(
    execution: SessionExecution,
    private val configProvider: Oid4vciIssuerConfigProvider,
    private val issuerControllerDocumentUrlResolver: IssuerControllerDocumentUrlResolver,
    private val issuerKeyIdResolver: IssuerKeyIdResolver,
) : HttpEndpointCommandAdapter(
        id = GetIssuerControllerDocumentEndpointCommand.COMMAND_ID,
        execution = execution,
        endpoint = GetIssuerControllerDocumentEndpointCommand.ENDPOINT,
    ),
    GetIssuerControllerDocumentEndpointCommand {
    override suspend fun doExecute(
        args: GenericHttpRequest,
        applyDuring: (GenericHttpRequest) -> GenericHttpRequest,
    ): IdkResult<GenericHttpResponse, IdkError> {
        val request = applyDuring(args)
        val issuerUrl = issuerControllerDocumentUrlResolver.resolve().getOrElse { return notFound() }
        val issuerPath = issuerUrl.controllerDocumentPath() ?: return notFound()
        val requestedPath = (request.originalPath ?: request.path).substringBefore('?').substringBefore('#').ifEmpty { "/" }
        if (requestedPath != issuerPath) return notFound()

        configProvider.prepare()
        val document = buildControllerDocument(issuerUrl).getOrElse { return notFound() }

        return Ok(
            GenericHttpResponse(
                statusCode = 200,
                headers = mapOf("Content-Type" to "application/json"),
                body = Json { encodeDefaults = true }.encodeToString(IssuerControllerDocument.serializer(), document),
            ),
        )
    }

    private suspend fun buildControllerDocument(issuerUrl: String): IdkResult<IssuerControllerDocument, IdkError> {
        val signingConfigs = configProvider.credentialSigningConfigs()
        val methodsById = linkedMapOf<String, IssuerControllerVerificationMethod>()
        val seenAliases = mutableSetOf<String>()
        for ((configurationId, configuration) in configProvider.credentialConfigurations) {
            // Both Data Integrity formats (ldp_vc for VCDM 1.1, vc for VCDM 2.0) name this controller document.
            if (com.sphereon.openid.oid4vc.common.CredentialFormat.fromValue(configuration.format)?.isDataIntegrity != true) continue
            val signing = signingConfigs[configurationId] ?: continue
            if (signing.signingKeyMode != SigningKeyMode.JwkThumbprint) continue
            val alias = signing.signingKeyAlias?.takeIf(String::isNotBlank) ?: return unavailable()
            if (!seenAliases.add(alias)) continue

            val material = issuerKeyIdResolver.resolvePublicJwk(alias).getOrElse { return unavailable() }
            val publicJwk = canonicalPublicSigningJwk(material).getOrElse { return unavailable() }
            val thumbprint = runCatching { generateJwkThumbprint(publicJwk) }.getOrNull() ?: return unavailable()
            val verificationMethodId = "$issuerUrl#key-$thumbprint"
            val multikey = Multikey.fromPublicKey(publicJwk).getOrElse { return unavailable() }
            methodsById[verificationMethodId] =
                IssuerControllerVerificationMethod(
                    id = verificationMethodId,
                    controller = issuerUrl,
                    publicKeyMultibase = multikey,
                )
        }
        val methods = methodsById.values.toList()
        return Ok(
            IssuerControllerDocument(
                id = issuerUrl,
                verificationMethod = methods,
                assertionMethod = methods.map(IssuerControllerVerificationMethod::id),
            ),
        )
    }

    private fun notFound(): IdkResult<GenericHttpResponse, IdkError> =
        Ok(
            GenericHttpResponse(
                statusCode = 404,
                headers = mapOf("Content-Type" to "application/json"),
                body = "{\"error\":\"not_found\"}",
            ),
        )
}

private fun String.controllerDocumentPath(): String? {
    if (!startsWith("https://") || any(Char::isWhitespace) || contains('?') || contains('#') || contains('\\') || contains('%')) return null
    val rest = removePrefix("https://")
    val authority = rest.substringBefore('/')
    if (authority.isBlank() || '@' in authority || authority.endsWith(':')) return null
    val path = rest.substringAfter('/', "")
    if (path.split('/').any { it == "." || it == ".." }) return null
    return if (path.isBlank()) "/" else "/$path"
}

private fun canonicalPublicSigningJwk(material: JsonObject): IdkResult<Jwk, IdkError> {
    val privateMembers = setOf("d", "k", "p", "q", "dp", "dq", "qi", "oth")
    if (material.keys.any { it in privateMembers }) return unavailable()
    if ((material["use"] as? JsonPrimitive)?.content?.let { it != "sig" } == true) return unavailable()
    material["use"]?.let { if (it !is JsonPrimitive || !it.isString) return unavailable() }
    material["key_ops"]?.let { element ->
        val keyOps = (element as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.takeIf(JsonPrimitive::isString)?.content }
            ?: return unavailable()
        if (keyOps.size != (element as JsonArray).size || "verify" !in keyOps || "sign" in keyOps) return unavailable()
    }
    val publicMaterial = JsonObject(material.filterKeys { it in setOf("kty", "crv", "x", "y", "n", "e") })
    val jwk = runCatching { Json.decodeFromJsonElement(Jwk.serializer(), publicMaterial) }.getOrNull() ?: return unavailable()
    if (jwk.kty !in setOf(JwaKeyType.EC, JwaKeyType.OKP)) return unavailable()
    val supportedSigningKey =
        when (jwk.kty) {
            JwaKeyType.OKP -> jwk.crv?.value == "Ed25519"
            JwaKeyType.EC -> jwk.crv?.value in setOf("P-256", "P-384")
            else -> false
        }
    if (!supportedSigningKey) return unavailable()
    return Ok(jwk)
}

private fun unavailable(): IdkResult<Nothing, IdkError> =
    com.sphereon.core.api.Err(IdkError.fromString(code = "signing_key_unavailable", message = "The issuer signing key is unavailable"))
