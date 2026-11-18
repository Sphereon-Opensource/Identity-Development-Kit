/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpCredentialFormats
import com.sphereon.trust.eudi.wrp.WrpOverAskingEvaluation
import com.sphereon.trust.eudi.wrp.WrpOverAskingEvaluator
import com.sphereon.trust.eudi.wrp.WrpOverAskingResult
import com.sphereon.trust.eudi.wrp.WrpRegisteredCredential
import com.sphereon.trust.eudi.wrp.WrpRequestedCredential
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive

/**
 * Over-asking evaluation (TS 119 475 Table 9: the wallet uses `credentials` to perform an over-asking validation).
 * A registration without claims registers the whole credential and therefore covers any claim of it.
 */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpOverAskingEvaluator>())
class DefaultWrpOverAskingEvaluator : WrpOverAskingEvaluator {
    override fun evaluate(
        requested: List<WrpRequestedCredential>,
        registered: List<WrpRegisteredCredential>,
    ): WrpOverAskingEvaluation = WrpOverAskingEvaluation(requested.map { evaluateOne(it, registered) })

    private fun evaluateOne(
        request: WrpRequestedCredential,
        registered: List<WrpRegisteredCredential>,
    ): WrpOverAskingResult {
        val matches = registered.filter { typeMatches(request, it) }
        if (matches.isEmpty()) {
            return WrpOverAskingResult(request, covered = false, excessClaimPaths = request.claimPaths, unmatchedCredential = true)
        }
        if (matches.any { it.claimPaths.isEmpty() }) {
            return WrpOverAskingResult(request, covered = true, excessClaimPaths = emptyList(), unmatchedCredential = false, matchedRegistrations = matches)
        }
        if (request.claimPaths.isEmpty()) {
            // A whole-credential request is only within a registration that registers the whole credential.
            return WrpOverAskingResult(request, covered = false, excessClaimPaths = emptyList(), unmatchedCredential = false, matchedRegistrations = matches)
        }
        val registeredPaths = matches.flatMap { it.claimPaths }
        val excess = request.claimPaths.filter { path -> registeredPaths.none { pathCovers(it, path) } }
        return WrpOverAskingResult(request, covered = excess.isEmpty(), excessClaimPaths = excess, unmatchedCredential = false, matchedRegistrations = matches)
    }

    private fun typeMatches(
        request: WrpRequestedCredential,
        registration: WrpRegisteredCredential,
    ): Boolean {
        if (WrpCredentialFormats.canonical(request.format) != WrpCredentialFormats.canonical(registration.format)) return false
        return when (WrpCredentialFormats.canonical(request.format)) {
            WrpCredentialFormats.MSO_MDOC -> request.doctype != null && request.doctype == registration.doctype
            else ->
                registration.vctValues.isEmpty() ||
                    (request.vctValues.isNotEmpty() && request.vctValues.all { it in registration.vctValues })
        }
    }

    /** Equal length and element-wise equal, where a `null` element of the registered path matches anything. */
    private fun pathCovers(
        registeredPath: List<JsonElement>,
        requestedPath: List<JsonElement>,
    ): Boolean {
        if (registeredPath.size != requestedPath.size) return false
        return registeredPath.zip(requestedPath).all { (registeredElement, requestedElement) ->
            registeredElement is JsonNull || sameElement(registeredElement, requestedElement)
        }
    }

    private fun sameElement(
        a: JsonElement,
        b: JsonElement,
    ): Boolean {
        if (a is JsonPrimitive && b is JsonPrimitive && a !is JsonNull && b !is JsonNull) {
            return a.content == b.content && a.isString == b.isString
        }
        return a == b
    }
}
