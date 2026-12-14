/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.core.api.service

import com.sphereon.core.api.http.util.RequestUtils
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.currentCoroutineContext

/**
 * Protected resource identifiers (RFC 9728).
 *
 * A protected resource is an API: the request origin plus the API base path, `https://acme.example.com/api/kms/v1`.
 * The base path runs from the first path segment up to and including the first version segment (`v1`, `v2`) after an
 * `api` segment. A path without one names the origin itself. The metadata of a resource lives at the well-known URI with
 * the resource path appended (RFC 9728 section 3.1): `https://acme.example.com/.well-known/oauth-protected-resource/api/kms/v1`.
 */
object ProtectedResource {
    /** The RFC 9728 well-known path, without a resource suffix. */
    const val WELL_KNOWN_PATH = "/.well-known/oauth-protected-resource"

    private val SEGMENT = Regex("^[A-Za-z0-9._~-]{1,128}$")
    private val VERSION = Regex("^v[0-9]{1,4}$")
    private val AUTHORITY = Regex("^(\\[[0-9A-Fa-f:.]{2,45}]|[A-Za-z0-9.-]{1,253})(:[0-9]{1,5})?$")
    private const val MAX_SEGMENTS = 16

    /**
     * The resource path of [path] (`/api/kms/v1` for `/api/kms/v1/keys/k1`), or an empty string when the path names no
     * API. Null when the path holds a segment that cannot be part of a resource identifier.
     */
    fun resourcePath(path: String): String? {
        val segments = path.substringBefore('?').substringBefore('#').split('/').filter(String::isNotEmpty)
        val apiIndex = segments.indexOf("api")
        if (apiIndex < 0) return ""
        val versionIndex = (apiIndex + 1 until segments.size).firstOrNull { VERSION.matches(segments[it]) } ?: return ""
        if (versionIndex + 1 > MAX_SEGMENTS) return null
        val resourceSegments = segments.subList(0, versionIndex + 1)
        if (!resourceSegments.all(::isSafeSegment)) return null
        return resourceSegments.joinToString(separator = "/", prefix = "/")
    }

    /**
     * True when [suffix] (the path after the well-known prefix, with or without its leading slash) is a resource path
     * this server names: empty for the origin, or a complete API base path such as `api/kms/v1`.
     */
    fun isResourcePath(suffix: String): Boolean {
        val normalized = suffix.trim('/')
        if (normalized.isEmpty()) return true
        val segments = normalized.split('/')
        if (segments.size > MAX_SEGMENTS || !segments.all(::isSafeSegment)) return false
        return resourcePath("/$normalized") == "/$normalized"
    }

    /**
     * The origin of the request (`scheme://authority`), proxy aware. Null when the forwarded or direct host is not a
     * plain host name or address, so a forged header never ends up in an identifier.
     */
    fun origin(headers: Map<String, String>): String? {
        val authority = RequestUtils.getAuthority(headers).trim()
        if (!AUTHORITY.matches(authority)) return null
        return "${RequestUtils.getScheme(headers)}://$authority"
    }

    /** The path of the request as the client sent it: the forwarded prefix a proxy stripped, then [path]. */
    fun externalPath(headers: Map<String, String>, path: String): String = RequestUtils.getPrefix(headers) + path

    /** The resource identifier of a request for [path] at [origin]. Null when [path] cannot name a resource. */
    fun resource(origin: String, path: String): String? = resourcePath(path)?.let { origin.trimEnd('/') + it }

    /**
     * The metadata URL of the resource a request addresses, for the `resource_metadata` challenge parameter. Null when
     * the request has no usable origin, its path cannot name a resource, or the origin is not HTTPS.
     */
    fun metadataUrl(headers: Map<String, String>, path: String): String? {
        val origin = origin(headers) ?: return null
        val resource = resource(origin, externalPath(headers, path)) ?: return null
        return StepUpChallenge.resourceMetadataUrl(resource)
    }

    private fun isSafeSegment(segment: String): Boolean =
        SEGMENT.matches(segment) && segment != "." && segment != ".."
}

/**
 * The RFC 9728 metadata URL of the protected resource the current external request addresses. The transport adds it
 * around the authorization of a request, so a step-up challenge built anywhere below can name it in `resource_metadata`
 * without the request travelling through every signature.
 */
class ProtectedResourceMetadataContext(
    val resourceMetadataUrl: String,
) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<ProtectedResourceMetadataContext> {
        /** The metadata URL of the current request, or null outside an external request. */
        suspend fun current(): String? = currentCoroutineContext()[Key]?.resourceMetadataUrl

        /** The element for a request with [headers] for [path], or an empty context when it names no HTTPS resource. */
        fun forRequest(headers: Map<String, String>, path: String?): CoroutineContext =
            path?.let { ProtectedResource.metadataUrl(headers, it) }?.let(::ProtectedResourceMetadataContext)
                ?: EmptyCoroutineContext
    }
}
