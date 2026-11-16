/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.openid.oid4vci.issuer.lifecycle

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.compat.JsExportCompat
import com.sphereon.core.compat.JsExportIgnoreCompat
import com.sphereon.openid.oid4vci.issuer.command.markNothingWritten
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonElement
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.coroutineContext

/**
 * Extension data that trusted server code attaches to an offer for the [Oid4vciIssuanceLifecycleHook].
 *
 * Unlike the opaque lifecycle fields, which a caller can fill from the public API, this context has no wire
 * representation: the request models mark it transient, so only code running inside the server can set it. A lifecycle
 * implementation reads its own entries by key and never treats them as credential subject data or connector input.
 * Keys are owned by the extension that defines them.
 */
@JsExportCompat
@Serializable
data class OfferTrustedContext(
    @JsExportIgnoreCompat
    val entries: Map<String, JsonElement> = emptyMap(),
) {
    val isEmpty: Boolean get() = entries.isEmpty()

    operator fun get(key: String): JsonElement? = entries[key]

    /** This context with the [other] entries added; an entry of [other] replaces one with the same key. */
    operator fun plus(other: OfferTrustedContext): OfferTrustedContext =
        if (other.isEmpty) this else OfferTrustedContext(entries + other.entries)

    /** Not exported to JavaScript, which has no overloads; like [entries], the map form is Kotlin-only. */
    @JsExportIgnoreCompat
    operator fun plus(other: Map<String, JsonElement>): OfferTrustedContext =
        if (other.isEmpty()) this else OfferTrustedContext(entries + other)

    companion object {
        val EMPTY: OfferTrustedContext = OfferTrustedContext()

        /**
         * Prefix of the keys that are set by the platform only. Offer creation refuses it in every caller-supplied map
         * (pre-seeded attributes and initial lifecycle fields), so a caller can never pose as the server.
         */
        const val RESERVED_FIELD_PREFIX: String = "__sphereon."

        /** The keys of [fields] that sit under [RESERVED_FIELD_PREFIX], sorted. */
        fun reservedKeys(fields: Map<String, JsonElement>?): List<String> =
            fields.orEmpty().keys.filter { it.startsWith(RESERVED_FIELD_PREFIX) }.sorted()
    }
}

/**
 * Carries an [OfferTrustedContext] down the call chain of trusted server code that creates an offer through a
 * generic entry point it cannot hand typed arguments to, for example an internal testing surface that re-enters the
 * create-offer endpoint. Offer creation merges it into the offer's trusted context. A remote caller cannot set a
 * coroutine context element, so this stays server-only like the context itself.
 */
class OfferTrustedContextElement(
    val context: OfferTrustedContext,
) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<OfferTrustedContextElement>
}

/** The [OfferTrustedContext] trusted callers in the current call chain attached, or [OfferTrustedContext.EMPTY]. */
suspend fun ambientOfferTrustedContext(): OfferTrustedContext =
    coroutineContext[OfferTrustedContextElement]?.context ?: OfferTrustedContext.EMPTY

/**
 * A refusal when any of the caller-supplied [fieldMaps] carries a key under [OfferTrustedContext.RESERVED_FIELD_PREFIX],
 * else null. The refusal says nothing was written. Keys are named, values never are.
 */
fun reservedFieldRefusal(vararg fieldMaps: Map<String, JsonElement>?): IdkError? {
    val reserved = fieldMaps.flatMap { OfferTrustedContext.reservedKeys(it) }.distinct().sorted()
    if (reserved.isEmpty()) return null
    return IdkError
        .ILLEGAL_ARGUMENT_ERROR(
            message = "Fields under '${OfferTrustedContext.RESERVED_FIELD_PREFIX}' are set by the server only and cannot be supplied: ${reserved.joinToString()}",
        ).markNothingWritten()
}
