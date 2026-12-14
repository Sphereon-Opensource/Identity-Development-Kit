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

package com.sphereon.statuslist.impl.resolve

import com.sphereon.cbor.Cbor
import com.sphereon.cbor.CborByteString
import com.sphereon.cbor.CborEncodedItem
import com.sphereon.cbor.CborItem
import com.sphereon.cbor.CborMap
import com.sphereon.cbor.CborString
import com.sphereon.cbor.CborTagged
import com.sphereon.cbor.CborUInt
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.cache.CacheRequirements
import com.sphereon.core.api.cache.CacheService
import com.sphereon.core.api.cache.CacheTtlConfig
import com.sphereon.core.api.cache.HttpCacheExpiryPolicy
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.decodeFromBase64
import com.sphereon.core.api.encodeToBase64
import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.crypto.core.CoseCryptoService
import com.sphereon.crypto.core.cose.CoseAlgorithm
import com.sphereon.crypto.core.cose.CoseSign1CborCodec
import com.sphereon.crypto.jose.jws.JwsCompact
import com.sphereon.crypto.jose.jws.JwsUtils
import com.sphereon.crypto.jose.jws.JwtService
import com.sphereon.crypto.jose.jws.command.VerifyJwsArgs
import com.sphereon.crypto.resolution.extern.ExternalIdentifierX5cOpts
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.x509.X509VerificationProfile
import com.sphereon.crypto.core.x509.X509VerificationRequest
import com.sphereon.crypto.core.x509.X509VerifyService
import com.sphereon.crypto.core.x509.certificateFromPem
import com.sphereon.crypto.core.x509.x509DerOrPemToPem
import com.sphereon.di.session.SessionScope
import com.sphereon.ktor.http.client.provider.HttpClientFactory
import com.sphereon.ktor.http.client.provider.HttpClientOptions
import com.sphereon.ktor.http.client.provider.counterpartyEgress
import com.sphereon.ktor.http.client.provider.isCounterpartyEgress
import com.sphereon.ktor.http.client.provider.UrlValidationPolicy
import com.sphereon.statuslist.ResolveStatusArgs
import com.sphereon.statuslist.ResolvedStatus
import com.sphereon.statuslist.StatusListContentTypes
import com.sphereon.statuslist.StatusListErrors
import com.sphereon.statuslist.StatusListSpec
import com.sphereon.statuslist.StatusProofFormat
import com.sphereon.statuslist.StatusPurpose
import com.sphereon.statuslist.StatusValues
import com.sphereon.statuslist.MIN_BITSTRING_STATUS_LIST_ENTRIES
import com.sphereon.statuslist.MdocStatusListPayload
import com.sphereon.statuslist.impl.codec.MdocRevocationCwtClaimsCodecImpl
import com.sphereon.statuslist.impl.codec.StatusListCodec
import com.sphereon.statuslist.impl.codec.untagStatusListCoseSign1
import com.sphereon.statuslist.impl.envelope.BitstringStatusListEnvelope
import com.sphereon.statuslist.impl.envelope.TokenStatusListEnvelope
import com.sphereon.statuslist.spi.StatusListResolver
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.Url
import io.ktor.http.isSuccess
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.datetime.Instant
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant as KotlinInstant

private typealias ResolveResult = IdkResult<ResolvedStatus, IdkError>

private const val MDOC_STATUS_LIST_CWT_SHORT_TYP = "statuslist+cwt"
private const val MDOC_IDENTIFIER_LIST_CWT_SHORT_TYP = "identifierlist+cwt"
private const val TOKEN_STATUS_LIST_JWT_TYP = "statuslist+jwt"

private fun isMdocStatusListType(type: String?): Boolean =
    type == StatusListContentTypes.STATUSLIST_CWT || type == MDOC_STATUS_LIST_CWT_SHORT_TYP

private fun isMdocIdentifierListType(type: String?): Boolean =
    type == StatusListContentTypes.IDENTIFIERLIST_CWT || type == MDOC_IDENTIFIER_LIST_CWT_SHORT_TYP

internal data class ValidatedTemporalBounds(
    val issuedAtEpochSeconds: Long? = null,
    val expiresAtEpochSeconds: Long? = null,
)

/**
 * Validates the temporal claims of a JWT status-list envelope without relying on resolver state
 * or a wall clock.
 *
 * When [requestedHistoricalEpochSeconds] is non-null (IETF `draft-ietf-oauth-status-list` §8.4
 * `?time=<unix_ts>` or W3C Bitstring Status List historical lookup):
 * - Both lower bound (`iat` / `validFrom`) and upper bound (`exp` / `validUntil`) MUST be present.
 * - The requested timestamp MUST fall within `[issuedAt, expiresAt)` (`issuedAt <= time < expiresAt`),
 *   rejecting static file hosts or CDNs that ignored `?time=` and served the current list.
 * When [requestedHistoricalEpochSeconds] is null (live lookup), expiry is verified against [nowEpochSeconds].
 */
internal fun validateJwtStatusListTemporalClaims(
    payload: JsonObject,
    spec: StatusListSpec,
    nowEpochSeconds: Long,
    requestedHistoricalEpochSeconds: Long? = null,
): IdkResult<ValidatedTemporalBounds, String> {
    when (spec) {
        StatusListSpec.TOKEN_STATUS_LIST -> {
            val issuedAt =
                payload["iat"]?.let { claim ->
                    (claim as? JsonPrimitive)
                        ?.takeUnless { it.isString }
                        ?.doubleOrNull
                        ?.takeIf { it.isFinite() }
                        ?: return Err("Token Status List JWT iat must be a finite number")
                }
            val expiry =
                payload["exp"]?.let { claim ->
                    (claim as? JsonPrimitive)
                        ?.takeUnless { it.isString }
                        ?.doubleOrNull
                        ?.takeIf { it.isFinite() }
                        ?: return Err("Token Status List JWT exp must be a finite number")
                }
            if (requestedHistoricalEpochSeconds != null) {
                if (issuedAt == null || expiry == null) {
                    return Err("Historical Token Status List JWT requires both iat and exp claims to verify the requested time window")
                }
                if (requestedHistoricalEpochSeconds < issuedAt || requestedHistoricalEpochSeconds >= expiry) {
                    return Err(
                        "Historical Token Status List JWT validity window [${issuedAt.toLong()}, ${expiry.toLong()}) " +
                            "does not cover requested time $requestedHistoricalEpochSeconds",
                    )
                }
            } else {
                if (expiry != null && expiry <= nowEpochSeconds) {
                    return Err("Token Status List JWT exp must be greater than the current time")
                }
            }
            return Ok(ValidatedTemporalBounds(issuedAt?.toLong(), expiry?.toLong()))
        }

        StatusListSpec.BITSTRING_STATUS_LIST -> {
            val validFrom =
                payload["validFrom"]?.let { claim ->
                    (claim as? JsonPrimitive)
                        ?.takeIf { it.isString }
                        ?.content
                        ?.let { value ->
                            try {
                                Instant.parse(value)
                            } catch (_: IllegalArgumentException) {
                                null
                            }
                        }
                        ?: return Err("Bitstring Status List VC-JWT validFrom must be an ISO Instant")
                }
            val validUntil =
                payload["validUntil"]?.let { claim ->
                    (claim as? JsonPrimitive)
                        ?.takeIf { it.isString }
                        ?.content
                        ?.let { value ->
                            try {
                                Instant.parse(value)
                            } catch (_: IllegalArgumentException) {
                                null
                            }
                        }
                        ?: return Err("Bitstring Status List VC-JWT validUntil must be an ISO Instant")
                }
            if (requestedHistoricalEpochSeconds != null) {
                if (validFrom == null || validUntil == null) {
                    return Err("Historical Bitstring Status List VC-JWT requires both validFrom and validUntil to verify the requested time window")
                }
                if (requestedHistoricalEpochSeconds < validFrom.epochSeconds || requestedHistoricalEpochSeconds >= validUntil.epochSeconds) {
                    return Err(
                        "Historical Bitstring Status List VC-JWT validity window [${validFrom.epochSeconds}, ${validUntil.epochSeconds}) " +
                            "does not cover requested time $requestedHistoricalEpochSeconds",
                    )
                }
            } else {
                if (validUntil != null && validUntil.epochSeconds <= nowEpochSeconds) {
                    return Err("Bitstring Status List VC-JWT validUntil must be greater than the current time")
                }
            }
            return Ok(ValidatedTemporalBounds(validFrom?.epochSeconds, validUntil?.epochSeconds))
        }
    }
}

/**
 * Validates the required expiration claim of an ISO mdoc status-list CWT. The current epoch
 * second is supplied by the caller so the strict boundary is deterministic in common tests.
 * When [requestedHistoricalEpochSeconds] is non-null, verifies `[iat, exp)` covers the historical time.
 */
internal fun validateMdocStatusListTemporalClaims(
    expiresAtEpochSeconds: Long,
    issuedAtEpochSeconds: Long?,
    ttlSeconds: Long?,
    nowEpochSeconds: Long,
    requestedHistoricalEpochSeconds: Long? = null,
): IdkResult<Unit, String> {
    if (requestedHistoricalEpochSeconds != null) {
        val issuedAt = issuedAtEpochSeconds
            ?: return Err("Historical mdoc revocation CWT requires iat claim to verify the requested time window")
        if (requestedHistoricalEpochSeconds < issuedAt || requestedHistoricalEpochSeconds >= expiresAtEpochSeconds) {
            return Err(
                "Historical mdoc revocation CWT validity window [$issuedAt, $expiresAtEpochSeconds) " +
                    "does not cover requested time $requestedHistoricalEpochSeconds",
            )
        }
        return Ok(Unit)
    }
    if (expiresAtEpochSeconds <= nowEpochSeconds) {
        return Err("mdoc revocation CWT is expired")
    }
    if (ttlSeconds == null) {
        return Ok(Unit)
    }
    val issuedAt = issuedAtEpochSeconds ?: return Err("mdoc revocation CWT ttl requires iat")
    if (ttlSeconds <= 0) {
        return Err("mdoc revocation CWT ttl must be greater than zero")
    }
    if (issuedAt > Long.MAX_VALUE - ttlSeconds) {
        return Err("mdoc revocation CWT iat plus ttl overflows")
    }
    if (issuedAt + ttlSeconds <= nowEpochSeconds) {
        return Err("mdoc revocation CWT publication freshness is expired")
    }
    return Ok(Unit)
}

/** Requires an explicit protected signature algorithm before mdoc status COSE verification. */
internal fun validateMdocStatusListProtectedAlgorithm(algorithm: CoseAlgorithm?): IdkResult<Unit, String> =
    when (algorithm) {
        null -> Err("mdoc revocation CWT requires protected alg")
        CoseAlgorithm.ES256,
        CoseAlgorithm.ES384,
        CoseAlgorithm.ES512,
        CoseAlgorithm.EdDSA,
        -> Ok(Unit)
        else -> Err("mdoc revocation CWT protected alg is unsupported")
    }

/** Validates the integer temporal claims of a generic status-list CWT (live or historical). */
internal fun validateGenericCwtTemporalClaims(
    expiresAtEpochSeconds: Long?,
    nowEpochSeconds: Long,
    issuedAtEpochSeconds: Long? = null,
    requestedHistoricalEpochSeconds: Long? = null,
): IdkResult<Unit, String> {
    if (requestedHistoricalEpochSeconds != null) {
        if (issuedAtEpochSeconds == null || expiresAtEpochSeconds == null) {
            return Err("Historical status-list CWT requires both iat (6) and exp (4) claims to verify the requested time window")
        }
        if (requestedHistoricalEpochSeconds < issuedAtEpochSeconds || requestedHistoricalEpochSeconds >= expiresAtEpochSeconds) {
            return Err(
                "Historical status-list CWT validity window [$issuedAtEpochSeconds, $expiresAtEpochSeconds) " +
                    "does not cover requested time $requestedHistoricalEpochSeconds",
            )
        }
        return Ok(Unit)
    }
    return if (expiresAtEpochSeconds != null && expiresAtEpochSeconds <= nowEpochSeconds) {
        Err("status-list CWT is expired")
    } else {
        Ok(Unit)
    }
}

/** Appends `?time=<unix_timestamp>` (or `&time=...`) per IETF `draft-ietf-oauth-status-list` §8.4. */
internal fun appendHistoricalTimeQueryParam(
    canonicalUri: String,
    epochSeconds: Long,
): String {
    require(epochSeconds >= 0L) { "historical status-list timestamp must be non-negative" }
    val parsed = Url(canonicalUri)
    val existingTime = parsed.parameters["time"]
    if (existingTime != null) {
        require(existingTime == epochSeconds.toString()) {
            "status-list URI already contains a conflicting 'time' query parameter"
        }
        return canonicalUri
    }
    val separator = if (parsed.encodedQuery.isEmpty()) "?" else "&"
    return "$canonicalUri${separator}time=$epochSeconds"
}

/**
 * Default [StatusListResolver]: fetches the hosted token, verifies its JWS or COSE_Sign1 signature
 * via the shared crypto services, decodes the bit at the requested index, and reports the status.
 * mdoc CWTs are handled as binary responses and are required to carry a protected x5chain and an
 * `exp` claim; generic JWT behavior remains unchanged.
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<StatusListResolver>())
class StatusListResolverImpl(
    private val httpClientFactory: HttpClientFactory,
    private val jwtService: JwtService,
    private val coseSign1Codec: CoseSign1CborCodec,
    private val coseCryptoService: CoseCryptoService,
    private val x509VerifyService: X509VerifyService,
    private val cacheService: CacheService,
    private val execution: SessionExecution,
) : StatusListResolver {
    private val cache by lazy {
        cacheService.getCache(
            CacheRequirements(
                namespace = CACHE_NAMESPACE,
                ttlConfig = CacheTtlConfig(tenant = CACHE_LOCAL_TTL),
            ),
        )
    }
    private val cacheJson = Json { encodeDefaults = true }
    private val inFlightMutex = Mutex()
    private val inFlight = mutableMapOf<FlightKey, CompletableDeferred<FetchOutcome>>()

    // Create the HTTP client once per resolver instance and reuse its connection pool across calls
    // rather than allocating a new one per resolveStatus.
    private val serverClient by lazy {
        httpClientFactory.createClient(
            HttpClientOptions.createDefault().copy(
                followRedirects = false,
                urlValidation = UrlValidationPolicy.BLOCK_PRIVATE,
            ),
        )
    }

    // A holder fetching the status list of a counterparty credential is held to the counterparty egress rule, which
    // is stricter (https only, no private range) than the server policy above.
    private val holderClient by lazy {
        httpClientFactory.createClient(
            HttpClientOptions.createDefault().copy(followRedirects = false).counterpartyEgress(),
        )
    }

    override suspend fun resolveStatus(args: ResolveStatusArgs): IdkResult<ResolvedStatus, IdkError> {
        if (args.index < 0) {
            return Err(StatusListErrors.resolutionFailed(args.uri, "status index ${args.index} is negative"))
        }
        val baseCanonicalUri =
            try {
                validateUrl(args.uri)
            } catch (e: Exception) {
                return Err(StatusListErrors.resolutionFailed(args.uri, e.message ?: "invalid status-list URI", e))
            }
        val canonicalUri =
            try {
                args.atTime?.let { appendHistoricalTimeQueryParam(baseCanonicalUri, it.epochSeconds) } ?: baseCanonicalUri
            } catch (e: Exception) {
                return Err(StatusListErrors.resolutionFailed(args.uri, e.message ?: "invalid historical status-list timestamp", e))
            }
        val key =
            try {
                cacheKey(canonicalUri, args, holderEgress = isCounterpartyEgress())
            } catch (e: Exception) {
                return Err(StatusListErrors.resolutionFailed(args.uri, e.message ?: "status-list cache key is too large", e))
            }
        readCached(canonicalUri, key, args)?.let { cached ->
            val checked = resolveFetchedSafely(args, cached.body, cached.contentType)
            if (checked.result.isOk) return checked.result
            removeCached(key)
        }
        return resolveAfterCacheMiss(canonicalUri, key, args)
    }

    private suspend fun resolveAfterCacheMiss(
        canonicalUri: String,
        key: String,
        args: ResolveStatusArgs,
    ): ResolveResult {
        val flightKey = FlightKey(execution.tenantId, key)
        while (true) {
            val created = CompletableDeferred<FetchOutcome>()
            val claim =
                inFlightMutex.withLock {
                    inFlight[flightKey]?.let { return@withLock FlightClaim(it, owner = false) }
                    if (inFlight.size >= MAX_IN_FLIGHT_ENTRIES) {
                        return@withLock null
                    }
                    inFlight[flightKey] = created
                    FlightClaim(created, owner = true)
                }
            if (claim == null) {
                return Err(
                    StatusListErrors.resolutionFailed(
                        args.uri,
                        "active status-list fetch limit exceeded",
                    ),
                )
            }

            val deferred = claim.deferred
            if (!claim.owner) {
                when (val outcome = deferred.await()) {
                    FetchOutcome.Retry -> continue
                    else -> return resolveOutcome(args, outcome)
                }
            }

            try {
                // A caller that lost the cache race must use the same validated path as a cache hit.
                val cached = readCached(canonicalUri, key, args)
                if (cached != null) {
                    val checked = resolveFetchedSafely(args, cached.body, cached.contentType)
                    if (checked.result.isOk) {
                        // Publish only after the owner has completed all validation work.
                        created.complete(FetchOutcome.Artifact(cached.body, cached.contentType))
                        return checked.result
                    }
                    removeCached(key)
                }
                when (val outcome =
                    try {
                        val response = withTimeout(HTTP_FETCH_TIMEOUT_MS) { fetchStatusList(canonicalUri, args.expectedSpec, args.expectedFormat) }
                        FetchOutcome.Fetched(response)
                    } catch (timeout: TimeoutCancellationException) {
                        FetchOutcome.Failure(
                            Err(
                                StatusListErrors.resolutionFailed(
                                    args.uri,
                                    "status-list HTTP fetch timed out",
                                    timeout,
                                ),
                            ),
                        )
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (http: StatusListHttpStatusException) {
                        val requestedAt = args.atTime
                        val error =
                            when {
                                http.statusCode == 501 && requestedAt != null ->
                                    StatusListErrors.historicalResolutionNotSupported(args.uri)
                                http.statusCode == 404 && requestedAt != null ->
                                    StatusListErrors.historicalTimeNotFound(args.uri, requestedAt.epochSeconds)
                                else -> StatusListErrors.resolutionFailed(args.uri, http.message ?: "fetch failed", http)
                            }
                        FetchOutcome.Failure(Err(error))
                    } catch (e: Exception) {
                        FetchOutcome.Failure(Err(StatusListErrors.resolutionFailed(args.uri, e.message ?: "fetch failed", e)))
                    }
                ) {
                    is FetchOutcome.Fetched -> {
                        val checked = resolveFetchedSafely(args, outcome.response.body, outcome.response.contentType)
                        if (checked.result.isOk) {
                            // Validation and cache publication are owner work and remain cancellable.
                            putCached(canonicalUri, key, args, outcome.response)
                            created.complete(FetchOutcome.Artifact(outcome.response.body, outcome.response.contentType))
                        } else {
                            created.complete(FetchOutcome.Failure(checked.result))
                        }
                        return checked.result
                    }
                    is FetchOutcome.Failure -> {
                        created.complete(outcome)
                        return outcome.result
                    }
                    is FetchOutcome.Artifact -> error("owner cannot consume an already-published artifact")
                    FetchOutcome.Retry -> error("owner cannot produce Retry")
                }
            } catch (cancelled: CancellationException) {
                withContext(NonCancellable) {
                    inFlightMutex.withLock {
                        if (inFlight[flightKey] === created) {
                            inFlight.remove(flightKey)
                            created.complete(FetchOutcome.Retry)
                        }
                    }
                }
                throw cancelled
            } catch (e: Exception) {
                val failure = FetchOutcome.Failure(Err(StatusListErrors.resolutionFailed(args.uri, e.message ?: "status-list resolution failed", e)))
                created.complete(failure)
                return failure.result
            } finally {
                withContext(NonCancellable) {
                    inFlightMutex.withLock {
                        if (inFlight[flightKey] === created) inFlight.remove(flightKey)
                    }
                }
            }
        }
    }

    private suspend fun resolveOutcome(
        args: ResolveStatusArgs,
        outcome: FetchOutcome,
    ): ResolveResult =
        when (outcome) {
            FetchOutcome.Retry -> Err(StatusListErrors.resolutionFailed(args.uri, "status-list fetch was cancelled; retry required"))
            is FetchOutcome.Failure -> outcome.result
            is FetchOutcome.Artifact -> {
                resolveFetchedSafely(args, outcome.body, outcome.contentType).result
            }
            is FetchOutcome.Fetched -> error("waiter cannot consume an unvalidated status-list response")
        }

    private suspend fun resolveFetchedSafely(
        args: ResolveStatusArgs,
        body: ByteArray,
        contentType: String,
    ): ValidatedFetch =
        try {
            resolveFetched(args, body, contentType)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (e: Exception) {
            ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "status-list validation failed: ${e.message}", e)))
        }

    private suspend fun resolveFetched(
        args: ResolveStatusArgs,
        body: ByteArray,
        contentType: String,
    ): ValidatedFetch {
        val isCwt = contentType.contains("cwt", ignoreCase = true)
        args.expectedFormat?.let { expected ->
            val expectedCwt = expected == StatusProofFormat.CWT
            if (expectedCwt != isCwt) {
                return ValidatedFetch(
                    Err(
                        StatusListErrors.verificationFailed(
                            args.uri,
                            "status-list content type does not match expected format ${expected.value}",
                        ),
                    ),
                )
            }
        }
        if (isCwt) return ValidatedFetch(resolveCwt(args, body))

        val token = body.decodeToString().trim()
        val spec = args.expectedSpec ?: inferSpec(contentType)
        val header = decodeJwtHeader(token)
        val x5cChain =
            (header?.get("x5c") as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank) }
                ?.takeIf { it.isNotEmpty() }
        val trustedAnchors = args.trustedCerts?.filter(String::isNotBlank)?.takeIf { it.isNotEmpty() }
        val pinnedTrustedJwks =
            if (x5cChain != null && trustedAnchors != null) {
                resolveDirectlyTrustedLeafJwks(
                    leafX5c = x5cChain.first(),
                    trustedAnchors = trustedAnchors,
                    atEpochSeconds = args.atTime?.epochSeconds ?: kotlinx.datetime.Clock.System.now().epochSeconds,
                ).getOrElse { return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, it))) }
            } else {
                null
            }
        val verifyIdentifier =
            if (pinnedTrustedJwks == null && x5cChain != null && trustedAnchors != null) {
                ExternalIdentifierX5cOpts(
                    identifier = x5cChain,
                    verify = true,
                    trustAnchors = trustedAnchors,
                )
            } else {
                null
            }
        execution.log.info("STATUS_LIST_JWT_VERIFY uri=${args.uri} hasX5c=${x5cChain != null} anchors=${trustedAnchors?.size ?: 0} pinnedLeaf=${pinnedTrustedJwks != null}")
        val valid =
            (try {
                jwtService
                    .verifyJws(
                        VerifyJwsArgs(
                            jws = JwsCompact(token),
                            identifier = verifyIdentifier,
                            trustedJwks = pinnedTrustedJwks,
                        ),
                    ).getOrElse { return ValidatedFetch(Err(it)) }
            } catch (e: Exception) {
                return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "malformed status-list JWT: ${e.message}", e)))
            }).isValid
        if (!valid) return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "signature invalid")))

        return try {
            val payload =
                decodeJwtPayload(token)
                    ?: return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "malformed JWT payload")))
            val temporalBounds =
                validateJwtStatusListTemporalClaims(
                    payload = payload,
                    spec = spec,
                    nowEpochSeconds = kotlinx.datetime.Clock.System.now().epochSeconds,
                    requestedHistoricalEpochSeconds = args.atTime?.epochSeconds,
                ).getOrElse { return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, it))) }
            val (encodedList, bits, purpose) =
                when (spec) {
                    StatusListSpec.TOKEN_STATUS_LIST -> {
                        val typ = decodeJwtHeader(token)?.get("typ")?.let { it as? JsonPrimitive }?.contentOrNull
                        if (typ != TOKEN_STATUS_LIST_JWT_TYP && typ != StatusListContentTypes.STATUSLIST_JWT) {
                            return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "status-list JWT typ must be $TOKEN_STATUS_LIST_JWT_TYP")))
                        }
                        if ((payload["sub"] as? JsonPrimitive)?.contentOrNull != args.uri) {
                            return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "status-list JWT subject does not match requested URI")))
                        }
                        val content = TokenStatusListEnvelope.parse(payload)
                        Triple(content.encodedList, content.bitsPerStatus, null)
                    }

                    StatusListSpec.BITSTRING_STATUS_LIST -> {
                        val content = BitstringStatusListEnvelope.parse(payload)
                        val expectedPurpose = args.expectedPurpose
                        if (expectedPurpose != null && expectedPurpose.value !in content.statusPurposes) {
                            return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "status purpose is not declared by the list")))
                        }
                        val listStatusSize = content.declaredStatusSize
                        val entryStatusSize = args.expectedStatusSize
                        if (entryStatusSize != null && listStatusSize != null && entryStatusSize != listStatusSize) {
                            return ValidatedFetch(Err(StatusListErrors.verificationFailed(args.uri, "credential statusSize does not match the list statusSize")))
                        }
                        Triple(
                            content.encodedList,
                            entryStatusSize ?: listStatusSize ?: 1,
                            args.expectedPurpose ?: content.statusPurposes.singleOrNull()?.let { StatusPurpose.fromValue(it) },
                        )
                    }
                }
            val bitset = StatusListCodec.decode(encodedList, bits, spec)
            if (spec == StatusListSpec.BITSTRING_STATUS_LIST && bitset.length < MIN_BITSTRING_STATUS_LIST_ENTRIES) {
                return ValidatedFetch(
                    Err(StatusListErrors.verificationFailed(args.uri, "Bitstring Status List holds fewer than $MIN_BITSTRING_STATUS_LIST_ENTRIES entries")),
                )
            }
            val value = bitset.get(args.index)
            ValidatedFetch(
                Ok(
                    ResolvedStatus(
                        value = value,
                        purpose = purpose,
                        valid = value == StatusValues.VALID,
                        statusListUri = args.uri,
                        resolvedAt = args.atTime,
                        tokenIssuedAt = temporalBounds.issuedAtEpochSeconds?.let { Instant.fromEpochSeconds(it) },
                        tokenExpiresAt = temporalBounds.expiresAtEpochSeconds?.let { Instant.fromEpochSeconds(it) },
                    ),
                ),
            )
        } catch (e: IllegalArgumentException) {
            ValidatedFetch(Err(StatusListErrors.resolutionFailed(args.uri, e.message ?: "decode failed", e)))
        }
    }

    /**
     * ETSI TS 119 602 Trusted Lists (LoTE) may publish a service's end-entity signing certificate
     * directly (without `BasicConstraints CA=true` / `keyCertSign`). When the status-list JWT's
     * leaf `x5c[0]` matches a caller-authorized trusted certificate byte-for-byte and is within its
     * validity window, verify the JWS against that leaf's public key directly.
     */
    private fun resolveDirectlyTrustedLeafJwks(
        leafX5c: String,
        trustedAnchors: List<String>,
        atEpochSeconds: Long,
    ): IdkResult<JsonObject?, String> {
        val normalizedLeaf = normalizeCertDerBase64(leafX5c)
        val matched = trustedAnchors.any { anchor -> normalizeCertDerBase64(anchor) == normalizedLeaf }
        if (!matched) return Ok(null)
        val cert =
            try {
                certificateFromPem(x509DerOrPemToPem(normalizedLeaf))
            } catch (e: Exception) {
                return Err("directly trusted status-list leaf certificate could not be parsed: ${e.message}")
            }
        val atInstant = kotlin.time.Instant.fromEpochSeconds(atEpochSeconds)
        if (atInstant < cert.notBefore || atInstant > cert.notAfter) {
            return Err("directly trusted status-list leaf certificate is outside its validity period")
        }
        val jwkJson = Jwk.from(cert.getPublicKeyJwk()).toJsonObject()
        return Ok(JsonObject(mapOf("keys" to JsonArray(listOf(jwkJson)))))
    }

    private fun normalizeCertDerBase64(cert: String): String =
        cert
            .replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "")
            .replace(Regex("\\s+"), "")

    private fun inferSpec(contentType: String): StatusListSpec =
        when {
            contentType.contains(StatusListContentTypes.VC_JWT, ignoreCase = true) ||
                contentType.contains("vc+jwt", ignoreCase = true) -> StatusListSpec.BITSTRING_STATUS_LIST

            else -> StatusListSpec.TOKEN_STATUS_LIST
        }

    private suspend fun fetchStatusList(
        uri: String,
        expectedSpec: StatusListSpec? = null,
        expectedFormat: StatusProofFormat? = null,
    ): HttpFetchResult {
        var currentUri = validateUrl(uri)
        var redirects = 0
        val client = if (isCounterpartyEgress()) holderClient else serverClient
        val acceptHeader = acceptHeaderFor(expectedSpec, expectedFormat)
        while (true) {
            val response = client.get(currentUri) {
                header(HttpHeaders.Accept, acceptHeader)
            }
            if (response.status.value in 300..399) {
                if (redirects >= MAX_REDIRECTS) {
                    discard(response)
                    error("status-list redirect limit exceeded")
                }
                val nextUri = resolveRedirect(currentUri, response.headers[HttpHeaders.Location])
                discard(response)
                currentUri = nextUri
                redirects++
                continue
            }
            if (!response.status.isSuccess()) {
                val statusCode = response.status.value
                discard(response)
                throw StatusListHttpStatusException(statusCode, "status-list HTTP response was rejected: $statusCode")
            }
            val body = readBounded(response)
            return HttpFetchResult(
                body = body,
                contentType = response.headers[HttpHeaders.ContentType] ?: "",
                cacheControl = response.headers[HttpHeaders.CacheControl],
                sourceUri = currentUri,
            )
        }
    }

    private fun acceptHeaderFor(
        expectedSpec: StatusListSpec?,
        expectedFormat: StatusProofFormat?,
    ): String =
        when {
            expectedFormat == StatusProofFormat.CWT -> StatusListContentTypes.STATUSLIST_CWT
            expectedSpec == StatusListSpec.TOKEN_STATUS_LIST -> StatusListContentTypes.STATUSLIST_JWT
            expectedSpec == StatusListSpec.BITSTRING_STATUS_LIST -> "${StatusListContentTypes.VC_JWT}, application/vc+ld+json, application/json"
            else -> "${StatusListContentTypes.STATUSLIST_JWT}, ${StatusListContentTypes.STATUSLIST_CWT}, ${StatusListContentTypes.VC_JWT}, */*"
        }

    private suspend fun readCached(
        canonicalUri: String,
        key: String,
        args: ResolveStatusArgs,
    ): CachedStatusList? {
        val encoded =
            try {
                cache.getTenant(execution.tenantId, key)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                null
            } ?: return null
        if (encoded.length > MAX_ENVELOPE_CHARS) {
            removeCached(key)
            return null
        }
        val envelope =
            runCatching { cacheJson.decodeFromString(CachedStatusListEnvelope.serializer(), encoded) }.getOrNull()
                ?: run {
                    removeCached(key)
                    return null
                }
        val now = KotlinInstant.fromEpochMilliseconds(kotlin.time.Clock.System.now().toEpochMilliseconds())
        val retrievedAt = envelope.retrievedAtEpochMillis
        val body =
            runCatching { envelope.bodyBase64.decodeFromBase64() }.getOrNull()
                ?: run {
                    removeCached(key)
                    return null
                }
        val retrievedAtIsSane = retrievedAt >= 0L && retrievedAt <= now.toEpochMilliseconds()
        if (!retrievedAtIsSane) {
            removeCached(key)
            return null
        }
        val expectedTtl =
            HttpCacheExpiryPolicy.ttlMillis(
                cacheControl = envelope.cacheControl,
                localTtlMillis = CACHE_LOCAL_TTL_MS,
                expiresAt = null, // KMP Ktor has no portable HTTP Expires parser; signed claims revalidate on every read.
                signedNextUpdate = null,
                now = KotlinInstant.fromEpochMilliseconds(retrievedAt),
            )
        val validMetadata =
            envelope.schemaVersion == CACHE_SCHEMA_VERSION &&
                runCatching { validateUrl(envelope.canonicalSourceUri) }.getOrNull() == envelope.canonicalSourceUri &&
                envelope.requestedUri == canonicalUri &&
                envelope.expectedSpec == args.expectedSpec?.value &&
                envelope.expectedFormat == args.expectedFormat?.value &&
                envelope.contentType.length <= MAX_CONTENT_TYPE_CHARS &&
                envelope.cacheControl.orEmpty().length <= MAX_CACHE_CONTROL_CHARS &&
                envelope.effectiveTtlMillis == expectedTtl &&
                envelope.noStore == HttpCacheExpiryPolicy.isNoStore(envelope.cacheControl) &&
                envelope.revalidationRequired == HttpCacheExpiryPolicy.requiresRevalidation(envelope.cacheControl) &&
                envelope.effectiveTtlMillis > 0L &&
                body.size.toLong() <= MAX_BODY_BYTES
        if (!validMetadata) {
            removeCached(key)
            return null
        }
        val age = now.toEpochMilliseconds() - retrievedAt
        if (age >= envelope.effectiveTtlMillis || envelope.noStore || envelope.revalidationRequired) {
            removeCached(key)
            return null
        }
        return CachedStatusList(body, envelope.contentType)
    }

    private suspend fun putCached(
        canonicalUri: String,
        key: String,
        args: ResolveStatusArgs,
        response: HttpFetchResult,
    ) {
        val retrievedAt = kotlin.time.Clock.System.now()
        val effectiveTtl =
            HttpCacheExpiryPolicy.ttlMillis(
                cacheControl = response.cacheControl,
                localTtlMillis = CACHE_LOCAL_TTL_MS,
                expiresAt = null, // Expires parsing is intentionally unavailable in common Ktor.
                signedNextUpdate = null,
                now = retrievedAt,
            )
        val noStore = HttpCacheExpiryPolicy.isNoStore(response.cacheControl)
        val revalidationRequired = HttpCacheExpiryPolicy.requiresRevalidation(response.cacheControl)
        if (effectiveTtl <= 0L || noStore || revalidationRequired) return
        val envelope =
            CachedStatusListEnvelope(
                schemaVersion = CACHE_SCHEMA_VERSION,
                canonicalSourceUri = response.sourceUri,
                requestedUri = canonicalUri,
                bodyBase64 = response.body.encodeToBase64(),
                contentType = response.contentType,
                retrievedAtEpochMillis = retrievedAt.toEpochMilliseconds(),
                effectiveTtlMillis = effectiveTtl,
                cacheControl = response.cacheControl,
                noStore = noStore,
                revalidationRequired = revalidationRequired,
                expectedSpec = args.expectedSpec?.value,
                expectedFormat = args.expectedFormat?.value,
            )
        val serialized = cacheJson.encodeToString(CachedStatusListEnvelope.serializer(), envelope)
        if (serialized.length > MAX_ENVELOPE_CHARS) return
        try {
            cache.putTenant(execution.tenantId, key, serialized, null)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // A cache backend failure must not turn a freshly validated artifact into a failure.
        }
    }

    private suspend fun removeCached(key: String) {
        try {
            cache.removeTenant(execution.tenantId, key)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Best-effort eviction; the network result remains authoritative.
        }
    }

    /**
     * The key covers the egress mode. The in-flight map and the result cache are both keyed by it, so a holder call never
     * reuses a fetch or a cached result produced under the server policy (or the reverse): a holder always performs its
     * own fetch under the counterparty egress rule.
     */
    private fun cacheKey(
        canonicalUri: String,
        args: ResolveStatusArgs,
        holderEgress: Boolean,
    ): String {
        val mode = if (holderEgress) "|egress=holder" else ""
        val key = "$canonicalUri|expected-spec=${args.expectedSpec?.value ?: UNSPECIFIED_MARKER}|expected-format=${args.expectedFormat?.value ?: UNSPECIFIED_MARKER}$mode"
        require(key.length <= MAX_CACHE_KEY_CHARS) { "status-list cache key exceeds the configured maximum" }
        return key
    }

    private fun validateUrl(value: String): String {
        require(value.isNotBlank()) { "status-list URI must not be blank" }
        require(value.length <= MAX_URI_CHARS) { "status-list URI exceeds the configured maximum" }
        require('#' !in value) { "status-list URI must not contain a fragment" }
        val parsed = Url(value)
        UrlValidationPolicy.BLOCK_PRIVATE.validate(parsed)
        return canonicalUrl(parsed)
    }

    private fun resolveRedirect(currentValue: String, location: String?): String {
        require(!location.isNullOrBlank()) { "status-list redirect did not provide a Location header" }
        val current = Url(currentValue)
        val targetValue = location.trim().substringBefore('#')
        require(targetValue.isNotEmpty()) { "status-list redirect location was empty" }
        val target =
            when {
                targetValue.startsWith("//") -> "${current.protocol.name}:$targetValue"
                Regex("^[A-Za-z][A-Za-z0-9+.-]*:").containsMatchIn(targetValue) -> targetValue
                targetValue.startsWith("?") -> "${origin(current)}${current.encodedPath.ifEmpty { "/" }}$targetValue"
                else -> {
                    val queryStart = targetValue.indexOf('?')
                    val pathPart = if (queryStart < 0) targetValue else targetValue.substring(0, queryStart)
                    val queryPart = if (queryStart < 0) "" else targetValue.substring(queryStart)
                    val baseDirectory = current.encodedPath.ifEmpty { "/" }.substringBeforeLast('/', missingDelimiterValue = "") + "/"
                    "${origin(current)}${normalizePath(if (pathPart.startsWith('/')) pathPart else baseDirectory + pathPart)}$queryPart"
                }
            }
        if (current.protocol.name.equals("https", ignoreCase = true) && target.startsWith("http:", ignoreCase = true)) {
            error("status-list redirect would downgrade HTTPS")
        }
        return validateUrl(target)
    }

    private fun origin(url: Url): String {
        val host = if (url.host.contains(':')) "[${url.host}]" else url.host
        val defaultPort = if (url.protocol.name.equals("https", ignoreCase = true)) 443 else 80
        val port = if (url.port == defaultPort) "" else ":${url.port}"
        return "${url.protocol.name}://$host$port"
    }

    private fun canonicalUrl(url: Url): String {
        val scheme = url.protocol.name.lowercase()
        val host = if (url.host.contains(':')) "[${url.host.lowercase()}]" else url.host.lowercase()
        val defaultPort = if (scheme == "https") 443 else 80
        val port = if (url.port == defaultPort) "" else ":${url.port}"
        val path = url.encodedPath.ifEmpty { "/" }
        val query = url.encodedQuery.takeIf { it.isNotEmpty() }?.let { "?$it" } ?: ""
        return "$scheme://$host$port$path$query"
    }

    private fun normalizePath(path: String): String {
        val output = ArrayDeque<String>()
        for (segment in path.split('/')) {
            when (segment) {
                "", "." -> Unit
                ".." -> if (output.isNotEmpty()) output.removeLast()
                else -> output.addLast(segment)
            }
        }
        val normalized = "/" + output.joinToString("/")
        return if (path.endsWith('/') && normalized != "/") "$normalized/" else normalized
    }

    private suspend fun readBounded(response: HttpResponse): ByteArray {
        val declaredLength = response.headers[HttpHeaders.ContentLength]?.toLongOrNull()
        require(declaredLength == null || declaredLength in 0..MAX_BODY_BYTES) {
            "status-list response body exceeds the configured maximum"
        }
        val channel = response.bodyAsChannel()
        val chunks = mutableListOf<ByteArray>()
        val buffer = ByteArray(8 * 1024)
        var total = 0L
        try {
            while (true) {
                val count = channel.readAvailable(buffer)
                if (count < 0) break
                if (count == 0) continue
                require(total <= MAX_BODY_BYTES - count.toLong()) {
                    "status-list response body exceeds the configured maximum"
                }
                total += count
                chunks += buffer.copyOf(count)
            }
        } catch (expected: Exception) {
            try {
                channel.cancel(expected)
            } catch (_: Exception) {
                // Preserve the size/read failure.
            }
            throw expected
        }
        return ByteArray(total.toInt()).also { result ->
            var offset = 0
            chunks.forEach { chunk ->
                chunk.copyInto(result, destinationOffset = offset)
                offset += chunk.size
            }
        }
    }

    private suspend fun discard(response: HttpResponse) {
        try {
            response.bodyAsChannel().cancel(null)
        } catch (_: Exception) {
            // The shared client remains reusable for the next request.
        }
    }

    private suspend fun resolveCwt(
        args: ResolveStatusArgs,
        encoded: ByteArray,
    ): IdkResult<ResolvedStatus, IdkError> {
        val cose =
            coseSign1Codec
                .decode(
                    try {
                        encoded.untagStatusListCoseSign1()
                    } catch (e: IllegalArgumentException) {
                        return Err(StatusListErrors.verificationFailed(args.uri, e.message ?: "malformed status-list CWT envelope"))
                    },
                )
                .getOrElse { return Err(StatusListErrors.verificationFailed(args.uri, "malformed status-list CWT: $it")) }
                .value
        val payload = cose.payload?.value
            ?: return Err(StatusListErrors.verificationFailed(args.uri, "status-list CWT payload is detached"))
        val claimsPayload =
            try {
                unwrapCborDataItem(payload)
            } catch (e: Exception) {
                return Err(StatusListErrors.verificationFailed(args.uri, "malformed status-list CWT payload: ${e.message}"))
            }
        val type = cose.protectedHeader.typ?.value
        return when {
            isMdocIdentifierListType(type) -> resolveMdocCwt(args, cose, claimsPayload)
            args.trustedCerts != null && isMdocStatusListType(type) -> resolveMdocCwt(args, cose, claimsPayload)
            type == StatusListContentTypes.STATUSLIST_CWT -> resolveGenericCwt(args, cose, claimsPayload)
            else -> Err(StatusListErrors.verificationFailed(args.uri, "status-list CWT has an unsupported protected typ"))
        }
    }

    private fun unwrapCborDataItem(encoded: ByteArray): ByteArray {
        val decoded = Cbor.tryDecode(encoded).getOrThrow()
        return when (decoded) {
            is CborEncodedItem<*> -> decoded.value.taggedItem.value.copyOf()
            is CborTagged<*> -> if (decoded.tagNumber == 24) {
                (decoded.taggedItem as? CborByteString)?.value?.copyOf()
                    ?: error("CBOR data-item tag 24 must contain a byte string")
            } else encoded
            else -> encoded
        }
    }

    private suspend fun resolveGenericCwt(
        args: ResolveStatusArgs,
        cose: com.sphereon.crypto.core.cose.CoseSign1<*>,
        payload: ByteArray,
    ): IdkResult<ResolvedStatus, IdkError> {
        val signature =
            try {
                coseCryptoService.verify1(cose, keyInfo = null, requireX5Chain = false)
            } catch (e: Exception) {
                return Err(StatusListErrors.verificationFailed(args.uri, "status-list CWT verification failed: ${e.message}"))
            }
        if (signature.error) {
            return Err(StatusListErrors.verificationFailed(args.uri, signature.message ?: "status-list CWT signature invalid"))
        }
        return try {
            val map = Cbor.tryDecode(payload).getOrThrow() as? CborMap<*, *>
                ?: error("status-list CWT claims must be a CBOR map")
            fun item(label: Long): CborItem<*>? =
                map.value.entries.firstOrNull { (key, _) -> key is CborUInt && key.value == label }?.value
            val subject = (item(2L) as? CborString)?.value
                ?: return Err(StatusListErrors.verificationFailed(args.uri, "status-list CWT sub is required"))
            if (subject != args.uri) {
                return Err(StatusListErrors.verificationFailed(args.uri, "status-list CWT subject does not match requested URI"))
            }
            val exp = (item(4L) as? CborUInt)?.value
                ?: if (item(4L) == null) null else error("status-list CWT exp must be unsigned")
            val iat = (item(6L) as? CborUInt)?.value
                ?: if (item(6L) == null) null else error("status-list CWT iat must be unsigned")
            val now = kotlinx.datetime.Clock.System.now().epochSeconds
            validateGenericCwtTemporalClaims(
                expiresAtEpochSeconds = exp,
                nowEpochSeconds = now,
                issuedAtEpochSeconds = iat,
                requestedHistoricalEpochSeconds = args.atTime?.epochSeconds,
            ).getOrElse { return Err(StatusListErrors.verificationFailed(args.uri, it)) }
            val statusList = item(65533L) as? CborMap<*, *>
                ?: error("status-list CWT status_list claim is missing")
            fun field(name: String): CborItem<*>? =
                statusList.value.entries.firstOrNull { (key, _) -> key is CborString && key.value == name }?.value
            val bits = (field("bits") as? CborUInt)?.value
                ?: error("status-list CWT bits claim is missing or invalid")
            require(bits in setOf(1L, 2L, 4L, 8L)) { "status-list CWT bits must be one of 1, 2, 4, or 8" }
            val list = field("lst") as? CborByteString
                ?: error("status-list CWT lst claim is missing or invalid")
            val bitset = StatusListCodec.decode(list.value.encodeToBase64Url(), bits.toInt(), StatusListSpec.TOKEN_STATUS_LIST)
            val value = bitset.get(args.index)
            Ok(
                ResolvedStatus(
                    value = value,
                    purpose = null,
                    valid = value == StatusValues.VALID,
                    statusListUri = args.uri,
                    resolvedAt = args.atTime,
                    tokenIssuedAt = iat?.let { Instant.fromEpochSeconds(it) },
                    tokenExpiresAt = exp?.let { Instant.fromEpochSeconds(it) },
                ),
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (e: Exception) {
            Err(StatusListErrors.resolutionFailed(args.uri, e.message ?: "status-list CWT decode failed", e))
        }
    }

    private suspend fun resolveMdocCwt(
        args: ResolveStatusArgs,
        cose: com.sphereon.crypto.core.cose.CoseSign1<*>,
        payload: ByteArray,
    ): IdkResult<ResolvedStatus, IdkError> {
        val type = cose.protectedHeader.typ?.value
        if (!isMdocStatusListType(type) && !isMdocIdentifierListType(type)) {
            return Err(StatusListErrors.verificationFailed(args.uri, "mdoc revocation CWT has no protected status-list typ"))
        }
        validateMdocStatusListProtectedAlgorithm(cose.protectedHeader.alg)
            .getOrElse { return Err(StatusListErrors.verificationFailed(args.uri, it)) }
        if (isMdocIdentifierListType(type) && args.expectedSpec != null) {
            return Err(
                StatusListErrors.verificationFailed(
                    args.uri,
                    "mdoc Identifier List resolution must not declare a generic status-list specification",
                ),
            )
        }
        if (isMdocStatusListType(type) && args.expectedSpec == StatusListSpec.BITSTRING_STATUS_LIST) {
            return Err(
                StatusListErrors.verificationFailed(
                    args.uri,
                    "mdoc Token Status List resolution cannot use the bitstring status-list specification",
                ),
            )
        }
        if (cose.protectedHeader.x5chain == null || cose.protectedHeader.x5chain?.value?.isEmpty() == true) {
            return Err(StatusListErrors.verificationFailed(args.uri, "mdoc revocation CWT requires protected x5chain"))
        }
        val trustedCerts = args.trustedCerts
        if (trustedCerts.isNullOrEmpty()) {
            return Err(
                StatusListErrors.verificationFailed(
                    args.uri,
                    "mdoc revocation CWT verification requires explicit trusted certificates",
                ),
            )
        }
        val chain = cose.protectedHeader.x5chain!!.value.map { it.value }.toTypedArray()
        args.expectedCertificate?.let { expectedCertificate ->
            if (expectedCertificate.isEmpty() || chain.none { it.contentEquals(expectedCertificate) }) {
                return Err(
                    StatusListErrors.verificationFailed(
                        args.uri,
                        "mdoc revocation CWT certificate chain does not contain the MSO certificate pin",
                    ),
                )
            }
        }
        val chainValidation =
            try {
                x509VerifyService.verifyCertificateChain(
                    X509VerificationRequest(
                        chainDER = chain,
                        trustedCerts = trustedCerts,
                        verificationProfile = X509VerificationProfile.ISO_18013_5,
                    ),
                )
            } catch (e: Exception) {
                return Err(StatusListErrors.verificationFailed(args.uri, "mdoc revocation CWT certificate validation failed: ${e.message}"))
            }
        if (chainValidation.error) {
            return Err(
                StatusListErrors.verificationFailed(
                    args.uri,
                    "mdoc revocation CWT certificate chain is not trusted: ${chainValidation.message}",
                ),
            )
        }
        val signature =
            try {
                coseCryptoService.verify1(cose, keyInfo = null, requireX5Chain = true)
            } catch (e: Exception) {
                return Err(StatusListErrors.verificationFailed(args.uri, "mdoc revocation CWT verification failed: ${e.message}"))
            }
        if (signature.error) {
            return Err(StatusListErrors.verificationFailed(args.uri, signature.message ?: "mdoc revocation CWT signature invalid"))
        }
        val claims =
            try {
                MdocRevocationCwtClaimsCodecImpl.decode(payload)
            } catch (e: IllegalArgumentException) {
                return Err(StatusListErrors.verificationFailed(args.uri, "invalid mdoc revocation CWT claims: ${e.message}"))
            }
        if (claims.subject != null && claims.subject != args.uri) {
            return Err(StatusListErrors.verificationFailed(args.uri, "mdoc revocation CWT subject does not match requested URI"))
        }
        val now = kotlinx.datetime.Clock.System.now().epochSeconds
        // RFC 7519-style exp semantics require now (or requested historical time) to be strictly before exp.
        validateMdocStatusListTemporalClaims(
            expiresAtEpochSeconds = claims.expiresAtEpochSeconds,
            issuedAtEpochSeconds = claims.issuedAtEpochSeconds,
            ttlSeconds = claims.ttlSeconds,
            nowEpochSeconds = now,
            requestedHistoricalEpochSeconds = args.atTime?.epochSeconds,
        )
            .getOrElse { return Err(StatusListErrors.verificationFailed(args.uri, it)) }
        val issuedAt = claims.issuedAtEpochSeconds
        if (args.atTime == null && issuedAt != null && issuedAt > now) {
            return Err(StatusListErrors.verificationFailed(args.uri, "mdoc revocation CWT iat is in the future"))
        }
        val value =
            when (val payload = claims.payload) {
                is MdocStatusListPayload.Token -> {
                    if (!isMdocStatusListType(type)) {
                        return Err(
                            StatusListErrors.verificationFailed(
                                args.uri,
                                "Identifier List CWT typ does not match its Token Status List payload",
                            ),
                        )
                    }
                    if (args.expectedSpec != null && args.expectedSpec != StatusListSpec.TOKEN_STATUS_LIST) {
                        return Err(StatusListErrors.verificationFailed(args.uri, "mdoc Token Status List has an incompatible expected specification"))
                    }
                    if (args.identifier != null) {
                        return Err(StatusListErrors.verificationFailed(args.uri, "identifier was supplied for an mdoc Token Status List"))
                    }
                    val bitset =
                        try {
                            StatusListCodec.decode(payload.list.encodeToBase64Url(), 1, StatusListSpec.TOKEN_STATUS_LIST)
                        } catch (e: Exception) {
                            return Err(StatusListErrors.verificationFailed(args.uri, "invalid compressed mdoc status list: ${e.message}"))
                        }
                    if (args.index < 0 || args.index >= bitset.length) {
                        return Err(StatusListErrors.resolutionFailed(args.uri, "status index ${args.index} is outside the mdoc status list"))
                    }
                    bitset.get(args.index)
                }

                is MdocStatusListPayload.IdentifierList -> {
                    if (!isMdocIdentifierListType(type)) {
                        return Err(
                            StatusListErrors.verificationFailed(
                                args.uri,
                                "Token Status List CWT typ does not match its Identifier List payload",
                            ),
                        )
                    }
                    val identifier = args.identifier
                        ?: return Err(StatusListErrors.verificationFailed(args.uri, "mdoc Identifier List resolution requires an identifier"))
                    if (args.index != 0) {
                        return Err(StatusListErrors.verificationFailed(args.uri, "mdoc Identifier List resolution does not use an index"))
                    }
                    if (payload.identifiers.any { it.contentEquals(identifier) }) StatusValues.INVALID else StatusValues.VALID
                }
            }
        return Ok(
            ResolvedStatus(
                value = value,
                purpose = null,
                valid = value == StatusValues.VALID,
                statusListUri = args.uri,
                resolvedAt = args.atTime,
                tokenIssuedAt = claims.issuedAtEpochSeconds?.let { Instant.fromEpochSeconds(it) },
                tokenExpiresAt = Instant.fromEpochSeconds(claims.expiresAtEpochSeconds),
            ),
        )
    }

    private class StatusListHttpStatusException(
        val statusCode: Int,
        message: String,
    ) : RuntimeException(message)

    private fun decodeJwtPayload(jwt: String): JsonObject? {
        val parts = jwt.split(".")
        if (parts.size < 2) return null
        return try {
            JwsUtils.decodeBase64UrlToJson(parts[1])
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeJwtHeader(jwt: String): JsonObject? =
        try {
            JwsUtils.decodeBase64UrlToJson(jwt.substringBefore('.'))
        } catch (_: Exception) {
            null
        }

    private data class HttpFetchResult(
        val body: ByteArray,
        val contentType: String,
        val cacheControl: String?,
        val sourceUri: String,
    )

    private sealed interface FetchOutcome {
        data object Retry : FetchOutcome

        data class Fetched(val response: HttpFetchResult) : FetchOutcome

        data class Artifact(
            val body: ByteArray,
            val contentType: String,
        ) : FetchOutcome

        data class Failure(val result: ResolveResult) : FetchOutcome
    }

    private data class CachedStatusList(
        val body: ByteArray,
        val contentType: String,
    )

    private data class ValidatedFetch(
        val result: ResolveResult,
    )

    private data class FlightKey(
        val tenantId: String,
        val cacheKey: String,
    )

    private data class FlightClaim(
        val deferred: CompletableDeferred<FetchOutcome>,
        val owner: Boolean,
    )

    @Serializable
    private data class CachedStatusListEnvelope(
        val schemaVersion: Int,
        val canonicalSourceUri: String,
        val requestedUri: String,
        val bodyBase64: String,
        val contentType: String,
        val retrievedAtEpochMillis: Long,
        val effectiveTtlMillis: Long,
        val cacheControl: String?,
        val noStore: Boolean,
        val revalidationRequired: Boolean,
        val expectedSpec: String?,
        val expectedFormat: String?,
    )

    private companion object {
        private const val CACHE_NAMESPACE = "statuslist.resolver.http"
        private val CACHE_LOCAL_TTL = 5.minutes
        private const val CACHE_LOCAL_TTL_MS = 5L * 60L * 1000L
        private const val CACHE_SCHEMA_VERSION = 1
        private const val UNSPECIFIED_MARKER = "<unspecified>"
        private const val MAX_ENVELOPE_CHARS = 15 * 1024 * 1024
        private const val MAX_CONTENT_TYPE_CHARS = 512
        private const val MAX_CACHE_CONTROL_CHARS = 4096
        private const val MAX_URI_CHARS = 4096
        private const val MAX_CACHE_KEY_CHARS = 8192
        private const val MAX_IN_FLIGHT_ENTRIES = 64
        private const val HTTP_FETCH_TIMEOUT_MS = 30_000L
        private const val MAX_REDIRECTS = 3
        private const val MAX_BODY_BYTES = 10L * 1024L * 1024L
    }
}
