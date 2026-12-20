/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.impl

import com.sphereon.wallet.interaction.WalletApprovalOperations
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionData
import com.sphereon.wallet.interaction.WalletInteractionPrivateSessionStore
import com.sphereon.wallet.interaction.WalletInteractionSensitiveInputAuthority
import com.sphereon.wallet.interaction.WalletInteractionSensitiveInputPurpose
import com.sphereon.wallet.interaction.WalletInteractionSensitiveInputRef
import com.sphereon.wallet.interaction.WalletInteractionSessionId
import com.sphereon.wallet.interaction.WalletSecurityGrant
import com.sphereon.wallet.interaction.WalletSecurityGrantIssuerVerifier
import com.sphereon.wallet.interaction.openableAuthorizationUri
import dev.whyoleg.cryptography.random.CryptographyRandom
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours

/**
 * Private-store backed, atomic, purpose-bound, one-use sensitive input authority.
 *
 * Security grants ([WalletInteractionSensitiveInputPurpose.INTERACTION_SECURITY_GRANT]) MUST either:
 * 1. Be explicitly minted via [issueSecurityGrant] before registration and presented with the
 *    single-use `evidence["grant_token"]` matching the exact same session and operation binding; OR
 * 2. Be verified server-side through [grantIssuerVerifier] (for example, validating a server-issued
 *    wallet-unit `activationDecisionId` across a remote command boundary), taking `assurance` and
 *    expiry strictly from the authoritative verified record and enforcing single-use replay protection.
 *
 * If neither an issued `grant_token` nor a verified server proof is present, registration fails closed.
 */
class StoreBackedWalletInteractionSensitiveInputAuthority(
    private val store: WalletInteractionPrivateSessionStore,
    private val clock: Clock = Clock.System,
    private val grantIssuerVerifier: WalletSecurityGrantIssuerVerifier? = null,
) : WalletInteractionSensitiveInputAuthority {
    private val mutex = Mutex()

    /**
     * Mints an unguessable single-use grant token for [sessionId] and persists the authoritative
     * [grant] record in the session's private store. Callers presenting a security grant to
     * [registerSecurityGrant] must supply this token in `evidence["grant_token"]`.
     */
    override suspend fun issueSecurityGrant(
        sessionId: WalletInteractionSessionId,
        grant: WalletSecurityGrant,
    ): String {
        val now = clock.now().epochSeconds
        grant.expiresAtEpochSeconds?.let { expiresAt ->
            require(expiresAt > now) { "wallet_interaction_security_grant_expired" }
        }
        return mutex.withLock {
            val issued = store.get(sessionId, ISSUED_GRANT_NAMESPACE)?.values.orEmpty()
            var grantToken: String
            do {
                grantToken = CryptographyRandom.nextBytes(32).toHex()
            } while (grantToken in issued)
            val authoritative = grant.copy(evidence = grant.evidence + (GRANT_TOKEN_EVIDENCE_KEY to grantToken))
            store.put(
                sessionId,
                WalletInteractionPrivateSessionData(
                    namespace = ISSUED_GRANT_NAMESPACE,
                    values = issued + (grantToken to json.encodeToString(WalletSecurityGrant.serializer(), authoritative)),
                ),
            )
            grantToken
        }
    }

    override suspend fun register(
        sessionId: WalletInteractionSessionId,
        purpose: WalletInteractionSensitiveInputPurpose,
        value: String,
    ): WalletInteractionSensitiveInputRef {
        require(value.isNotBlank()) { "wallet_interaction_sensitive_input_blank" }
        if (purpose == WalletInteractionSensitiveInputPurpose.INTERACTION_SECURITY_GRANT) {
            val parsed =
                runCatching { json.decodeFromString(WalletSecurityGrant.serializer(), value) }
                    .getOrElse { throw IllegalArgumentException("wallet_interaction_security_grant_malformed", it) }
            return registerSecurityGrant(sessionId, parsed)
        }
        return mutex.withLock {
            storeValueLocked(sessionId, purpose, value)
        }
    }

    override suspend fun peek(
        sessionId: WalletInteractionSessionId,
        purpose: WalletInteractionSensitiveInputPurpose,
        ref: WalletInteractionSensitiveInputRef,
    ): String? =
        mutex.withLock {
            decode(store.get(sessionId, NAMESPACE)?.values.orEmpty(), purpose, ref)
        }

    override suspend fun consume(
        sessionId: WalletInteractionSessionId,
        purpose: WalletInteractionSensitiveInputPurpose,
        ref: WalletInteractionSensitiveInputRef,
    ): String? =
        mutex.withLock {
            val existing = store.get(sessionId, NAMESPACE)?.values.orEmpty()
            val value = decode(existing, purpose, ref) ?: return@withLock null
            if (purpose == WalletInteractionSensitiveInputPurpose.OID4VCI_AUTHORIZATION_HANDOFF &&
                openableAuthorizationUri(value) == null
            ) {
                throw IllegalArgumentException("wallet_interaction_authorization_handoff_unopenable")
            }
            val remaining = existing - ref.value
            if (remaining.isEmpty()) {
                store.remove(sessionId, NAMESPACE)
            } else {
                store.put(sessionId, WalletInteractionPrivateSessionData(NAMESPACE, remaining))
            }
            value
        }

    override suspend fun clear(sessionId: WalletInteractionSessionId) {
        mutex.withLock {
            store.remove(sessionId, NAMESPACE)
            store.remove(sessionId, ISSUED_GRANT_NAMESPACE)
            store.remove(sessionId, CONSUMED_VERIFIED_GRANT_NAMESPACE)
        }
    }

    override suspend fun registerSecurityGrant(
        sessionId: WalletInteractionSessionId,
        grant: WalletSecurityGrant,
    ): WalletInteractionSensitiveInputRef {
        val hasGrantToken =
            grant.evidence[GRANT_TOKEN_EVIDENCE_KEY]
                ?.trim()
                ?.isNotEmpty() == true
        if (!hasGrantToken && grantIssuerVerifier != null) {
            val verified =
                grantIssuerVerifier.verifyAndResolve(sessionId, grant)
                    ?: throw IllegalArgumentException("wallet_interaction_security_grant_unverified")
            val now = clock.now().epochSeconds
            val expiresAt = verified.expiresAtEpochSeconds
            if (expiresAt != null && expiresAt <= now) {
                throw IllegalArgumentException("wallet_interaction_security_grant_expired")
            }
            if (grant.grantId != verified.grantId) {
                throw IllegalArgumentException("wallet_interaction_security_grant_id_mismatch")
            }
            verifySubmittedAgainstVerifiedGrant(verified = verified, submitted = grant)
            val decisionReplayKey =
                effectiveBindingValue(verified.evidence, DECISION_ID_KEYS)
            val sessionReplayKey = decisionReplayKey ?: verified.grantId
            return mutex.withLock {
                if (decisionReplayKey != null) {
                    claimGlobalVerifiedDecisionLocked(decisionReplayKey, sessionId, now)
                }
                val consumed = store.get(sessionId, CONSUMED_VERIFIED_GRANT_NAMESPACE)?.values.orEmpty()
                if (sessionReplayKey in consumed) {
                    throw IllegalArgumentException("wallet_interaction_security_grant_unknown_or_spent")
                }
                store.put(
                    sessionId,
                    WalletInteractionPrivateSessionData(
                        namespace = CONSUMED_VERIFIED_GRANT_NAMESPACE,
                        values = consumed + (sessionReplayKey to now.toString()),
                    ),
                )
                storeValueLocked(
                    sessionId = sessionId,
                    purpose = WalletInteractionSensitiveInputPurpose.INTERACTION_SECURITY_GRANT,
                    value = json.encodeToString(WalletSecurityGrant.serializer(), verified),
                )
            }
        }
        return mutex.withLock {
            val now = clock.now().epochSeconds
            val authoritative = validateAndClaimIssuedGrantLocked(sessionId, grant)
            val decisionReplayKey =
                effectiveBindingValue(authoritative.evidence, DECISION_ID_KEYS)
            if (decisionReplayKey != null) {
                claimGlobalVerifiedDecisionLocked(decisionReplayKey, sessionId, now)
                val consumed = store.get(sessionId, CONSUMED_VERIFIED_GRANT_NAMESPACE)?.values.orEmpty()
                if (decisionReplayKey in consumed) {
                    throw IllegalArgumentException("wallet_interaction_security_grant_unknown_or_spent")
                }
                store.put(
                    sessionId,
                    WalletInteractionPrivateSessionData(
                        namespace = CONSUMED_VERIFIED_GRANT_NAMESPACE,
                        values = consumed + (decisionReplayKey to now.toString()),
                    ),
                )
            }
            storeValueLocked(
                sessionId = sessionId,
                purpose = WalletInteractionSensitiveInputPurpose.INTERACTION_SECURITY_GRANT,
                value = json.encodeToString(WalletSecurityGrant.serializer(), authoritative),
            )
        }
    }

    override suspend fun consumeSecurityGrant(
        sessionId: WalletInteractionSessionId,
        ref: WalletInteractionSensitiveInputRef,
    ): WalletSecurityGrant? {
        val grant =
            consume(
                sessionId = sessionId,
                purpose = WalletInteractionSensitiveInputPurpose.INTERACTION_SECURITY_GRANT,
                ref = ref,
            )?.let { encoded -> runCatching { json.decodeFromString(WalletSecurityGrant.serializer(), encoded) }.getOrNull() }
                ?: return null
        val expiresAt = grant.expiresAtEpochSeconds
        if (expiresAt != null && expiresAt <= clock.now().epochSeconds) {
            return null
        }
        return grant
    }

    private suspend fun storeValueLocked(
        sessionId: WalletInteractionSessionId,
        purpose: WalletInteractionSensitiveInputPurpose,
        value: String,
    ): WalletInteractionSensitiveInputRef {
        val existing = store.get(sessionId, NAMESPACE)?.values.orEmpty()
        var ref: WalletInteractionSensitiveInputRef
        do {
            ref = WalletInteractionSensitiveInputRef(CryptographyRandom.nextBytes(32).toHex())
        } while (ref.value in existing)
        store.put(
            sessionId,
            WalletInteractionPrivateSessionData(
                namespace = NAMESPACE,
                values = existing + (ref.value to encode(purpose, value)),
            ),
        )
        return ref
    }

    private suspend fun validateAndClaimIssuedGrantLocked(
        sessionId: WalletInteractionSessionId,
        submitted: WalletSecurityGrant,
    ): WalletSecurityGrant {
        val grantToken =
            submitted.evidence[GRANT_TOKEN_EVIDENCE_KEY]
                ?.trim()
                ?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException("wallet_interaction_security_grant_token_missing")
        val issuedMap = store.get(sessionId, ISSUED_GRANT_NAMESPACE)?.values.orEmpty()
        val encoded =
            issuedMap[grantToken]
                ?: throw IllegalArgumentException("wallet_interaction_security_grant_unknown_or_spent")
        val issued =
            runCatching { json.decodeFromString(WalletSecurityGrant.serializer(), encoded) }
                .getOrElse { throw IllegalArgumentException("wallet_interaction_security_grant_corrupt", it) }

        val remaining = issuedMap - grantToken
        val now = clock.now().epochSeconds
        val expiresAt = issued.expiresAtEpochSeconds
        if (expiresAt != null && expiresAt <= now) {
            writeIssuedGrantsLocked(sessionId, remaining)
            throw IllegalArgumentException("wallet_interaction_security_grant_expired")
        }
        if (submitted.grantId != issued.grantId) {
            throw IllegalArgumentException("wallet_interaction_security_grant_id_mismatch")
        }
        verifyBindingEvidenceMatch(issued.evidence, submitted.evidence)
        // Single-use atomic removal of the issued token once validated.
        writeIssuedGrantsLocked(sessionId, remaining)
        // Authoritatively return the issued grant so caller cannot escalate assurance or extend expiry.
        return issued
    }

    private suspend fun claimGlobalVerifiedDecisionLocked(
        decisionId: String,
        sessionId: WalletInteractionSessionId,
        nowEpochSeconds: Long,
    ) {
        val markerSession = consumedDecisionSessionId(decisionId)
        val claimed =
            store.claimIfAbsent(
                sessionId = markerSession,
                data =
                    WalletInteractionPrivateSessionData(
                        namespace = CONSUMED_VERIFIED_GRANT_NAMESPACE,
                        values =
                            mapOf(
                                "sessionId" to sessionId.value,
                                "consumedAt" to nowEpochSeconds.toString(),
                            ),
                    ),
                ttl = CONSUMED_VERIFIED_DECISION_TTL,
            )
        if (!claimed) {
            throw IllegalArgumentException("wallet_interaction_security_grant_unknown_or_spent")
        }
    }

    private fun verifyBindingEvidenceMatch(
        expectedEvidence: Map<String, String>,
        submittedEvidence: Map<String, String>,
    ) {
        for (keys in BINDING_EVIDENCE_KEY_GROUPS) {
            val expectedValue = effectiveBindingValue(expectedEvidence, keys)
            val submittedValue = effectiveBindingValue(submittedEvidence, keys)
            if (expectedValue != submittedValue) {
                throw IllegalArgumentException("wallet_interaction_security_grant_binding_mismatch:${keys.first()}")
            }
        }
    }

    private suspend fun writeIssuedGrantsLocked(
        sessionId: WalletInteractionSessionId,
        remaining: Map<String, String>,
    ) {
        if (remaining.isEmpty()) {
            store.remove(sessionId, ISSUED_GRANT_NAMESPACE)
        } else {
            store.put(sessionId, WalletInteractionPrivateSessionData(ISSUED_GRANT_NAMESPACE, remaining))
        }
    }

    private fun encode(purpose: WalletInteractionSensitiveInputPurpose, value: String): String = "${purpose.name}:$value"

    private fun decode(
        existing: Map<String, String>,
        purpose: WalletInteractionSensitiveInputPurpose,
        ref: WalletInteractionSensitiveInputRef,
    ): String? {
        val encoded = existing[ref.value] ?: return null
        val expectedPrefix = "${purpose.name}:"
        if (!encoded.startsWith(expectedPrefix)) return null
        return encoded.removePrefix(expectedPrefix)
    }

    private fun ByteArray.toHex(): String = joinToString(separator = "") { byte -> byte.toUByte().toString(16).padStart(2, '0') }

    companion object {
        const val GRANT_TOKEN_EVIDENCE_KEY = "grant_token"
        private const val NAMESPACE = "wallet.interaction.sensitive-input"
        private const val ISSUED_GRANT_NAMESPACE = "wallet.interaction.issued-security-grant"
        private const val CONSUMED_VERIFIED_GRANT_NAMESPACE = "wallet.interaction.consumed-verified-security-grant"
        private const val CONSUMED_DECISION_SESSION_PREFIX = "__consumed_activation_decision__:"
        internal val CONSUMED_VERIFIED_DECISION_TTL = 24.hours
        private val DECISION_ID_KEYS =
            listOf("activation_decision_id", "activationDecisionId", "decision_id", "decisionId")
        private val BINDING_EVIDENCE_KEY_GROUPS =
            listOf(
                listOf("challenge_id", "challengeId"),
                listOf("wallet_unit_id", "walletUnitId"),
                listOf("wallet_account_id", "walletAccountId"),
                listOf("operation_binding", "operationBinding"),
                listOf("operation_hash", "operationHash"),
                listOf("operation_type", "operationType"),
                DECISION_ID_KEYS,
                listOf("operation_key_ref", "operationKeyRef", "keyRef"),
                listOf("nonce"),
                listOf("audience"),
                listOf(WalletApprovalOperations.EVIDENCE_KEY),
            )
        private val json = Json { encodeDefaults = true }

        private fun consumedDecisionSessionId(decisionId: String): WalletInteractionSessionId =
            WalletInteractionSessionId("$CONSUMED_DECISION_SESSION_PREFIX$decisionId")

        /**
         * Verifies that every binding field present in [submitted] is internally consistent across
         * snake_case/camelCase aliases and matches the authoritative [verified] grant produced by a
         * [WalletSecurityGrantIssuerVerifier]. Rejects any snake/camel conflict, blank binding
         * value, or caller-supplied field that differs from [verified].
         */
        fun verifySubmittedAgainstVerifiedGrant(
            verified: WalletSecurityGrant,
            submitted: WalletSecurityGrant,
        ) {
            for (keys in BINDING_EVIDENCE_KEY_GROUPS) {
                val canonical = keys.first()
                val verifiedValue = effectiveBindingValue(verified.evidence, keys)
                val submittedValue = effectiveBindingValue(submitted.evidence, keys)
                if (submittedValue != null) {
                    if (canonical == WalletApprovalOperations.EVIDENCE_KEY) {
                        val expectedOps = WalletApprovalOperations.decode(verified.evidence)
                        val submittedOps = WalletApprovalOperations.decode(submitted.evidence)
                        if (expectedOps == null || submittedOps == null || expectedOps != submittedOps) {
                            throw IllegalArgumentException("wallet_interaction_security_grant_binding_mismatch:$canonical")
                        }
                    } else if (verifiedValue != submittedValue) {
                        throw IllegalArgumentException("wallet_interaction_security_grant_binding_mismatch:$canonical")
                    }
                }
            }
        }

        fun effectiveBindingValue(
            evidence: Map<String, String>,
            keys: List<String>,
        ): String? {
            val canonical = keys.first()
            var resolved: String? = null
            for (key in keys) {
                if (key !in evidence) continue
                val value = evidence.getValue(key).trim()
                if (value.isEmpty()) {
                    throw IllegalArgumentException("wallet_interaction_security_grant_binding_mismatch:$canonical")
                }
                if (resolved != null && resolved != value) {
                    throw IllegalArgumentException("wallet_interaction_security_grant_binding_mismatch:$canonical")
                }
                resolved = value
            }
            return resolved
        }
    }
}
