/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction

import kotlinx.serialization.Serializable

/** A bearer reference to sensitive protocol material. The referenced value never enters public state. */
@Serializable
data class WalletInteractionSensitiveInputRef(
    val value: String,
) {
    init {
        require(value.isNotBlank()) { "wallet_interaction_sensitive_input_ref_blank" }
    }

    override fun toString(): String = "WalletInteractionSensitiveInputRef([redacted])"
}

@Serializable
enum class WalletInteractionSensitiveInputPurpose {
    OID4VCI_TRANSACTION_CODE,
    OID4VCI_AUTHORIZATION_HANDOFF,
    OID4VCI_AUTHORIZATION_CALLBACK,
    PROTOCOL_COMPLETION_HANDOFF,
    INTERACTION_SECURITY_GRANT,
}

/**
 * Non-serializable, session-scoped authority for one-use sensitive inputs. Implementations must
 * bind every value to both the interaction session and [WalletInteractionSensitiveInputPurpose],
 * return it at most once, and remove all outstanding values when the interaction terminates.
 */
interface WalletInteractionSensitiveInputAuthority {
    suspend fun register(
        sessionId: WalletInteractionSessionId,
        purpose: WalletInteractionSensitiveInputPurpose,
        value: String,
    ): WalletInteractionSensitiveInputRef

    suspend fun consume(
        sessionId: WalletInteractionSessionId,
        purpose: WalletInteractionSensitiveInputPurpose,
        ref: WalletInteractionSensitiveInputRef,
    ): String?

    /**
     * Validate and spend one authorization handoff in its owning runtime. Remote authorities
     * override this through the backend's typed validate-before-spend command; they must not
     * expose a separate remote peek of the sensitive value.
     */
    suspend fun consumeAuthorizationHandoff(
        sessionId: WalletInteractionSessionId,
        ref: WalletInteractionSensitiveInputRef,
    ): String? {
        val pending = peek(sessionId, WalletInteractionSensitiveInputPurpose.OID4VCI_AUTHORIZATION_HANDOFF, ref)
            ?: return null
        require(openableAuthorizationUri(pending) != null) { "wallet_interaction_authorization_handoff_unopenable" }
        return consume(sessionId, WalletInteractionSensitiveInputPurpose.OID4VCI_AUTHORIZATION_HANDOFF, ref)
    }

    /**
     * Return the bound value without spending it. Authorization-handoff callers validate before
     * [consume] in the local default; remote authorization handoffs use their owning command.
     */
    suspend fun peek(
        sessionId: WalletInteractionSessionId,
        purpose: WalletInteractionSensitiveInputPurpose,
        ref: WalletInteractionSensitiveInputRef,
    ): String? = throw UnsupportedOperationException("wallet_interaction_sensitive_input_peek_required")

    /**
     * Mints an unguessable, single-use, session-bound grant token for an authoritative [grant]
     * verified by a trusted local ceremony producer before submitting it to [registerSecurityGrant].
     * Remote client authorities leave this unsupported; server-side command handlers verify remote
     * proofs (such as wallet-unit `activationDecisionId`) through [WalletSecurityGrantIssuerVerifier].
     */
    suspend fun issueSecurityGrant(
        sessionId: WalletInteractionSessionId,
        grant: WalletSecurityGrant,
    ): String = throw UnsupportedOperationException("wallet_interaction_security_grant_issue_unsupported")

    suspend fun registerSecurityGrant(
        sessionId: WalletInteractionSessionId,
        grant: WalletSecurityGrant,
    ): WalletInteractionSensitiveInputRef

    suspend fun consumeSecurityGrant(
        sessionId: WalletInteractionSessionId,
        ref: WalletInteractionSensitiveInputRef,
    ): WalletSecurityGrant?

    suspend fun clear(sessionId: WalletInteractionSessionId)
}

/**
 * Server-side verifier for security grants arriving across a remote command boundary without a
 * pre-issued local `grant_token` (for example, a remote host/BFF registering a grant backed by a
 * server-issued wallet-unit `activationDecisionId`).
 *
 * Implementations MUST verify the submitted proof against an authoritative server record (never
 * trusting caller-asserted `assurance` or `expiresAtEpochSeconds`) and return the authoritative
 * [WalletSecurityGrant] to mint and register once, or `null` to fail closed.
 */
fun interface WalletSecurityGrantIssuerVerifier {
    suspend fun verifyAndResolve(
        sessionId: WalletInteractionSessionId,
        submitted: WalletSecurityGrant,
    ): WalletSecurityGrant?
}
