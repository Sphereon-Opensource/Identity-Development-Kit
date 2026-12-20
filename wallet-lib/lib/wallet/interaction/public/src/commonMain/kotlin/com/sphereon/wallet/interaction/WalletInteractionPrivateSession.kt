/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction

import kotlinx.serialization.Serializable
import kotlin.time.Duration

@Serializable
data class WalletInteractionPrivateSessionData(
    val namespace: String,
    val values: Map<String, String> = emptyMap(),
) {
    init {
        require(namespace.isNotBlank()) { "wallet_interaction_private_session_namespace_blank" }
    }
}

interface WalletInteractionPrivateSessionStore {
    suspend fun put(
        sessionId: WalletInteractionSessionId,
        data: WalletInteractionPrivateSessionData,
    )

    suspend fun get(
        sessionId: WalletInteractionSessionId,
        namespace: String,
    ): WalletInteractionPrivateSessionData?

    /**
     * Atomically writes [data] for ([sessionId], [data.namespace]) only when no live entry exists,
     * expiring after [ttl]. Returns `true` if claimed, `false` if already present.
     */
    suspend fun claimIfAbsent(
        sessionId: WalletInteractionSessionId,
        data: WalletInteractionPrivateSessionData,
        ttl: Duration = Duration.INFINITE,
    ): Boolean {
        if (get(sessionId, data.namespace) != null) return false
        put(sessionId, data)
        return true
    }

    suspend fun remove(
        sessionId: WalletInteractionSessionId,
        namespace: String,
    )

    suspend fun removeSession(sessionId: WalletInteractionSessionId)

    companion object {
        val none: WalletInteractionPrivateSessionStore =
            object : WalletInteractionPrivateSessionStore {
                override suspend fun put(
                    sessionId: WalletInteractionSessionId,
                    data: WalletInteractionPrivateSessionData,
                ) {
                    // Intentionally empty. Use only for stateless tests/adapters.
                }

                override suspend fun get(
                    sessionId: WalletInteractionSessionId,
                    namespace: String,
                ): WalletInteractionPrivateSessionData? = null

                override suspend fun remove(
                    sessionId: WalletInteractionSessionId,
                    namespace: String,
                ) {
                    // Intentionally empty. Use only for stateless tests/adapters.
                }

                override suspend fun removeSession(sessionId: WalletInteractionSessionId) {
                    // Intentionally empty. Use only for stateless tests/adapters.
                }
            }
    }
}
