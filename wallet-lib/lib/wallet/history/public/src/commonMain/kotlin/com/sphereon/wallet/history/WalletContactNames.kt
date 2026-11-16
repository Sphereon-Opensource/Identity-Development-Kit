/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/**
 * The names under which a wallet unit knows its contacts. A contact gets its name on first contact
 * from what the party's metadata says about it; the holder can replace that name, and from then on
 * the holder's name is the one shown for every interaction with the party.
 *
 * A host that keeps contact names contributes one source into the session graph. A wallet without a
 * source shows the name its own contact directory holds.
 */
interface WalletContactNameSource {
    /** The name of [partyId] in this wallet unit, or null when this source has none. */
    suspend fun nameOf(
        walletUnitId: String,
        partyId: String,
    ): String?

    /**
     * Stores the holder's name for [partyId]. A null or blank [name] removes the holder's name, so
     * the default from the party's metadata shows again.
     */
    suspend fun rename(
        walletUnitId: String,
        partyId: String,
        name: String?,
    ): IdkResult<Unit, IdkError>
}
