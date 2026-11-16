/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.credential.store

import com.sphereon.wallet.credential.WalletUnitStore

/**
 * Public session-graph accessor for the wallet-unit store. The graph implementation remains a
 * final-app choice; consumers only depend on this contract and never on wallet-app-impl.
 * Wallet implementations contribute this accessor; importing the public model alone must not
 * require an in-process store.
 */
interface WalletUnitStoreGraph {
    val walletUnitStore: WalletUnitStore
}
