/*
 * Copyright 2026 Sphereon International B.V.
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

package com.sphereon.wallet.credential.store

/**
 * Configuration key naming the blob store that holds the wallet's local data: wallet units, storage
 * profiles, credential envelopes and bodies, issuance sessions, deferred secrets, the operation queue
 * and the device id. There is no default store; the key must be set.
 */
const val WALLET_STORE_ID_KEY: String = "wallet.store-id"
