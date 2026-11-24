/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.issuer.impl.command

import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * A fresh `notification_id` for a credential response (OID4VCI 1.0 Section 8.3). The issuer metadata always advertises
 * the notification endpoint, and a wallet can only use that endpoint with an id from the response (Section 11), so a
 * response that delivers credentials carries one unless a format handler already supplied it. Sending a notification
 * stays optional for the wallet; the issuance succeeded when the credential was delivered.
 */
@OptIn(ExperimentalUuidApi::class)
internal fun newNotificationId(): String = Uuid.random().toString()
