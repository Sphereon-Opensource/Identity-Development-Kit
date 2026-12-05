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

package com.sphereon.identity.idv.wallet

import com.sphereon.openid.oid4vp.dcql.DcqlQuery

/**
 * What a verified wallet presentation proves on its own, before the method's caps apply.
 *
 * - A presentation is holder bound when every credential query of the DCQL query requires
 *   cryptographic holder binding (the DCQL default); the verifier refuses a response without it.
 *   A bearer presentation authenticates nobody.
 * - A PID is a credential of the EUDI person identification data type: an SD-JWT VC whose `vct`
 *   starts with `urn:eudi:pid:` or an mdoc of doctype `eu.europa.ec.eudi.pid.1`.
 */
object WalletPresentationLevels {
    private const val PID_VCT_PREFIX = "urn:eudi:pid:"
    private const val PID_DOCTYPE = "eu.europa.ec.eudi.pid.1"

    fun holderBound(query: DcqlQuery): Boolean = query.credentials.isNotEmpty() && query.credentials.all { it.require_cryptographic_holder_binding }

    fun isPid(credentialType: String): Boolean = credentialType.startsWith(PID_VCT_PREFIX) || credentialType == PID_DOCTYPE
}
