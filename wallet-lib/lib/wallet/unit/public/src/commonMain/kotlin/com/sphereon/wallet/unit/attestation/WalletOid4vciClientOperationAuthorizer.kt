/* Copyright 2026 Sphereon International B.V. */
package com.sphereon.wallet.unit.attestation

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.*

/** Rejoins an OAuth operation locator to the original server-owned native interaction record. */
interface WalletOid4vciClientOperationAuthorizer {
    suspend fun authorize(binding: WalletOid4vciClientBinding): IdkResult<Unit, IdkError>
}

@Inject @SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<WalletOid4vciClientOperationAuthorizer>())
class UnavailableWalletOid4vciClientOperationAuthorizer : WalletOid4vciClientOperationAuthorizer {
    override suspend fun authorize(binding: WalletOid4vciClientBinding): IdkResult<Unit, IdkError> =
        Err(IdkError.FORBIDDEN_ERROR(message = "Native OAuth interaction authorization is unavailable"))
}
