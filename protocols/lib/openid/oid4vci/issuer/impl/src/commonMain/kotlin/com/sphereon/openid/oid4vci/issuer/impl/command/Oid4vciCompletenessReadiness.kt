package com.sphereon.openid.oid4vci.issuer.impl.command

import com.sphereon.openid.oid4vci.issuer.lifecycle.Oid4vciCompletenessLifecycleResult

/**
 * The one rule for when a deferred credential may be signed: nothing defers it, no approval is
 * outstanding and no required claim is missing. A rejected approval is handled separately by callers.
 */
internal fun Oid4vciCompletenessLifecycleResult.readyToSign(): Boolean =
    !shouldDefer && !awaitingApproval && missingRequiredClaims.isEmpty()
