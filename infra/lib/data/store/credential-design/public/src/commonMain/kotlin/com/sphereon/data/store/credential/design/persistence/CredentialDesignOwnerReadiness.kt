package com.sphereon.data.store.credential.design.persistence

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

/**
 * Readiness of an active credential-design storage owner.
 *
 * An embedding host selecting a blob-backed owner must check this capability on that
 * owner before reporting ready. Generic HTTP blob access does not provide protected
 * owner access. Hosts selecting another owner need not depend on blob storage.
 */
interface CredentialDesignOwnerReadiness {
    suspend fun checkOwnerReadiness(): IdkResult<Unit, IdkError>
}
