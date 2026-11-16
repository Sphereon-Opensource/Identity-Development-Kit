package com.sphereon.data.store.credential.design.persistence

import com.sphereon.data.store.credential.design.model.CredentialDesignRecord

/** Owner update using the exact record that was read before constructing the candidate. */
interface ConditionalCredentialDesignRepository {
    suspend fun updateIfUnchanged(expected: CredentialDesignRecord, candidate: CredentialDesignRecord): CredentialDesignRecord
    suspend fun deleteIfUnchanged(expected: CredentialDesignRecord): Boolean
}
