package com.sphereon.data.store.credential.design.persistence

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/** Owner-verified origin of one exact immutable design version, never inferred from a missing lineage. */
sealed interface CredentialDesignVersionOrigin {
    data object Raw : CredentialDesignVersionOrigin
    /** sourceSha256 is the owner-stored governed lineage digest, including its canonical sha256: prefix. */
    data class Governed(val sourceJson: String, val sourceSha256: String) : CredentialDesignVersionOrigin
    data object ReviewRequired : CredentialDesignVersionOrigin
}

/** Reads protected evidence for the selected version, failing when it is missing or cannot be verified. */
@OptIn(ExperimentalUuidApi::class)
interface CredentialDesignVersionOriginReader {
    suspend fun readOrigin(tenantId: String, designId: Uuid, version: Int): IdkResult<CredentialDesignVersionOrigin, IdkError>
}
