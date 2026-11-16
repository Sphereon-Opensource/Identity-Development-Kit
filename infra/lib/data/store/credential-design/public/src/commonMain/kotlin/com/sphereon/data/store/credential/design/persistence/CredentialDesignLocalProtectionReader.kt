@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class)

package com.sphereon.data.store.credential.design.persistence

import com.sphereon.data.store.credential.design.command.CredentialDesignProtectionKind
import kotlin.uuid.Uuid

/** Implemented only by a local owner that durably stores its own protection state. */
interface CredentialDesignLocalProtectionReader {
    suspend fun protectionKind(tenantId: String, designId: Uuid): CredentialDesignProtectionKind?
}
