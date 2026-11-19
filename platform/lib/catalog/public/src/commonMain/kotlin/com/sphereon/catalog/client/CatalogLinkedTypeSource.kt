/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.client

import com.sphereon.catalog.model.AttestationSchemaDocument
import com.sphereon.catalog.model.SchemaUriRef
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError

data class LinkedTypeSnapshot(
    val vct: String? = null,
    val doctype: String? = null,
    val schemaURIs: List<SchemaUriRef> = emptyList(),
    val documents: List<AttestationSchemaDocument> = emptyList(),
    /**
     * For a W3C VCDM type (1.1 or 2.0): its OpenID4VCI `credential_definition` as a JSON object (`@context` and
     * `type`). The linked type does not fix the wire format; the link names the formats and the catalog stores this
     * definition as the format document of each of them.
     */
    val credentialDefinition: String? = null,
)

interface CatalogLinkedTypeSource {
    suspend fun resolve(
        designId: String?,
        vctId: String?
    ): IdkResult<LinkedTypeSnapshot?, IdkError>
}
