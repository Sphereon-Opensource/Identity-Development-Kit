/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.impl

import com.sphereon.catalog.impl.command.withTypeIdentityFormats
import com.sphereon.catalog.model.SchemaUriRef
import kotlin.test.Test
import kotlin.test.assertEquals

class CatalogVctUriTest {
    @Test
    fun catalogPreservesTypeNamesWithoutAssumingTheyAreHostedUrls() {
        for (name in listOf("https://external.example/type", "urn:eudi:pid:1", "EmployeeBadge", "1.2.3.4", "org.example.Badge")) {
            assertEquals(true, SchemaMetaValidator.isSchemaUriFor("dc+sd-jwt", name))
            val document = withTypeIdentityFormats(listOf(SchemaUriRef("dc+sd-jwt", name)), emptyList()).single()
            assertEquals("""{"vct":"$name"}""", document.bytes.decodeToString())
        }
        assertEquals(false, SchemaMetaValidator.isSchemaUriFor("dc+sd-jwt", "not a name"))
        assertEquals(false, SchemaMetaValidator.isSchemaUriFor("dc+sd-jwt", ""))
        assertEquals(false, SchemaMetaValidator.isSchemaUriFor("ldp_vc", "EmployeeBadge"))
    }
}
