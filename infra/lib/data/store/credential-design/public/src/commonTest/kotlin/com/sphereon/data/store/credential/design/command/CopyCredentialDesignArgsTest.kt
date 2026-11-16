package com.sphereon.data.store.credential.design.command

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertFails
import kotlin.test.assertEquals

class CopyCredentialDesignArgsTest {
    @Test
    fun sourceVersionAndDestinationIdentityAreRequired() {
        val missingDestination = """{"tenantId":"tenant-a","requestId":"00000000-0000-4000-8000-000000000009","sourceDesignId":"00000000-0000-4000-8000-000000000001","sourceVersion":1}"""
        val missingVersion = """{"tenantId":"tenant-a","requestId":"00000000-0000-4000-8000-000000000009","sourceDesignId":"00000000-0000-4000-8000-000000000001","credentialType":{"format":"SD_JWT_VC","vct":"urn:new"},"bindings":[]}"""
        assertFails { Json.decodeFromString(CopyCredentialDesignArgs.serializer(), missingDestination) }
        assertFails { Json.decodeFromString(CopyCredentialDesignArgs.serializer(), missingVersion) }
        val zeroVersion = """{"tenantId":"tenant-a","requestId":"00000000-0000-4000-8000-000000000009","sourceDesignId":"00000000-0000-4000-8000-000000000001","sourceVersion":0,"credentialType":{"format":"SD_JWT_VC","vct":"urn:new"},"bindings":[]}"""
        assertFails { Json.decodeFromString(CopyCredentialDesignArgs.serializer(), zeroVersion) }
        val missingRequest = """{"tenantId":"tenant-a","sourceDesignId":"00000000-0000-4000-8000-000000000001","sourceVersion":1,"credentialType":{"format":"SD_JWT_VC","vct":"urn:new"},"bindings":[]}"""
        assertFails { Json.decodeFromString(CopyCredentialDesignArgs.serializer(), missingRequest) }
        val valid = """{"tenantId":"tenant-a","requestId":"00000000-0000-4000-8000-000000000009","sourceDesignId":"00000000-0000-4000-8000-000000000001","sourceVersion":2,"credentialType":{"format":"SD_JWT_VC","vct":"urn:new"},"bindings":[]}"""
        val decoded = Json.decodeFromString(CopyCredentialDesignArgs.serializer(), valid)
        assertEquals(2, decoded.sourceVersion)
        assertEquals("urn:new", decoded.credentialType.vct)
        assertEquals(decoded, Json.decodeFromString(CopyCredentialDesignArgs.serializer(), Json.encodeToString(CopyCredentialDesignArgs.serializer(), decoded)))
    }
}