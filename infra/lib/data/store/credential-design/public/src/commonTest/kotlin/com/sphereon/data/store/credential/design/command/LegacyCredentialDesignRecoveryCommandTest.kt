package com.sphereon.data.store.credential.design.command

import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertFails

class LegacyCredentialDesignRecoveryCommandTest {
    @Test
    fun `recovery wire input requires an exact reviewed digest`() {
        val base = """{"requestId":"00000000-0000-4000-8000-000000000001","credentialType":{"format":"SD_JWT_VC","vct":"urn:award"},"bindings":[]"""
        assertFails { Json.decodeFromString(RecoverLegacyCredentialDesignInput.serializer(), "$base}") }
        assertFails { Json.decodeFromString(RecoverLegacyCredentialDesignInput.serializer(), "$base,\"sourceSha256\":\"sha256:wrong\"}") }
        Json.decodeFromString(RecoverLegacyCredentialDesignInput.serializer(), "$base,\"sourceSha256\":\"sha256:${"a".repeat(64)}\"}")
    }
}
