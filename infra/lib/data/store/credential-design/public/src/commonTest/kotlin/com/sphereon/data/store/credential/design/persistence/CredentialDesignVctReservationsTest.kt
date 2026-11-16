@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)
package com.sphereon.data.store.credential.design.persistence

import com.sphereon.data.store.credential.design.model.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Clock
import kotlin.uuid.Uuid

class CredentialDesignVctReservationsTest {
    private fun record(vct: String, bindings: List<DesignBinding> = emptyList()): CredentialDesignRecord {
        val now = Clock.System.now()
        return CredentialDesignRecord(id = Uuid.random(), tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = vct), bindings = bindings,
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")), createdAt = now, updatedAt = now)
    }
    @Test fun currentAndOnlyCallerSelectedPublishedVersionsContributeIdentities() {
        val current = record("urn:y", listOf(DesignBinding(vct = "urn:binding"), DesignBinding(vct = " ")))
        val published = record("urn:x", listOf(DesignBinding(vct = "urn:binding")))
        assertEquals(setOf("urn:y", "urn:x", "urn:binding"), reservedCredentialDesignVcts(current, listOf(published)))
        assertEquals(setOf("urn:y", "urn:binding"), reservedCredentialDesignVcts(current, emptyList()))
    }
}
