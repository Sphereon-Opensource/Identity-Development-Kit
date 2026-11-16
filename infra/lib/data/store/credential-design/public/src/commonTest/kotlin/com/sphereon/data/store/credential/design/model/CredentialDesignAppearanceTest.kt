@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)

package com.sphereon.data.store.credential.design.model

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Clock
import kotlin.uuid.Uuid

class CredentialDesignAppearanceTest {
    @Test
    fun appearanceChangesPreserveSemanticConstraintsAndPins() {
        val path = listOf(ClaimPathSegment.Property("award"))
        val originalClaim = ClaimPresentation(path = path, labels = emptyList(), mandatory = true,
            sdPolicy = SdPolicy.NEVER, entryCodes = listOf("A"), unit = "hours", defaultValue = "A")
        val now = Clock.System.now()
        val original = CredentialDesignRecord(id = Uuid.random(), tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = emptyList(), displays = emptyList(), claims = listOf(originalClaim), contentHash = "source-hash",
            createdAt = now, updatedAt = now)
        val changed = original.withAppearance(CredentialDesignAppearancePatch(claims = listOf(
            CredentialDesignClaimAppearance(path = path, labels = listOf(ClaimLabel(locale = "en", label = "Award")), order = 2, group = "Learning"),
        )))
        assertEquals(originalClaim.copy(labels = changed.claims.single().labels, order = 2, group = "Learning"), changed.claims.single())
        assertEquals(original.bindings, changed.bindings)
        assertEquals(original.semanticAttributeSetRef, changed.semanticAttributeSetRef)
        assertNull(changed.contentHash)
    }

    @Test
    fun appearanceWireRetainsTypedPathSegments() {
        val path = listOf(ClaimPathSegment.Property("items"), ClaimPathSegment.AnyArrayElement,
            ClaimPathSegment.Property("0"), ClaimPathSegment.Index(0))
        val patch = CredentialDesignAppearancePatch(claims = listOf(
            CredentialDesignClaimAppearance(path = path, labels = emptyList(), order = 1),
        ))
        val json = kotlinx.serialization.json.Json
        val wire = json.encodeToString(CredentialDesignAppearancePatch.serializer(), patch)
        assertEquals(patch, json.decodeFromString(CredentialDesignAppearancePatch.serializer(), wire))
    }

    @Test
    fun duplicateAndUnknownPathsAreRejected() {
        val path = listOf(ClaimPathSegment.Property("award"))
        val now = Clock.System.now()
        val original = CredentialDesignRecord(id = Uuid.random(), tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            bindings = emptyList(), displays = emptyList(), claims = listOf(ClaimPresentation(path = path, labels = emptyList())),
            createdAt = now, updatedAt = now)
        val appearance = CredentialDesignClaimAppearance(path = path, labels = emptyList(), order = 0)
        assertFailsWith<IllegalArgumentException> { original.withAppearance(CredentialDesignAppearancePatch(claims = listOf(appearance, appearance))) }
        val unknown = appearance.copy(path = listOf(ClaimPathSegment.Property("other")))
        assertFailsWith<IllegalArgumentException> { original.withAppearance(CredentialDesignAppearancePatch(claims = listOf(unknown))) }
    }
}
