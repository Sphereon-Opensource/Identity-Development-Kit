@file:OptIn(kotlin.uuid.ExperimentalUuidApi::class, kotlin.time.ExperimentalTime::class)

package com.sphereon.data.store.credential.design.validation

import com.sphereon.data.store.credential.design.model.*
import io.konform.validation.Invalid
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.uuid.Uuid

class CredentialDesignClaimPathValidationTest {
    @Test
    fun rawDesignRejectsNegativeArrayIndexWithoutRejectingValidTypedSegments() {
        val now = Clock.System.now()
        val design = CredentialDesignRecord(
            id = Uuid.random(), tenantId = "tenant", hostingMode = DesignHostingMode.LOCAL,
            credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:award"),
            bindings = listOf(DesignBinding(vct = "urn:award")),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Award")),
            claims = listOf(ClaimPresentation(path = listOf(ClaimPathSegment.Property("items"), ClaimPathSegment.Index(-1)), labels = emptyList())),
            createdAt = now, updatedAt = now,
        )
        assertTrue(credentialDesignRecordValidator(design) is Invalid)
        val args = com.sphereon.data.store.credential.design.command.CreateCredentialDesignArgs(
            "tenant", CreateCredentialDesignInput(bindings = design.bindings, credentialType = design.credentialType, displays = design.displays, claims = design.claims),
        )
        assertTrue(createCredentialDesignValidator(CredentialDesignValidationConfig())(args) is Invalid)
        val valid = design.copy(claims = listOf(ClaimPresentation(path = listOf(
            ClaimPathSegment.Property("0"), ClaimPathSegment.Index(0), ClaimPathSegment.AnyArrayElement,
        ), labels = emptyList())))
        assertFalse(credentialDesignRecordValidator(valid) is Invalid)
    }
}
