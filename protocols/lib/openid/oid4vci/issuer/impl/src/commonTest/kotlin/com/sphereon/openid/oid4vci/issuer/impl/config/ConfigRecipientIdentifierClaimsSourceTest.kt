/*
 * (c) 2026 Sphereon International B.V.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.sphereon.openid.oid4vci.issuer.impl.config

import com.sphereon.openid.oid4vci.issuer.hook.RecipientIdentifierClaim
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals

/** The designated identifier claims come from `oid4vci.issuer.recipient-identifier-claims`. */
class ConfigRecipientIdentifierClaimsSourceTest {
    private suspend fun designated(value: String?): List<RecipientIdentifierClaim> {
        val properties = if (value == null) emptyMap() else mapOf<String, Any>("oid4vci.issuer.recipient-identifier-claims" to value)
        return ConfigRecipientIdentifierClaimsSource(TestSessionExecution(TestPrincipalConfigService(properties))).designated()
    }

    @Test
    fun noConfigurationDesignatesTheEmailClaim() = runTest {
        assertEquals(listOf(RecipientIdentifierClaim("email", "email")), designated(null))
        assertEquals(listOf(RecipientIdentifierClaim("email", "email")), designated("  "))
    }

    @Test
    fun aClaimAloneIsAnIdentifierTypeOfTheSameName() = runTest {
        assertEquals(
            listOf(RecipientIdentifierClaim("email", "email"), RecipientIdentifierClaim("phone_number", "phone_number")),
            designated("email, phone_number"),
        )
    }

    @Test
    fun aClaimEqualsTypeMapsTheClaimToThatIdentifierType() = runTest {
        assertEquals(
            listOf(RecipientIdentifierClaim("eduperson_principal_name", "eppn"), RecipientIdentifierClaim("email", "email")),
            designated("eduperson_principal_name=eppn,email"),
        )
    }

    @Test
    fun subIsNotAValidEntryAndBlankEntriesAreSkipped() = runTest {
        assertEquals(listOf(RecipientIdentifierClaim("email", "email")), designated("sub, ,sub=subject,email,email"))
    }

    @Test
    fun anIdentifierTypeOfSubOrOidcSubjectIsSkipped() = runTest {
        assertEquals(
            listOf(RecipientIdentifierClaim("email", "email")),
            designated("preferred_username=oidc_subject,other=sub,email"),
        )
        assertEquals(emptyList(), designated("preferred_username=oidc_subject"))
    }

    @Test
    fun aSecondEqualsSignMakesTheEntryInvalid() = runTest {
        assertEquals(listOf(RecipientIdentifierClaim("email", "email")), designated("claim=a=b,email"))
    }

    @Test
    fun everyEntryInvalidFailsClosedToAnEmptyList() = runTest {
        assertEquals(emptyList(), designated("sub,claim=a=b"))
    }

    @Test
    fun aValueOfOnlyCommasDesignatesNothingAndIsWarnedAbout() = runTest {
        assertEquals(emptyList(), designated(","))
        assertEquals(emptyList(), designated(" , ,"))
        assertEquals(true, ConfigRecipientIdentifierClaimsSource.parse(",").warns, "matching by designated claims is off: say so")
        assertEquals(false, ConfigRecipientIdentifierClaimsSource.parse("email,").warns, "a trailing comma beside a valid entry is harmless")
        assertEquals(true, ConfigRecipientIdentifierClaimsSource.parse("sub,email").warns)
    }

    @Test
    fun anEmptyClaimNameIsSkipped() = runTest {
        assertEquals(listOf(RecipientIdentifierClaim("email", "email")), designated("=eppn,email"))
    }

    @Test
    fun anEmptyIdentifierTypeFallsBackToTheClaimNameAndSpacesAroundEqualsAreTrimmed() = runTest {
        assertEquals(listOf(RecipientIdentifierClaim("upn", "upn")), designated("upn="))
        assertEquals(listOf(RecipientIdentifierClaim("eduperson_principal_name", "eppn")), designated(" eduperson_principal_name = eppn "))
    }

    @Test
    fun theReservedIdentifierTypeIsMatchedCaseInsensitivelyButTheClaimNameIsNot() = runTest {
        assertEquals(emptyList(), designated("preferred_username=OIDC_SUBJECT,other=Oidc_Subject,x=SUB"))
        assertEquals(listOf(RecipientIdentifierClaim("Sub", "subject_id")), designated("Sub=subject_id"))
    }

    @Test
    fun aSkippedValueIsWarnedAboutOncePerDistinctRawValue() {
        assertEquals(true, ConfigRecipientIdentifierClaimsSource.claimWarning("warn-once-a=b=c"))
        assertEquals(false, ConfigRecipientIdentifierClaimsSource.claimWarning("warn-once-a=b=c"))
        assertEquals(true, ConfigRecipientIdentifierClaimsSource.claimWarning("warn-once-other=b=c"))
    }
}
