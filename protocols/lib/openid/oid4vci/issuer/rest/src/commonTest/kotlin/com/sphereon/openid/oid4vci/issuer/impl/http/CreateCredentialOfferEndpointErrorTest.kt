/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vci.issuer.impl.http

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpBody
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.error.DefaultRestErrorRenderer
import com.sphereon.openid.oid4vci.issuer.command.ISSUANCE_DESIGN_REBIND_REQUIRED
import com.sphereon.openid.oid4vci.issuer.command.OID4VCI_OFFER_NOTHING_WRITTEN_META
import com.sphereon.openid.oid4vci.issuer.command.issuanceDesignReviewRequiredError
import com.sphereon.openid.oid4vci.issuer.command.markNothingWritten
import com.sphereon.openid.oid4vci.rest.CreateCredentialOfferInput
import com.sphereon.openid.oid4vci.rest.CreateCredentialOfferOutput
import com.sphereon.openid.oid4vci.rest.CreateCredentialOfferServiceCommand
import com.sphereon.openid.oid4vci.rest.impl.command.CreateCredentialOfferEndpointCommandImpl
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The backend offer endpoint answers a design that awaits review as a conflict the operator can act on. */
class CreateCredentialOfferEndpointErrorTest {
    private class RefusingCreateOfferService(private val refusal: IdkError) : CreateCredentialOfferServiceCommand {
        override val id: String get() = commandId
        override val isEnabled: Boolean get() = true
        override val inputTypeToken: TypeToken<CreateCredentialOfferInput> = typeToken()
        override val outputTypeToken: TypeToken<CreateCredentialOfferOutput> = typeToken()

        override suspend fun execute(args: CreateCredentialOfferInput): IdkResult<CreateCredentialOfferOutput, IdkError> = Err(refusal)
    }

    @Test
    fun aDesignAwaitingReviewRendersAsConflictWithItsCodeAndDetails() =
        runTest {
            val command =
                CreateCredentialOfferEndpointCommandImpl(
                    TestSessionExecution(),
                    RefusingCreateOfferService(issuanceDesignReviewRequiredError().markNothingWritten()),
                )

            val result =
                command.execute(
                    GenericHttpRequest(
                        method = "POST",
                        path = "/instances/916db5c4-c268-4fb6-a02a-af2d4bdb7462/backend/credential/offers",
                        bodyContent = GenericHttpBody.ofText("""{"credential_configuration_ids":["Pid"]}"""),
                    ),
                )

            assertTrue(result.isErr)
            assertEquals(ErrorCategory.CONFLICT, result.error.category)
            // The backend REST adapter renders refusals with the default renderer.
            val response = DefaultRestErrorRenderer().render(result.error, null)
            assertEquals(409, response.statusCode)
            val error = Json.parseToJsonElement(response.body.orEmpty()).jsonObject.getValue("error").jsonObject
            assertEquals(ISSUANCE_DESIGN_REBIND_REQUIRED, error.getValue("code").jsonPrimitive.content)
            assertEquals("CONFLICT", error.getValue("category").jsonPrimitive.content)
            assertTrue(error.getValue("message").jsonPrimitive.content.contains("See the upgrade guide"), response.body)
            assertEquals("true", error.getValue("details").jsonObject.getValue(OID4VCI_OFFER_NOTHING_WRITTEN_META).jsonPrimitive.content)
        }
}
