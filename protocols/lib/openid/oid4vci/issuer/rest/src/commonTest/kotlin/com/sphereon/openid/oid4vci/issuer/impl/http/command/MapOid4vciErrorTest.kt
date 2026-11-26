package com.sphereon.openid.oid4vci.issuer.impl.http.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.openid.oid4vci.common.model.Oid4vciErrors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class MapOid4vciErrorTest {
    @Test
    fun aDeniedCredentialRequestKeepsItsCodeInTheResponseBody() {
        val response =
            mapOid4vciError(
                IdkError.fromString(code = Oid4vciErrors.CREDENTIAL_REQUEST_DENIED, message = "The credential cannot be issued for this invitation"),
            )

        assertEquals(400, response.statusCode)
        assertTrue("\"error\":\"credential_request_denied\"" in response.body.orEmpty().replace(" ", ""), response.body)
    }

    @Test
    fun aDesignAwaitingReviewStaysAnInvalidCredentialRequestForTheWallet() {
        val response =
            mapOid4vciError(
                IdkError.fromString(
                    code = com.sphereon.openid.oid4vci.issuer.command.ISSUANCE_DESIGN_REBIND_REQUIRED,
                    message = "Pinned issuance design origin requires review",
                    category = com.sphereon.core.api.error.ErrorCategory.CONFLICT,
                ),
            )

        assertEquals(400, response.statusCode)
        assertTrue("\"error\":\"invalid_credential_request\"" in response.body.orEmpty().replace(" ", ""), response.body)
    }
}
