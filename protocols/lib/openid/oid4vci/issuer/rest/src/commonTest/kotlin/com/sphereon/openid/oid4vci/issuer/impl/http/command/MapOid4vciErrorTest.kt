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
}
