package com.sphereon.openid.oid4vp.verifier.impl.http.command

import kotlin.test.Test
import kotlin.test.assertEquals

/** The direct_post form body is decoded as UTF-8 octets, so a presentation with non-ASCII text keeps its exact bytes. */
class DirectPostFormDecodingTest {
    @Test
    fun shouldDecodeMultiBytePercentEscapesAsUtf8() {
        // "zorgen voor efficiënte" as a browser or java.net.URLEncoder encodes it.
        assertEquals("zorgen voor efficiënte", decodeFormComponent("zorgen+voor+effici%C3%ABnte"))
        assertEquals("""{"label":"veilig €"}""", decodeFormComponent("%7B%22label%22%3A%22veilig+%E2%82%AC%22%7D"))
    }

    @Test
    fun shouldKeepUnencodedCharactersAndAFinalEscape() {
        assertEquals("ë and 😀 stay", decodeFormComponent("ë+and+😀+stay"))
        assertEquals("a/b", decodeFormComponent("a%2Fb"))
    }

    @Test
    fun shouldKeepAPercentSignThatStartsNoEscape() {
        assertEquals("100%", decodeFormComponent("100%"))
        assertEquals("%zz", decodeFormComponent("%zz"))
    }
}
