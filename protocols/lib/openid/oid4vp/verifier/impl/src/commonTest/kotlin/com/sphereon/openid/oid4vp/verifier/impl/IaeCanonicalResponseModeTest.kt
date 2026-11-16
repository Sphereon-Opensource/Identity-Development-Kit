package com.sphereon.openid.oid4vp.common

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class IaeCanonicalResponseModeTest {
    @Test fun canonicalResponseModesDoNotAcceptLegacySpelling() {
        assertEquals(ResponseMode.IAE_POST, ResponseMode.fromValue("ia_post"))
        assertEquals(ResponseMode.IAE_POST_JWT, ResponseMode.fromValue("ia_post.jwt"))
        assertNull(ResponseMode.fromValue("iae_post"))
        assertNull(ResponseMode.fromValue("iae_post.jwt"))
    }
}
