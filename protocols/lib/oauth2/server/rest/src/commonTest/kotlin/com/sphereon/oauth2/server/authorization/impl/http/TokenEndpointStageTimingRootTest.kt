/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.oauth2.server.authorization.impl.http

import com.sphereon.core.api.http.dispatch.HttpAdapterRouteMatch
import com.sphereon.oauth2.server.authorization.command.introspection.IntrospectionHttpEndpointCommand
import com.sphereon.oauth2.server.authorization.command.par.ParHttpEndpointCommand
import com.sphereon.oauth2.server.authorization.command.revocation.RevocationHttpEndpointCommand
import com.sphereon.oauth2.server.authorization.command.token.TokenHttpEndpointCommand
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class TokenEndpointStageTimingRootTest {
    @Test
    fun tokenEndpointRouteOpensTheTimingScope() {
        assertEquals(OAuth2TokenHttpAdapter.ID, tokenEndpointStageTimingRoot(route(TokenHttpEndpointCommand.COMMAND_ID, "/token")))
    }

    @Test
    fun otherRoutesOfTheTokenAdapterOpenNoTimingScope() {
        assertNull(tokenEndpointStageTimingRoot(route(IntrospectionHttpEndpointCommand.COMMAND_ID, "/introspect")))
        assertNull(tokenEndpointStageTimingRoot(route(RevocationHttpEndpointCommand.COMMAND_ID, "/revoke")))
        assertNull(tokenEndpointStageTimingRoot(route(ParHttpEndpointCommand.COMMAND_ID, "/par")))
    }

    @Test
    fun argumentsWithoutARouteOpenNoTimingScope() {
        assertNull(tokenEndpointStageTimingRoot(null))
    }

    private fun route(
        handlerCommandId: String,
        path: String,
    ): HttpAdapterRouteMatch =
        HttpAdapterRouteMatch(
            adapterId = OAuth2TokenHttpAdapter.ID,
            method = "POST",
            originalPath = path,
            normalizedPath = path,
            matchedPathPattern = path,
            handlerCommandId = handlerCommandId,
            tenantIdFromPath = null,
        )
}
