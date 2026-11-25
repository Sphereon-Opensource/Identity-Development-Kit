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

package com.sphereon.oauth2.server.authorization.impl.command.token.exchange

import com.sphereon.oauth2.server.authorization.command.token.AuthorizeTokenExchangeCommand
import com.sphereon.oauth2.server.authorization.command.token.BuildTokenExchangeActorChainCommand
import com.sphereon.oauth2.server.authorization.command.token.MapTokenExchangeClaimsCommand
import kotlin.test.Test
import kotlin.test.assertEquals

class TokenExchangeStepStageTest {
    @Test
    fun stepStagesAreFixedNamesDerivedFromTheStepCommandIds() {
        assertEquals("token-exchange.parse", tokenExchangeStepStage("oauth2.tokenexchange.parse"))
        assertEquals("token-exchange.verify-subject", tokenExchangeStepStage("oauth2.tokenexchange.verify-subject"))
        assertEquals("token-exchange.authorize", tokenExchangeStepStage(AuthorizeTokenExchangeCommand.COMMAND_ID))
        assertEquals("token-exchange.map-claims", tokenExchangeStepStage(MapTokenExchangeClaimsCommand.COMMAND_ID))
        assertEquals("token-exchange.build-actor-chain", tokenExchangeStepStage(BuildTokenExchangeActorChainCommand.COMMAND_ID))
    }
}
