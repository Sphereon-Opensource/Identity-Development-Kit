/*
 * Copyright 2026 Sphereon International B.V.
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

package com.sphereon.identity.idv.wallet

import com.sphereon.attribute.flow.AttributePath
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.di.context.PrincipalType
import com.sphereon.di.context.SecuredTenantContextDetails
import com.sphereon.di.context.TenantContextData
import com.sphereon.di.context.UserContext
import com.sphereon.di.session.SessionContext
import com.sphereon.identity.idv.model.AttributeMapping
import com.sphereon.identity.idv.model.AuthAssuranceLevel
import com.sphereon.identity.idv.model.AuthMethodReference
import com.sphereon.identity.idv.model.DispatchWork
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import com.sphereon.identity.idv.model.IdvAssuranceProfile
import com.sphereon.identity.idv.model.IdvDisplay
import com.sphereon.identity.idv.model.IdvExecutionId
import com.sphereon.identity.idv.model.IdvMethodId
import com.sphereon.identity.idv.model.IdvNodeId
import com.sphereon.identity.idv.model.IdvOutputProfile
import com.sphereon.identity.idv.model.PendingDispatch
import com.sphereon.identity.idv.model.PollComplete
import com.sphereon.identity.idv.model.PollFailed
import com.sphereon.identity.idv.model.PollPending
import com.sphereon.identity.idv.model.PollWork
import com.sphereon.identity.idv.model.RedirectAction
import com.sphereon.identity.idv.model.WalletMethodDefinition
import com.sphereon.attribute.flow.AttributeBag
import com.sphereon.openid.oid4vp.universal.AuthorizationValidationSummary
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestInput
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestOutput
import com.sphereon.openid.oid4vp.universal.GetAuthorizationRequestStatusOutput
import com.sphereon.openid.oid4vp.universal.VerifiedClaimsValue
import com.sphereon.openid.oid4vp.universal.VerifiedData
import com.sphereon.openid.oid4vp.verifier.CredentialTrustDecision
import com.sphereon.openid.oid4vp.verifier.CredentialTrustValidation
import com.sphereon.openid.oid4vp.verifier.CredentialTrustValidationMode
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class WalletMethodDriverTest {
    private val query =
        """
        {"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},
          "claims":[{"path":["given_name"]},{"path":["family_name"]},{"path":["address","country"]}]}]}
        """.trimIndent()

    private val definition =
        WalletMethodDefinition(
            id = IdvMethodId("wallet-pid"),
            tenantId = TENANT,
            display = IdvDisplay(name = "PID"),
            assurance = IdvAssuranceProfile(maxAssurance = EidasAssuranceLevel.HIGH, maxAal = AuthAssuranceLevel.AAL2, amrCapabilities = emptySet()),
            output = IdvOutputProfile(emptySet(), emptySet()),
            credentialType = "urn:eudi:pid:1",
            dcqlQuery = query,
            dcqlQueryId = "pid-query",
            verifierInstanceId = "verifier-1",
            attributeMappings =
                listOf(
                    AttributeMapping(AttributePath("given_name"), AttributePath("person.given_name"), required = true),
                    AttributeMapping(AttributePath("family_name"), AttributePath("person.family_name")),
                    AttributeMapping(AttributePath("personal_id"), AttributePath("person.id"), identifierType = IdentifierType("national_id")),
                ),
        )

    @Test
    fun dispatchAsksTheVerifierWithTheQueryAndNoClientId() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())

            val outcome = driver.dispatch(dispatchWork()).ok()

            val redirect = assertIs<RedirectAction>(assertIs<PendingDispatch>(outcome).action)
            assertEquals("openid4vp://?request_uri=https%3A%2F%2Fverifier%2Fr%2Fcorr-1", redirect.url)
            val input = verifier.created.single()
            assertEquals(TENANT, input.first)
            assertEquals("verifier-1", input.second.verifierId)
            assertNull(input.second.clientId, "the verifier derives its own client id")
            assertEquals("pid", input.second.dcqlQuery?.credentials?.single()?.id)
        }

    @Test
    fun verifiedTrustedPresentationWithAllClaimsCompletes() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.status = verified(claims = fullClaims())

            val outcome = assertIs<PollComplete>(driver.poll(pollWork()).ok())

            val result = outcome.result
            assertEquals(JsonPrimitive("Anna"), result.attributes[AttributePath("person.given_name")])
            assertEquals(JsonPrimitive("de Vries"), result.attributes[AttributePath("person.family_name")])
            val identifier = result.identifiers.single()
            assertEquals(IdentifierType("national_id"), identifier.type)
            assertEquals("NL-123", identifier.value)
            assertTrue(identifier.verified)
            assertEquals(EidasAssuranceLevel.HIGH, result.assurance)
            assertEquals(setOf(AuthMethodReference.HWK), result.amr)
            // A verified presentation completes one step once.
            assertIs<PollFailed>(driver.poll(pollWork()).ok())
        }

    @Test
    fun aClaimTheQueryRequiresMustBePresent() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.status = verified(claims = fullClaims() - "address")

            val failed = assertIs<PollFailed>(driver.poll(pollWork()).ok())

            assertTrue(failed.error.message.contains("address.country"), failed.error.message)
        }

    @Test
    fun aRequiredMappingMustBePresent() =
        runTest {
            val claims = mapOf("family_name" to JsonPrimitive("de Vries"))
            val reason = WalletMethodDriver.missingRequiredClaims(WalletMethodDriver.parseQuery(query)!!, mapOf("pid" to JsonObject(claims)))
            assertTrue(reason != null && reason.contains("given_name"), reason)
        }

    @Test
    fun anIssuerTheVerifierDoesNotTrustFailsTheStep() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.status = verified(claims = fullClaims(), trusted = false)

            assertIs<PollFailed>(driver.poll(pollWork()).ok())
        }

    @Test
    fun auditModeTrustIsNotEnough() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.status = verified(claims = fullClaims(), mode = CredentialTrustValidationMode.AUDIT)

            assertIs<PollFailed>(driver.poll(pollWork()).ok())
        }

    @Test
    fun anUnansweredRequestStaysPending() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.status = status(AuthorizationSessionStatus.AUTHORIZATION_REQUEST_RETRIEVED)

            assertIs<PollPending>(driver.poll(pollWork()).ok())
        }

    @Test
    fun anotherTenantSeesNoRequest() =
        runTest {
            val store = InMemoryWalletDriverStateStore()
            val verifier = FakeVerifier()
            WalletMethodDriver(session(), verifier, store).dispatch(dispatchWork()).ok()
            verifier.status = verified(claims = fullClaims())

            assertIs<PollFailed>(WalletMethodDriver(session("other"), verifier, store).poll(pollWork()).ok())
        }

    private fun fullClaims(): Map<String, JsonElement> =
        mapOf(
            "given_name" to JsonPrimitive("Anna"),
            "family_name" to JsonPrimitive("de Vries"),
            "personal_id" to JsonPrimitive("NL-123"),
            "address" to JsonObject(mapOf("country" to JsonPrimitive("NL"))),
        )

    private fun verified(
        claims: Map<String, JsonElement>,
        trusted: Boolean = true,
        mode: CredentialTrustValidationMode = CredentialTrustValidationMode.DEFAULT_ENFORCE,
    ) = status(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_VERIFIED).copy(
        verifiedData = VerifiedData(credentialClaims = listOf(VerifiedClaimsValue(id = "pid", type = "urn:eudi:pid:1", claims = claims))),
        validation =
            AuthorizationValidationSummary(
                valid = true,
                trustDecisions =
                    listOf(
                        CredentialTrustDecision(
                            credentialQueryId = "pid",
                            presentationSha256 = "digest",
                            trust = CredentialTrustValidation(enabled = true, trusted = trusted, mode = mode, matchedTrustDomainId = "eu-pid"),
                        ),
                    ),
            ),
    )

    private fun status(value: AuthorizationSessionStatus) =
        GetAuthorizationRequestStatusOutput(
            correlationId = "corr-1",
            status = value,
            lastUpdated = Clock.System.now().toEpochMilliseconds(),
            expiresAt = (Clock.System.now() + WalletMethodDriver.REQUEST_LIFETIME).toEpochMilliseconds(),
        )

    private fun dispatchWork() =
        DispatchWork(
            executionId = IdvExecutionId("exec-1"),
            nodeId = IdvNodeId("node-1"),
            methodDefinition = definition,
            resolvedAttributes = AttributeBag(),
            callbackBaseUrl = "https://tenant.example/idv/callback",
        )

    private fun pollWork() = PollWork(executionId = IdvExecutionId("exec-1"), nodeId = IdvNodeId("node-1"), methodDefinition = definition)

    private class FakeVerifier : WalletPresentationClient {
        val created = mutableListOf<Pair<String, CreateAuthorizationRequestInput>>()
        var status: GetAuthorizationRequestStatusOutput? = null

        override suspend fun create(
            tenantId: String,
            input: CreateAuthorizationRequestInput,
        ): IdkResult<CreateAuthorizationRequestOutput, IdkError> {
            created += tenantId to input
            return Ok(
                CreateAuthorizationRequestOutput(
                    sessionId = "session-1",
                    correlationId = "corr-1",
                    requestUri = "openid4vp://?request_uri=https%3A%2F%2Fverifier%2Fr%2Fcorr-1",
                ),
            )
        }

        override suspend fun status(
            tenantId: String,
            correlationId: String,
        ): IdkResult<GetAuthorizationRequestStatusOutput, IdkError> =
            status?.let { Ok(it) } ?: Err(IdkError.NOT_FOUND_ERROR(resource = "session", message = "not found"))
    }

    private fun <V : Any, E> IdkResult<V, E>.ok(): V {
        assertTrue(isOk, "expected Ok, got $this")
        return value
    }

    companion object {
        const val TENANT = "acme"

        fun session(tenantId: String = TENANT): SessionContext =
            object : SessionContext {
                override val sessionId = "test-session"
                override val context =
                    object : UserContext {
                        override val id = "anonymous:$tenantId"
                        override val tenant = object : TenantContextData { override val tenantId = tenantId }
                        override val principal: Any = "anonymous"
                        override val principalType = PrincipalType.ANONYMOUS
                        override val secureDetails: SecuredTenantContextDetails? = null
                    }
            }
    }
}
