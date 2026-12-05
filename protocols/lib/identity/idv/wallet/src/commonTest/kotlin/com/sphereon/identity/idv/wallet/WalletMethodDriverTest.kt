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
import com.sphereon.identity.idv.model.CallbackComplete
import com.sphereon.identity.idv.model.CallbackWork
import com.sphereon.identity.idv.model.DigitalCredentialsAction
import com.sphereon.identity.idv.model.DigitalCredentialsRequest
import com.sphereon.identity.idv.model.DispatchWork
import com.sphereon.identity.idv.model.EidasAssuranceLevel
import com.sphereon.identity.idv.model.IdvApplicantKind
import com.sphereon.identity.idv.model.IdvAssuranceProfile
import com.sphereon.identity.idv.model.IdvBindingMethod
import com.sphereon.identity.idv.model.IdvEvidenceRole
import com.sphereon.identity.idv.model.IdvEvidenceType
import com.sphereon.identity.idv.model.IdvRunEvidence
import com.sphereon.identity.idv.model.IdvRunEvidenceElement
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
import com.sphereon.identity.idv.model.WalletPresentationChannel
import com.sphereon.attribute.flow.AttributeBag
import com.sphereon.openid.oid4vp.universal.AuthorizationRequestMethod
import com.sphereon.openid.oid4vp.universal.AuthorizationValidationSummary
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestInput
import com.sphereon.openid.oid4vp.universal.CreateAuthorizationRequestOutput
import com.sphereon.openid.oid4vp.universal.GetAuthorizationRequestStatusOutput
import com.sphereon.openid.oid4vp.universal.VerifiedClaimsValue
import com.sphereon.openid.oid4vp.universal.VerifiedData
import com.sphereon.openid.oid4vp.verifier.CredentialHolderAuthentication
import com.sphereon.openid.oid4vp.verifier.CredentialHolderKeyStorage
import com.sphereon.openid.oid4vp.verifier.CredentialHolderUserAuthentication
import com.sphereon.openid.oid4vp.verifier.CredentialIssuerListProfile
import com.sphereon.openid.oid4vp.verifier.CredentialTrustDecision
import com.sphereon.openid.oid4vp.verifier.CredentialTrustValidation
import com.sphereon.openid.oid4vp.verifier.CredentialTrustValidationMode
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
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
            assurance = IdvAssuranceProfile(maxIdentityAssurance = EidasAssuranceLevel.HIGH, maxAuthenticationAssurance = AuthAssuranceLevel.AAL2, amrCapabilities = emptySet()),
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

            val redirectOnly = definition.copy(presentationChannels = setOf(WalletPresentationChannel.REDIRECT))
            val outcome = driver.dispatch(dispatchWork().copy(methodDefinition = redirectOnly)).ok()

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
            assertEquals(EidasAssuranceLevel.HIGH, result.identityAssurance)
            // A PID with a verified device-binding proof over a redirect: identity high, AAL2, not phishing resistant.
            assertEquals(setOf(AuthMethodReference("hwk"), AuthMethodReference("user"), AuthMethodReference.MFA), result.amr)
            assertEquals(AuthAssuranceLevel.AAL2, result.authenticationAssurance)
            assertEquals(JsonPrimitive("high"), result.audit.metadata["identity_assurance"])
            assertEquals(JsonPrimitive("aal2"), result.audit.metadata["authentication_assurance"])
            assertEquals(JsonPrimitive(false), result.audit.metadata["phishing_resistant"])
            assertEquals(JsonPrimitive(WalletMethodDriver.EIDAS_LOA_HIGH), result.audit.metadata["eidas_acr"])
            assertEquals(EidasAssuranceLevel.HIGH, identifier.identityAssurance)
            // The bound PID is eID means evidence with its own level, bound by authenticating with it.
            val evidence = result.evidence.single()
            assertEquals(IdvEvidenceType.EID_MEANS, evidence.type)
            assertEquals(IdvEvidenceRole.AUTHORITATIVE, evidence.role)
            assertEquals(EidasAssuranceLevel.HIGH, evidence.assertedLevel)
            assertEquals(WalletMethodDriver.SCHEME_EUDI_PID, evidence.scheme)
            assertTrue(evidence.validation.passed)
            assertEquals("eu-pid", evidence.trustAnchorRef?.trustDomainId)
            assertEquals(setOf(AttributePath("person.given_name"), AttributePath("person.family_name"), AttributePath("person.id")), evidence.attributesValidated)
            val binding = result.bindings.single()
            assertEquals(evidence.id, binding.evidenceId)
            assertEquals(IdvBindingMethod.EID_AUTHENTICATION, binding.method)
            assertTrue(binding.passed)
            // A verified presentation completes one step once.
            assertIs<PollFailed>(driver.poll(pollWork()).ok())
        }

    @Test
    fun aBearerPresentationAuthenticatesNobody() =
        runTest {
            val bearer = definition.copy(dcqlQuery = query.replace("\"format\":\"dc+sd-jwt\"", "\"format\":\"dc+sd-jwt\",\"require_cryptographic_holder_binding\":false"))
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork().copy(methodDefinition = bearer)).ok()
            verifier.status = verified(claims = fullClaims())

            val result = assertIs<PollComplete>(driver.poll(pollWork().copy(methodDefinition = bearer)).ok()).result

            assertTrue(result.amr.isEmpty())
            assertNull(result.audit.metadata["authentication_assurance"])
            assertNull(result.authenticationAssurance)
            assertEquals(JsonPrimitive(false), result.audit.metadata["device_bound"])
            assertNull(result.audit.metadata["eidas_acr"])
            // A PID without verified binding is an attestation: supplementary, unbound, and no identity level.
            assertNull(result.identityAssurance)
            assertNull(result.identifiers.single().identityAssurance)
            val evidence = result.evidence.single()
            assertEquals(IdvEvidenceType.ATTESTATION, evidence.type)
            assertEquals(IdvEvidenceRole.SUPPLEMENTARY, evidence.role)
            assertNull(evidence.assertedLevel)
            assertTrue(result.bindings.isEmpty())
        }

    @Test
    fun anAttestationForANaturalPersonIsSupplementaryAndBoundByTheHolderKey() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.status = verified(claims = fullClaims(), listProfile = CredentialIssuerListProfile.PUB_EAA_PROVIDER)

            val result =
                withContext(IdvRunEvidenceElement(IdvRunEvidence(applicant = IdvApplicantKind.NATURAL_PERSON))) {
                    assertIs<PollComplete>(driver.poll(pollWork()).ok()).result
                }

            assertNull(result.identityAssurance)
            val evidence = result.evidence.single()
            assertEquals(IdvEvidenceType.ATTESTATION, evidence.type)
            assertEquals(IdvEvidenceRole.SUPPLEMENTARY, evidence.role)
            assertEquals(IdvBindingMethod.HOLDER_KEY, result.bindings.single().method)
            // Authentication still follows the trust domain's holder statement.
            assertEquals(AuthAssuranceLevel.AAL1, result.authenticationAssurance)
        }

    @Test
    fun anAttestationForALegalPersonIsAuthoritativeIdentityEvidence() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            val substantial = definition.copy(assurance = definition.assurance.copy(maxIdentityAssurance = EidasAssuranceLevel.SUBSTANTIAL))
            driver.dispatch(dispatchWork().copy(methodDefinition = substantial)).ok()
            verifier.status = verified(claims = fullClaims(), listProfile = null)

            val result =
                withContext(IdvRunEvidenceElement(IdvRunEvidence(applicant = IdvApplicantKind.LEGAL_PERSON))) {
                    assertIs<PollComplete>(driver.poll(pollWork().copy(methodDefinition = substantial)).ok()).result
                }

            assertEquals(EidasAssuranceLevel.SUBSTANTIAL, result.identityAssurance)
            val evidence = result.evidence.single()
            assertEquals(IdvEvidenceType.ATTESTATION, evidence.type)
            assertEquals(IdvEvidenceRole.AUTHORITATIVE, evidence.role)
            assertEquals(IdvBindingMethod.HOLDER_KEY, result.bindings.single().method)
        }

    @Test
    fun aPidWithoutBindingGivesNoIdentityWhateverTheApplicant() {
        val bearerQuery = WalletMethodDriver.parseQuery(query.replace("\"format\":\"dc+sd-jwt\"", "\"format\":\"dc+sd-jwt\",\"require_cryptographic_holder_binding\":false"))!!

        val levels = WalletMethodDriver.levelsOf(definition, bearerQuery, listOf(pidFromPidProvider()), WalletPresentationChannel.DC_API, IdvApplicantKind.NATURAL_PERSON)

        assertNull(levels.identityAssurance)
        assertTrue(!levels.eid)
        val records =
            WalletMethodDriver.evidenceOf(
                nodeId = IdvNodeId("wallet"),
                mappings = definition.attributeMappings,
                credentials = listOf(WalletMethodDriver.EvaluatedCredential("pid", "urn:eudi:pid:1", JsonObject(fullClaims()), pidFromPidProvider().trust)),
                levels = levels,
                applicant = IdvApplicantKind.NATURAL_PERSON,
            )
        assertEquals(IdvEvidenceType.ATTESTATION, records.evidence.single().type)
        assertTrue(records.bindings.isEmpty())
    }

    @Test
    fun aBoundPidNextToAnAttestationGivesEidMeansAndASupplementaryAttestation() {
        val keystore = WalletMethodDriver.PresentedCredential("urn:example:diploma", listOf(trusted(keyStorage = CredentialHolderKeyStorage.CERTIFIED_WALLET_KEYSTORE)))
        val levels = WalletMethodDriver.levelsOf(definition, parsedQuery(), listOf(pidFromPidProvider(), keystore), WalletPresentationChannel.REDIRECT)

        assertEquals(EidasAssuranceLevel.HIGH, levels.identityAssurance)
        val records =
            WalletMethodDriver.evidenceOf(
                nodeId = IdvNodeId("wallet"),
                mappings = emptyList(),
                credentials =
                    listOf(
                        WalletMethodDriver.EvaluatedCredential("pid", "urn:eudi:pid:1", JsonObject(emptyMap()), pidFromPidProvider().trust),
                        WalletMethodDriver.EvaluatedCredential("diploma", "urn:example:diploma", JsonObject(emptyMap()), keystore.trust),
                    ),
                levels = levels,
                applicant = null,
            )
        assertEquals(listOf(IdvEvidenceType.EID_MEANS, IdvEvidenceType.ATTESTATION), records.evidence.map { it.type })
        assertEquals(listOf(IdvEvidenceRole.AUTHORITATIVE, IdvEvidenceRole.SUPPLEMENTARY), records.evidence.map { it.role })
        assertEquals(listOf(IdvBindingMethod.EID_AUTHENTICATION, IdvBindingMethod.HOLDER_KEY), records.bindings.map { it.method })
        assertEquals(records.evidence.map { it.id }, records.bindings.map { it.evidenceId })
    }

    @Test
    fun aPidOverTheDigitalCredentialsApiIsAal3AndPhishingResistant() {
        val dcApi = definition.copy(assurance = definition.assurance.copy(maxAuthenticationAssurance = AuthAssuranceLevel.AAL3))
        val levels = WalletMethodDriver.levelsOf(dcApi, parsedQuery(), listOf(pidFromPidProvider()), WalletPresentationChannel.DC_API)

        assertEquals(AuthAssuranceLevel.AAL3, levels.authenticationAssurance)
        assertTrue(levels.phishingResistant)
        assertTrue(levels.eidasHigh)
        // The method's own cap still applies.
        val capped = WalletMethodDriver.levelsOf(definition, parsedQuery(), listOf(pidFromPidProvider()), WalletPresentationChannel.DC_API)
        assertEquals(AuthAssuranceLevel.AAL2, capped.authenticationAssurance)
    }

    @Test
    fun aPidTypeWithoutAPidProviderMatchIsNotAPid() {
        val notListed = WalletMethodDriver.PresentedCredential("urn:eudi:pid:1", listOf(trusted()))
        val levels = WalletMethodDriver.levelsOf(definition, parsedQuery(), listOf(notListed), WalletPresentationChannel.REDIRECT)

        assertTrue(!levels.pid)
        assertTrue(!levels.eidasHigh)
        assertEquals(AuthAssuranceLevel.AAL1, levels.authenticationAssurance)
        assertEquals(setOf(WalletMethodDriver.AMR_POP), levels.amr)
    }

    @Test
    fun aPubEaaListMatchDoesNotMakeAPid() {
        val pubEaa = WalletMethodDriver.PresentedCredential("urn:eudi:pid:1", listOf(trusted(listProfile = CredentialIssuerListProfile.PUB_EAA_PROVIDER)))

        assertEquals(WalletMethodDriver.AuthenticatorTier.KEY_POSSESSION, WalletMethodDriver.tierOf(pubEaa))
    }

    @Test
    fun anotherDeviceBoundAttestationIsAal1ByPossession() {
        val diploma = WalletMethodDriver.PresentedCredential("urn:example:diploma", listOf(trusted()))
        val levels = WalletMethodDriver.levelsOf(definition, parsedQuery(), listOf(diploma), WalletPresentationChannel.REDIRECT)

        assertEquals(AuthAssuranceLevel.AAL1, levels.authenticationAssurance)
        assertEquals(setOf(WalletMethodDriver.AMR_POP), levels.amr)
        assertTrue(!levels.phishingResistant)
        assertTrue(!levels.eidasHigh)
    }

    @Test
    fun anAttestationTheTrustDomainStatesWscdBoundIsAsAPidWithoutEidas() {
        val aal3 = definition.copy(assurance = definition.assurance.copy(maxAuthenticationAssurance = AuthAssuranceLevel.AAL3))
        val diploma = WalletMethodDriver.PresentedCredential("urn:example:diploma", listOf(trusted(keyStorage = CredentialHolderKeyStorage.WSCD_HIGH)))

        val redirect = WalletMethodDriver.levelsOf(aal3, parsedQuery(), listOf(diploma), WalletPresentationChannel.REDIRECT)
        assertEquals(AuthAssuranceLevel.AAL2, redirect.authenticationAssurance)
        assertEquals(setOf(AuthMethodReference("hwk"), AuthMethodReference("user"), AuthMethodReference.MFA), redirect.amr)
        assertTrue(!redirect.pid)
        assertTrue(!redirect.eidasHigh)

        val dcApi = WalletMethodDriver.levelsOf(aal3, parsedQuery(), listOf(diploma), WalletPresentationChannel.DC_API)
        assertEquals(AuthAssuranceLevel.AAL3, dcApi.authenticationAssurance)
        assertTrue(dcApi.phishingResistant)
        assertTrue(!dcApi.eidasHigh)
    }

    @Test
    fun aCertifiedWalletKeystoreIsAal2AndNeverAal3() {
        val aal3 = definition.copy(assurance = definition.assurance.copy(maxAuthenticationAssurance = AuthAssuranceLevel.AAL3))
        val diploma = WalletMethodDriver.PresentedCredential("urn:example:diploma", listOf(trusted(keyStorage = CredentialHolderKeyStorage.CERTIFIED_WALLET_KEYSTORE)))

        val levels = WalletMethodDriver.levelsOf(aal3, parsedQuery(), listOf(diploma), WalletPresentationChannel.DC_API)

        assertEquals(AuthAssuranceLevel.AAL2, levels.authenticationAssurance)
        assertEquals(setOf(AuthMethodReference("hwk"), AuthMethodReference("user"), AuthMethodReference.MFA), levels.amr)
        assertTrue(!levels.eidasHigh)
    }

    @Test
    fun wscdStorageWithOnlyWalletUserAuthenticationIsAKeystore() {
        val diploma =
            WalletMethodDriver.PresentedCredential(
                "urn:example:diploma",
                listOf(trusted(keyStorage = CredentialHolderKeyStorage.WSCD_HIGH, userAuthentication = CredentialHolderUserAuthentication.WALLET_MULTI_FACTOR)),
            )

        assertEquals(WalletMethodDriver.AuthenticatorTier.CERTIFIED_WALLET_KEYSTORE, WalletMethodDriver.tierOf(diploma))
    }

    @Test
    fun theWeakestCredentialDecidesAndDeviceBindingIsRequired() {
        val keystore = WalletMethodDriver.PresentedCredential("urn:example:diploma", listOf(trusted(keyStorage = CredentialHolderKeyStorage.CERTIFIED_WALLET_KEYSTORE)))
        val mixed = WalletMethodDriver.levelsOf(definition, parsedQuery(), listOf(pidFromPidProvider(), keystore), WalletPresentationChannel.REDIRECT)
        assertEquals(AuthAssuranceLevel.AAL2, mixed.authenticationAssurance)
        assertTrue(!mixed.pid)
        assertTrue(!mixed.eidasHigh)

        val bearerQuery = WalletMethodDriver.parseQuery(query.replace("\"format\":\"dc+sd-jwt\"", "\"format\":\"dc+sd-jwt\",\"require_cryptographic_holder_binding\":false"))!!
        val bearer = WalletMethodDriver.levelsOf(definition, bearerQuery, listOf(pidFromPidProvider()), WalletPresentationChannel.DC_API)
        assertNull(bearer.authenticationAssurance)
        assertTrue(bearer.amr.isEmpty())
        assertTrue(!bearer.eidasHigh)
    }

    @Test
    fun aPidWithoutAListMatchCompletesAtKeyPossession() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.status = verified(claims = fullClaims(), listProfile = null)

            val result = assertIs<PollComplete>(driver.poll(pollWork()).ok()).result

            assertEquals(AuthAssuranceLevel.AAL1, result.authenticationAssurance)
            assertEquals(setOf(WalletMethodDriver.AMR_POP), result.amr)
            assertEquals(JsonPrimitive(false), result.audit.metadata["pid"])
            assertNull(result.audit.metadata["eidas_acr"])
        }

    private fun parsedQuery() = WalletMethodDriver.parseQuery(query)!!

    private fun pidFromPidProvider() =
        WalletMethodDriver.PresentedCredential("urn:eudi:pid:1", listOf(trusted(listProfile = CredentialIssuerListProfile.PID_PROVIDER)))

    private fun trusted(
        listProfile: CredentialIssuerListProfile? = null,
        keyStorage: CredentialHolderKeyStorage = CredentialHolderKeyStorage.UNSPECIFIED,
        userAuthentication: CredentialHolderUserAuthentication = CredentialHolderUserAuthentication.UNSPECIFIED,
    ) = CredentialTrustValidation(
        enabled = true,
        trusted = true,
        matchedTrustDomainId = "eu-pid",
        issuerListProfile = listProfile,
        holderAuthentication = CredentialHolderAuthentication(keyStorage, userAuthentication),
    )

    @Test
    fun bothChannelsOfferADigitalCredentialsRequestAndARedirect() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())

            val action = assertIs<DigitalCredentialsAction>(assertIs<PendingDispatch>(driver.dispatch(dispatchWork()).ok()).action)

            val request = action.requests.single()
            assertEquals(DigitalCredentialsRequest.PROTOCOL_OPENID4VP_SIGNED, request.protocol)
            assertEquals(JsonPrimitive("signed-request-object"), request.data["request"])
            assertEquals("corr-dc", action.callbackRef)
            assertEquals("openid4vp://?request_uri=https%3A%2F%2Fverifier%2Fr%2Fcorr-1", action.redirect?.url)
            val dcInput = verifier.created.single { it.second.authorizationRequestMethod == AuthorizationRequestMethod.DC_API }.second
            assertEquals("dc_api.jwt", dcInput.responseMode)
            assertEquals(listOf("https://tenant.example"), dcInput.expectedOrigins)
            assertEquals(2, verifier.created.size)
        }

    @Test
    fun aDigitalCredentialsApiOnlyMethodOffersNoRedirect() =
        runTest {
            val dcApiOnly = definition.copy(presentationChannels = setOf(WalletPresentationChannel.DC_API))
            val verifier = FakeVerifier()

            val outcome = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore()).dispatch(dispatchWork().copy(methodDefinition = dcApiOnly)).ok()

            val action = assertIs<DigitalCredentialsAction>(assertIs<PendingDispatch>(outcome).action)
            assertNull(action.redirect)
            assertEquals(1, verifier.created.size)
        }

    @Test
    fun aDigitalCredentialsResponseGoesToTheVerifierAndCompletesPhishingResistant() =
        runTest {
            val verifier = FakeVerifier()
            val driver = WalletMethodDriver(session(), verifier, InMemoryWalletDriverStateStore())
            driver.dispatch(dispatchWork()).ok()
            verifier.statuses["corr-dc"] = verified(claims = fullClaims()).copy(correlationId = "corr-dc")

            val outcome =
                driver.callback(
                    CallbackWork(
                        executionId = IdvExecutionId("exec-1"),
                        nodeId = IdvNodeId("node-1"),
                        methodDefinition = definition,
                        callbackData = mapOf(DigitalCredentialsAction.RESPONSE_PARAMETER to "encrypted-response"),
                    ),
                ).ok()

            assertEquals(listOf("encrypted-response"), verifier.responses)
            val result = assertIs<CallbackComplete>(outcome).result
            // A PID over the Digital Credentials API, capped by the method profile at AAL2.
            assertEquals(AuthAssuranceLevel.AAL2, result.authenticationAssurance)
            assertTrue(result.phishingResistant)
            assertEquals(JsonPrimitive("dc_api"), result.audit.metadata["channel"])
        }

    @Test
    fun theOriginOfACallbackAddress() {
        assertEquals("https://tenant.example", WalletMethodDriver.originOf("https://tenant.example/idv/callback"))
        assertEquals("https://tenant.example:8443", WalletMethodDriver.originOf("HTTPS://Tenant.Example:8443/x?y=1"))
        assertNull(WalletMethodDriver.originOf("openid4vp://request"))
        assertNull(WalletMethodDriver.originOf(null))
    }

    @Test
    fun aPidIsRecognisedByItsType() {
        assertTrue(WalletPresentationLevels.isPid("urn:eudi:pid:1"))
        assertTrue(WalletPresentationLevels.isPid("eu.europa.ec.eudi.pid.1"))
        assertTrue(!WalletPresentationLevels.isPid("urn:example:diploma"))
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
        listProfile: CredentialIssuerListProfile? = CredentialIssuerListProfile.PID_PROVIDER,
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
                            trust = CredentialTrustValidation(enabled = true, trusted = trusted, mode = mode, matchedTrustDomainId = "eu-pid", issuerListProfile = listProfile),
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
        val responses = mutableListOf<String>()

        /** Status of the redirect session `corr-1`. */
        var status: GetAuthorizationRequestStatusOutput? = null

        /** Status of other sessions, such as the Digital Credentials API session `corr-dc`. */
        val statuses = mutableMapOf<String, GetAuthorizationRequestStatusOutput>()

        override suspend fun create(
            tenantId: String,
            input: CreateAuthorizationRequestInput,
        ): IdkResult<CreateAuthorizationRequestOutput, IdkError> {
            created += tenantId to input
            return Ok(
                if (input.authorizationRequestMethod == AuthorizationRequestMethod.DC_API) {
                    CreateAuthorizationRequestOutput(sessionId = "session-dc", correlationId = "corr-dc", request = "signed-request-object")
                } else {
                    CreateAuthorizationRequestOutput(
                        sessionId = "session-1",
                        correlationId = "corr-1",
                        requestUri = "openid4vp://?request_uri=https%3A%2F%2Fverifier%2Fr%2Fcorr-1",
                    )
                },
            )
        }

        override suspend fun status(
            tenantId: String,
            correlationId: String,
        ): IdkResult<GetAuthorizationRequestStatusOutput, IdkError> {
            val found = statuses[correlationId] ?: status?.takeIf { correlationId == "corr-1" }
            return found?.let { Ok(it) } ?: Err(IdkError.NOT_FOUND_ERROR(resource = "session", message = "not found"))
        }

        override suspend fun submitDigitalCredentialsResponse(
            tenantId: String,
            response: String,
        ): IdkResult<Unit, IdkError> {
            responses += response
            return Ok(Unit)
        }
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
