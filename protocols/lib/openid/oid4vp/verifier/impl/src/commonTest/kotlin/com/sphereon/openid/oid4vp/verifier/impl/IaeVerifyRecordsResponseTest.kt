/* Copyright 2026 Sphereon International B.V. */
package com.sphereon.openid.oid4vp.verifier.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.TypeToken
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.error.IdkError
import com.sphereon.oauth2.common.jarm.JarmVerificationResult
import com.sphereon.oauth2.common.jarm.VerifyJarmResponseArgs
import com.sphereon.oauth2.common.jarm.VerifyJarmResponseCommand
import com.sphereon.oauth2.common.model.AuthorizationRequest
import com.sphereon.openid.oid4vp.common.ResponseMode
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.openid.oid4vp.dcql.DcqlQuery
import com.sphereon.openid.oid4vp.dcql.sdJwtVcMeta
import com.sphereon.openid.oid4vp.verifier.ValidateAuthorizationResponseArgs
import com.sphereon.openid.oid4vp.verifier.ValidateAuthorizationResponseCommand
import com.sphereon.openid.oid4vp.verifier.ValidationResult
import com.sphereon.openid.oid4vp.verifier.config.ResponseEncryptionKeyConfig
import com.sphereon.openid.oid4vp.verifier.iae.InteractiveAuthorizationRequesterAdmission
import com.sphereon.openid.oid4vp.verifier.iae.VerifyIaePresentationArgs
import com.sphereon.openid.oid4vp.verifier.impl.config.DefaultOid4vpVerifierInstanceIdProvider
import com.sphereon.openid.oid4vp.verifier.impl.testutil.Oid4vpVerifierTestContext
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSession
import com.sphereon.openid.oid4vp.verifier.model.AuthorizationSessionStatus
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.time.Clock

/** The IA presentation is recorded on the verifier session before it is validated, as a direct_post response is. */
class IaeVerifyRecordsResponseTest {
    private val correlation = "iae-session-1"
    private val nonce = "iae-nonce-1"

    private class RecordingValidate(private val sessions: TestAuthorizationSessionStore) : ValidateAuthorizationResponseCommand {
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<ValidateAuthorizationResponseArgs> = typeToken()
        override val outputTypeToken: TypeToken<ValidationResult> = typeToken()
        var sessionAtValidation: AuthorizationSession? = null

        override suspend fun execute(args: ValidateAuthorizationResponseArgs): IdkResult<ValidationResult, IdkError> {
            sessionAtValidation = sessions.get(requireNotNull(args.sessionCorrelationId)).getOrThrow()
            return Ok(ValidationResult(valid = false, matchedCredentials = emptyList(), errors = emptyList()))
        }
    }

    private class NoJarm : VerifyJarmResponseCommand {
        override val isEnabled: Boolean = true
        override val inputTypeToken: TypeToken<VerifyJarmResponseArgs> = typeToken()
        override val outputTypeToken: TypeToken<JarmVerificationResult> = typeToken()

        override suspend fun execute(args: VerifyJarmResponseArgs): IdkResult<JarmVerificationResult, IdkError> =
            Err(IdkError.fromString("no JARM in this test"))
    }

    @Test
    fun theReceivedPresentationIsStoredBeforeValidation() =
        runTest {
            val execution = Oid4vpVerifierTestContext("iae-verify-records-response", this@IaeVerifyRecordsResponseTest).execution
            val sessions = TestAuthorizationSessionStore()
            val now = Clock.System.now().toEpochMilliseconds()
            val session =
                AuthorizationSession(
                    instanceId = "verifier-instance-iae",
                    sessionId = correlation,
                    correlationId = correlation,
                    dcqlQuery = DcqlQuery(credentials = listOf(DcqlCredentialQuery(id = "badge", format = "dc+sd-jwt", meta = sdJwtVcMeta("urn:test:badge")))),
                    authorizationRequest =
                        AuthorizationRequest(
                            clientId = "https://verifier.example",
                            responseMode = ResponseMode.IAE_POST.value,
                            nonce = nonce,
                        ),
                    status = AuthorizationSessionStatus.AUTHORIZATION_REQUEST_CREATED,
                    createdAt = now,
                    updatedAt = now,
                    expiresAt = now + 600_000,
                    iaeChallengeEndpoint = "https://as.example/iae",
                )
            assertIs<Ok<*>>(sessions.put(correlation, session, ttlSeconds = 600))
            val validate = RecordingValidate(sessions)
            val command =
                VerifyIaePresentationCommandImpl(
                    execution = execution,
                    requesterAdmission = object : InteractiveAuthorizationRequesterAdmission {
                        override fun violation(): IdkError? = null
                    },
                    sessions = sessions,
                    parseResponse = ParseAuthorizationResponseCommandImpl(execution = execution, verifyJarmCommand = NoJarm()),
                    validateResponse = validate,
                    responseEncryptionKeyConfig = object : ResponseEncryptionKeyConfig {
                        override suspend fun resolveEncryptionKeyName(verifierInstanceId: String): String? = null
                    },
                    verifierInstance = DefaultOid4vpVerifierInstanceIdProvider(),
                )

            val result =
                command.execute(
                    VerifyIaePresentationArgs(
                        verifierSessionId = correlation,
                        nonce = nonce,
                        response = buildJsonObject { put("vp_token", JsonPrimitive("""{"badge":["eyJhbGciOiJFUzI1NiJ9.e30.c2ln~"]}""")) },
                    ),
                )

            assertIs<Err<*>>(result, "the recording validator reports the presentation invalid")
            val seen = assertNotNull(validate.sessionAtValidation)
            assertEquals(AuthorizationSessionStatus.AUTHORIZATION_RESPONSE_RECEIVED, seen.status)
            assertNotNull(seen.parsedResponse, "validation runs over a stored response")
        }
}
