/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.Ok
import com.sphereon.wallet.history.SecurityGateWalletCredentialDeletionAuthorizer
import com.sphereon.wallet.history.WalletCredentialDeletionApproval
import com.sphereon.wallet.history.WalletCredentialDeletionSelection
import com.sphereon.wallet.interaction.WalletSecurityAssurance
import com.sphereon.wallet.interaction.WalletSecurityChallenge
import com.sphereon.wallet.interaction.WalletSecurityChallengeKind
import com.sphereon.wallet.interaction.WalletSecurityGate
import com.sphereon.wallet.interaction.WalletSecurityGateRequest
import com.sphereon.wallet.interaction.WalletSecurityGateResult
import com.sphereon.wallet.interaction.WalletSecurityGrant
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class WalletCredentialDeletionAuthorizerTest {
    private class RecordingGate(
        private val outcome: (WalletSecurityGateRequest) -> WalletSecurityGateResult,
    ) : WalletSecurityGate {
        val requests = mutableListOf<WalletSecurityGateRequest>()

        override suspend fun authorize(request: WalletSecurityGateRequest): WalletSecurityGateResult {
            requests += request
            return outcome(request)
        }
    }

    private val approval = WalletCredentialDeletionApproval("decision-1", "nonce-1", "https://wallet.example")

    @Test
    fun shouldRejectChangedMembershipAndReplayAndBindTheWholeSelectionOnce() =
        runTest {
            val selection = WalletCredentialDeletionSelection(listOf("a", "b"))
            var consumed = false
            val gate = RecordingGate { request ->
                if (consumed || request.operationHash != selection.operationHash() || request.nonce != approval.nonce) {
                    WalletSecurityGateResult.Denied("wallet.interaction.security.invalid_decision")
                } else {
                    consumed = true
                    WalletSecurityGateResult.Authorized(WalletSecurityGrant(request.operationId, WalletSecurityAssurance.REMOTE_AUTHORIZED))
                }
            }
            val authorizer = SecurityGateWalletCredentialDeletionAuthorizer(gate, { Ok(approval.audience) }, { Ok("account") })
            assertTrue(authorizer.authorizeSelection(UNIT, selection, approval.copy(audience = "wrong")).isErr)
            assertTrue(gate.requests.isEmpty())
            assertTrue(authorizer.authorizeSelection(UNIT, selection.copy(credentialRecordIds = listOf("a", "c")), approval).isErr)
            assertTrue(authorizer.authorizeSelection(UNIT, selection, approval.copy(nonce = "other")).isErr)
            assertTrue(authorizer.authorizeSelection(UNIT, selection, approval).isOk)
            val request = gate.requests.last()
            assertEquals(UNIT, request.walletUnitId)
            assertEquals("account", request.walletAccountId)
            assertEquals(approval.activationDecisionId, request.activationDecisionId)
            assertEquals(selection.operationHash(), request.operationBinding)
            assertTrue(authorizer.authorizeSelection(UNIT, selection, approval).isErr)
        }

    @Test
    fun anAuthorizedDecisionBoundToTheRecordAllowsTheDeletion() =
        runTest {
            val gate = RecordingGate { WalletSecurityGateResult.Authorized(WalletSecurityGrant(it.operationId, WalletSecurityAssurance.REMOTE_AUTHORIZED)) }
            val authorizer = SecurityGateWalletCredentialDeletionAuthorizer(gate, audience = { Ok("https://wallet.example") }, walletAccountId = { Ok("account-1") })

            assertTrue(authorizer.authorize(UNIT, "adl", approval).isOk)

            val request = gate.requests.single()
            assertEquals(UNIT, request.walletUnitId)
            assertEquals("account-1", request.walletAccountId)
            assertEquals("decision-1", request.activationDecisionId)
            assertEquals(WalletCredentialDeletionApproval.OPERATION_TYPE, request.operationType)
            // The operation hash is derived from the addressed record, not taken from the caller.
            assertEquals(WalletCredentialDeletionApproval.operationHash("adl"), request.operationHash)
            assertEquals(WalletCredentialDeletionApproval.operationHash("adl"), request.operationBinding)
            assertEquals("nonce-1", request.nonce)
            assertEquals("https://wallet.example", request.audience)
        }

    @Test
    fun withoutACompletedApprovalNothingIsAuthorized() =
        runTest {
            // The device gate answers with a challenge until the holder completes the ceremony.
            val challenged =
                RecordingGate {
                    WalletSecurityGateResult.ChallengeRequired(
                        WalletSecurityChallenge(challengeId = it.operationId, kind = WalletSecurityChallengeKind.PASSKEY, reasonKey = "wallet.interaction.security.authorization_required"),
                    )
                }
            val refused = SecurityGateWalletCredentialDeletionAuthorizer(challenged, audience = { Ok("https://wallet.example") }).authorize(UNIT, "adl", approval)
            assertTrue(refused.isErr)
            assertEquals("FORBIDDEN", refused.error.code)

            val denied = RecordingGate { WalletSecurityGateResult.Denied("wallet.interaction.security.decision_consumed") }
            assertTrue(SecurityGateWalletCredentialDeletionAuthorizer(denied, audience = { Ok("https://wallet.example") }).authorize(UNIT, "adl", approval).isErr)
        }

    @Test
    fun anApprovalForAnotherAudienceNeverReachesTheGate() =
        runTest {
            val gate = RecordingGate { WalletSecurityGateResult.Authorized(WalletSecurityGrant(it.operationId, WalletSecurityAssurance.REMOTE_AUTHORIZED)) }
            val authorizer = SecurityGateWalletCredentialDeletionAuthorizer(gate, audience = { Ok("https://other.example") })

            assertTrue(authorizer.authorize(UNIT, "adl", approval).isErr)
            assertTrue(gate.requests.isEmpty())
        }
}
