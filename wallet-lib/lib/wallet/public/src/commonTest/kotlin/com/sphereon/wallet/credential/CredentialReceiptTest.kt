package com.sphereon.wallet.credential

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Instant

private val RECEIVED_AT = Instant.fromEpochSeconds(1_800_000_000)
private const val DIGEST = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

private fun receipt() =
    CredentialReceipt(
        sha256 = DIGEST,
        channel = CredentialReceiptChannel.OID4VCI,
        credentialConfigurationId = "OpenBadgeCredential_ldp_vc",
        profile = RecognisedCredentialProfile(id = "ob3", version = "3.0.3", validation = ProfileValidationLevel.FULL),
        receivedAt = RECEIVED_AT,
    )

private fun receiptInstance(receipt: CredentialReceipt?) =
    CredentialInstance(
        id = "ci-1",
        walletUnitId = "wallet-1",
        credentialRecordId = "record-1",
        format = CredentialFormat.LDP_VC,
        raw = "{}",
        bodyStorageRef = BodyStorageRef(BodyStorageKind.WALLET_STORE, "wallet-units/wallet-1/credentials/record-1/instances/ci-1/body"),
        lifecycleState = CredentialLifecycleState.ACTIVE,
        storedAt = RECEIVED_AT,
        updatedAt = RECEIVED_AT,
        receipt = receipt,
    )

class CredentialReceiptTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun instanceStoredBeforeReceiptsExistedStillDeserializesWithoutReceipt() {
        val current = json.parseToJsonElement(json.encodeToString(CredentialInstance.serializer(), receiptInstance(receipt()))).jsonObject
        val storedBeforeReceipts = JsonObject(current - "receipt")

        val decoded = json.decodeFromJsonElement(CredentialInstance.serializer(), storedBeforeReceipts)

        assertNull(decoded.receipt)
        assertEquals(receiptInstance(receipt()).copy(receipt = null), decoded)
    }

    @Test
    fun receiptRoundTripsAndSurvivesWithoutRaw() {
        val receipt = receipt()
        val instance = receiptInstance(receipt)

        val encoded = json.encodeToString(CredentialInstance.serializer(), instance)
        val receiptJson = json.parseToJsonElement(encoded).jsonObject["receipt"] as JsonObject
        assertEquals(setOf("sha256", "channel", "credentialConfigurationId", "profile", "receivedAt"), receiptJson.keys)
        assertEquals(setOf("id", "version", "validation"), (receiptJson["profile"] as JsonObject).keys)
        assertEquals(instance, json.decodeFromString(CredentialInstance.serializer(), encoded))
        assertEquals(receipt, instance.withoutRaw().receipt)
    }

    @Test
    fun receiptRefusesADigestThatIsNotLowercaseSha256Hex() {
        assertFailsWith<IllegalArgumentException> {
            CredentialReceipt(sha256 = DIGEST.uppercase(), channel = CredentialReceiptChannel.FILE_IMPORT, receivedAt = RECEIVED_AT)
        }
        assertFailsWith<IllegalArgumentException> {
            CredentialReceipt(sha256 = "abc", channel = CredentialReceiptChannel.FILE_IMPORT, receivedAt = RECEIVED_AT)
        }
    }
}
