/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vp

import com.sphereon.core.api.encodeToBase64Url
import com.sphereon.data.store.party.model.IdentifierType
import com.sphereon.openid.oid4vp.dcql.DcqlCredentialQuery
import com.sphereon.wallet.credential.BodyStorageKind
import com.sphereon.wallet.credential.BodyStorageRef
import com.sphereon.wallet.credential.CredentialFormat
import com.sphereon.wallet.credential.CredentialInstance
import com.sphereon.wallet.credential.CredentialLifecycleState
import com.sphereon.wallet.credential.CredentialRecord
import com.sphereon.wallet.credential.CredentialTypeRef
import com.sphereon.wallet.credential.CredentialTypeRefKind
import com.sphereon.wallet.credential.CredentialTypeRefSource
import com.sphereon.wallet.credential.IdentifierRef
import com.sphereon.wallet.credential.KeyRef
import com.sphereon.wallet.credential.keepingOnlyBodyOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Instant

/**
 * A record keeps every instance an issuer delivered for one credential configuration, so after the configuration's vct moved
 * from v1 to v2 it holds a v1 and a v2 instance and its type references name both. A query for v2 must be answered with the v2
 * instance, never the older v1 one the verifier would reject.
 */
class Oid4vpQueryInstanceSelectionTest {
    private val now = Instant.fromEpochSeconds(1_800_000_000)
    private val v1 = "https://types.example/adl-achievement-v1"
    private val v2 = "https://types.example/adl-achievement-v2"
    private val record = record(
        instance("old-v1", v1, issuedAt = Instant.fromEpochSeconds(1_700_000_000)),
        instance("new-v2", v2, issuedAt = Instant.fromEpochSeconds(1_790_000_000)),
    )

    @Test
    fun aQueryIsAnsweredWithTheInstanceOfTheTypeItAsksFor() {
        assertEquals("new-v2", record.presentableOid4vpInstance(now, query(v2))?.id)
        assertEquals("old-v1", record.presentableOid4vpInstance(now, query(v1))?.id)
        assertEquals("new-v2", record.presentableOid4vpInstance(now, query(v1, v2))?.id, "the newest accepted instance wins")
    }

    @Test
    fun aRecordWithoutAnInstanceOfTheRequestedTypeAnswersNothing() {
        assertNull(record(instance("old-v1", v1)).presentableOid4vpInstance(now, query(v2)))
    }

    @Test
    fun withoutAQueryTheNewestPresentableInstanceIsChosen() {
        assertEquals("new-v2", record.presentableOid4vpInstance(now)?.id)
    }

    @Test
    fun anInstanceWithoutAReadableVctIsOnlyTheFallback() {
        assertEquals("opaque", record(instance("opaque", vct = null)).presentableOid4vpInstance(now, query(v2))?.id)
        val mixed = record(
            instance("opaque", vct = null, issuedAt = Instant.fromEpochSeconds(1_795_000_000)),
            instance("typed-v2", v2, issuedAt = Instant.fromEpochSeconds(1_700_000_000)),
        )
        assertEquals("typed-v2", mixed.presentableOid4vpInstance(now, query(v2))?.id, "an instance that answers by type wins")
    }

    @Test
    fun openingOneCopyAtATimePicksTheSameInstanceAsReadingEveryBody() =
        runTest {
            val many = record(
                instance("v2-a", v2, issuedAt = Instant.fromEpochSeconds(1_790_000_000)),
                instance("v2-newest", v2, issuedAt = Instant.fromEpochSeconds(1_799_000_000)),
                instance("v2-b", v2, issuedAt = Instant.fromEpochSeconds(1_780_000_000)),
                instance("v1-old", v1, issuedAt = Instant.fromEpochSeconds(1_700_000_000)),
                instance("v2-retired", v2, issuedAt = Instant.fromEpochSeconds(1_799_500_000), lifecycleState = CredentialLifecycleState.SUPERSEDED),
            )
            for (vcts in listOf(listOf(v2), listOf(v1), listOf(v1, v2))) {
                val query = query(*vcts.toTypedArray())
                assertEquals(many.presentableOid4vpInstance(now, query)?.id, openOneByOne(many, query).first, "$vcts")
            }
            assertEquals("v2-newest" to listOf("v2-newest"), openOneByOne(many, query(v2)), "the newest copy answers, so it is the only one opened")
            assertEquals(
                "v1-old" to listOf("v2-newest", "v2-a", "v2-b", "v1-old"),
                openOneByOne(many, query(v1)),
                "copies of another type are passed over newest first; a superseded copy is never opened",
            )

            val mixed = record(
                instance("opaque", vct = null, issuedAt = Instant.fromEpochSeconds(1_795_000_000)),
                instance("typed-v2", v2, issuedAt = Instant.fromEpochSeconds(1_700_000_000)),
            )
            assertEquals("typed-v2", openOneByOne(mixed, query(v2)).first, "an instance that answers by type wins over the fallback")
            assertEquals("opaque", openOneByOne(record(instance("opaque", vct = null)), query(v2)).first)
            assertNull(openOneByOne(record(instance("old-v1", v1)), query(v2)).first)
        }

    @Test
    fun equallyNewCopiesResolveToTheStoredFirstAsTheFullSelectionDoes() =
        runTest {
            val tied = record(instance("first", v2), instance("second", v2), instance("third", v2))
            assertEquals("first", tied.presentableOid4vpInstance(now, query(v2))?.id)
            assertEquals("first" to listOf("first"), openOneByOne(tied, query(v2)))
        }

    @Test
    fun anAcceptCheckThatRefusesTheNewestCopyFallsBackToTheNextNewest() =
        runTest {
            val many = record(
                instance("v2-old", v2, issuedAt = Instant.fromEpochSeconds(1_780_000_000)),
                instance("v2-new", v2, issuedAt = Instant.fromEpochSeconds(1_790_000_000)),
            )
            val opened = mutableListOf<String>()
            val selected = many.withoutBodies().openPresentableOid4vpInstance(
                now,
                query(v2),
                open = { instance -> opened += instance.id; many.keepingOnlyBodyOf(instance.id) },
                accepts = { it.instance.id != "v2-new" },
            )
            assertEquals("v2-old", selected?.instance?.id)
            assertEquals(many.instances.first { it.id == "v2-old" }.raw, selected?.instance?.raw, "the selected copy carries its body")
            assertEquals(listOf("v2-new", "v2-old"), opened)
        }

    /** The selected instance id and the ids of the copies opened, in order, when [record] is read one copy at a time. */
    private suspend fun openOneByOne(record: CredentialRecord, query: DcqlCredentialQuery): Pair<String?, List<String>> {
        val opened = mutableListOf<String>()
        val selected = record.withoutBodies().openPresentableOid4vpInstance(now, query, open = { instance ->
            opened += instance.id
            record.keepingOnlyBodyOf(instance.id)
        })
        return selected?.instance?.id to opened
    }

    private fun CredentialRecord.withoutBodies() = copy(instances = instances.map { it.withoutRaw() })

    private fun query(vararg vcts: String) = DcqlCredentialQuery(
        id = "adl_achievement",
        format = "dc+sd-jwt",
        meta = JsonObject(mapOf("vct_values" to JsonArray(vcts.map(::JsonPrimitive)))),
    )

    private fun sdJwt(vct: String?): String {
        val header = """{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteArray().encodeToBase64Url()
        val claims = if (vct == null) """{"iss":"https://issuer.example"}""" else """{"iss":"https://issuer.example","vct":"$vct"}"""
        return "$header.${claims.encodeToByteArray().encodeToBase64Url()}.c2ln~"
    }

    private fun record(vararg instances: CredentialInstance) = CredentialRecord(
        id = "record",
        walletUnitId = "wallet",
        issuerRef = IdentifierRef(IdentifierType("https"), "https://issuer.example"),
        format = CredentialFormat.SD_JWT_VC,
        credentialTypeRefs = setOf(v1, v2).mapTo(mutableSetOf()) {
            CredentialTypeRef(
                format = CredentialFormat.SD_JWT_VC,
                kind = CredentialTypeRefKind.SD_JWT_VCT,
                value = it,
                source = CredentialTypeRefSource.CREDENTIAL_PAYLOAD,
                primary = it == v2,
            )
        },
        instances = instances.toList(),
        createdAt = now,
        updatedAt = now,
    )

    private fun instance(
        id: String,
        vct: String?,
        issuedAt: Instant? = null,
        lifecycleState: CredentialLifecycleState = CredentialLifecycleState.ACTIVE,
    ) = CredentialInstance(
        id = id,
        walletUnitId = "wallet",
        credentialRecordId = "record",
        format = CredentialFormat.SD_JWT_VC,
        raw = sdJwt(vct),
        holderKeyRef = KeyRef(alias = "key-$id"),
        bodyStorageRef = BodyStorageRef(BodyStorageKind.WALLET_STORE, "wallet/$id/body"),
        lifecycleState = lifecycleState,
        issuedAt = issuedAt,
        storedAt = now,
        updatedAt = now,
    )
}
