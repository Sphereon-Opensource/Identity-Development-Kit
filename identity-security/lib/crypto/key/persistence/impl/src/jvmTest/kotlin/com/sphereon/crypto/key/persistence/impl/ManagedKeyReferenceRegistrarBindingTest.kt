/*
 * (c) 2026 Sphereon International B.V.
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
 *
 */

package com.sphereon.crypto.key.persistence.impl

import app.cash.sqldelight.driver.jdbc.asJdbcDriver
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.model.Origin
import com.sphereon.crypto.core.KeyBinding
import com.sphereon.crypto.core.KeyBindingErrorCodes
import com.sphereon.crypto.core.KeyBindingScope
import com.sphereon.crypto.core.ResourceControlMode
import com.sphereon.crypto.key.persistence.KeyReferenceHistoryCapability
import com.sphereon.crypto.key.persistence.KeyReferenceRecord
import com.sphereon.crypto.key.persistence.NoOpKeyReferenceStore
import com.sphereon.crypto.key.persistence.sqlite.KeyReferenceDatabaseSqlite
import com.sphereon.crypto.key.persistence.sqlite.SqliteKeyReferenceStoreImpl
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.uuid.Uuid

class ManagedKeyReferenceRegistrarBindingTest {
    private val tenantId = "binding-tenant"
    private val verifier = KeyBinding(KeyBindingScope.VERIFIER, "verifier-main", "request-object-signing")
    private val federation = KeyBinding(KeyBindingScope.OPENID_FEDERATION, "https://entity.example")

    private lateinit var dataSource: HikariDataSource
    private lateinit var store: SqliteKeyReferenceStoreImpl
    private lateinit var registrar: ManagedKeyReferenceRegistrar

    @BeforeEach
    fun setup() {
        dataSource =
            HikariDataSource(
                HikariConfig().apply {
                    jdbcUrl = "jdbc:sqlite:file:registrar_binding_${Uuid.random()}?mode=memory&cache=shared"
                    maximumPoolSize = 1
                },
            )
        val driver = dataSource.asJdbcDriver()
        KeyReferenceDatabaseSqlite.Schema.create(driver)
        store = SqliteKeyReferenceStoreImpl(KeyReferenceDatabaseSqlite(driver), KeyReferenceHistoryCapability.DURABLE)
        registrar = ManagedKeyReferenceRegistrar(store, execution(tenantId))
    }

    @AfterEach
    fun teardown() {
        dataSource.close()
    }

    private suspend fun savedKey(
        alias: String,
        kid: String,
        providerId: String = "software",
        bindings: List<KeyBinding> = emptyList(),
    ): KeyReferenceRecord {
        val now = Clock.System.now()
        val record =
            KeyReferenceRecord(
                id = Uuid.random().toString(),
                tenantId = tenantId,
                alias = alias,
                kid = kid,
                providerId = providerId,
                origin = Origin.MANAGED,
                controlMode = ResourceControlMode.PLATFORM_MANAGED,
                createdAt = now,
                updatedAt = now,
                bindings = bindings,
            )
        return store.save(record).value
    }

    @Test
    fun addBindingFindsTheKeyByAlias() =
        runTest {
            val key = savedKey(alias = "alias-1", kid = "kid-1")

            val result = registrar.addBinding("alias-1", null, verifier)

            assertEquals(key.id, result.value.id)
            assertEquals(listOf(verifier), result.value.bindings)
            assertEquals(listOf(verifier), store.findById(tenantId, key.id).value!!.bindings)
        }

    @Test
    fun addBindingFindsTheKeyByKidAndHonoursTheProvider() =
        runTest {
            val key = savedKey(alias = "alias-2", kid = "kid-2", providerId = "provider-a")

            assertEquals(listOf(verifier), registrar.addBinding("kid-2", "provider-a", verifier).value.bindings)
            assertEquals(KeyBindingErrorCodes.KEY_NOT_FOUND, registrar.addBinding("kid-2", "provider-b", verifier).error.code)
            assertEquals(listOf(verifier), store.findById(tenantId, key.id).value!!.bindings)
        }

    @Test
    fun removeBindingByAliasAndByKidKeepsTheKey() =
        runTest {
            val key = savedKey(alias = "alias-3", kid = "kid-3", bindings = listOf(verifier, verifier.copy(purpose = "client-authentication")))

            val byAlias = registrar.removeBinding("alias-3", null, verifier)
            val byKid = registrar.removeBinding("kid-3", null, verifier.copy(purpose = "client-authentication"))

            assertEquals(listOf(verifier.copy(purpose = "client-authentication")), byAlias.value.bindings)
            assertTrue(byKid.value.bindings.isEmpty())
            assertEquals(key.id, store.findById(tenantId, key.id).value!!.id)
        }

    @Test
    fun anUnknownKeyIsKeyNotFound() =
        runTest {
            assertEquals(KeyBindingErrorCodes.KEY_NOT_FOUND, registrar.addBinding("missing", null, verifier).error.code)
            assertEquals(KeyBindingErrorCodes.KEY_NOT_FOUND, registrar.removeBinding("missing", null, verifier).error.code)
        }

    @Test
    fun aKeyOfAnotherTenantIsKeyNotFound() =
        runTest {
            savedKey(alias = "alias-4", kid = "kid-4")
            val otherTenant = ManagedKeyReferenceRegistrar(store, execution("other-tenant"))

            assertEquals(KeyBindingErrorCodes.KEY_NOT_FOUND, otherTenant.addBinding("alias-4", null, verifier).error.code)
        }

    @Test
    fun aConflictingBindingIsRejectedByTheStore() =
        runTest {
            savedKey(alias = "alias-5", kid = "kid-5", bindings = listOf(federation))

            assertEquals(KeyBindingErrorCodes.CONFLICT, registrar.addBinding("alias-5", null, verifier).error.code)
        }

    @Test
    fun registeringConflictingBindingsIsRejectedBeforeAnythingIsWritten() =
        runTest {
            val result =
                registrar.registerKeyReference(
                    providerId = "software",
                    alias = "external-1",
                    kid = "external-kid-1",
                    bindings = listOf(verifier, federation),
                )

            assertEquals(KeyBindingErrorCodes.CONFLICT, result.error.code)
            assertTrue(store.findAll(tenantId).value.isEmpty())
        }

    @Test
    fun registeringAKeyPersistsItsBinding() =
        runTest {
            val result =
                registrar.registerKeyReference(
                    providerId = "software",
                    alias = "external-2",
                    kid = "external-kid-2",
                    bindings = listOf(verifier),
                )

            assertEquals(listOf(verifier), result.value.bindings)
            assertEquals(listOf(verifier), store.findByAlias(tenantId, "external-2", "software").value!!.bindings)
        }

    @Test
    fun registeringAKnownKeyAgainAddsTheRequestedBinding() =
        runTest {
            assertTrue(registrar.registerKeyReference(providerId = "software", alias = "external-3", kid = "external-kid-3").isOk)

            val again = registrar.registerKeyReference(providerId = "software", alias = "external-3", kid = "external-kid-3", bindings = listOf(verifier))

            assertEquals(listOf(verifier), again.value.bindings)
            assertEquals(ResourceControlMode.EXTERNALLY_MANAGED, again.value.controlMode)
        }

    @Test
    fun withoutAKeyReferenceStoreBindingIsUnsupported() =
        runTest {
            val noStore = ManagedKeyReferenceRegistrar(NoOpKeyReferenceStore(), execution(tenantId))

            assertEquals(KeyBindingErrorCodes.UNSUPPORTED, noStore.addBinding("alias", null, verifier).error.code)
        }

    private fun execution(tenant: String): SessionExecution =
        mockk {
            every { sessionContext } returns
                mockk {
                    every { context } returns
                        mockk {
                            every { this@mockk.tenant } returns
                                mockk {
                                    every { tenantId } returns tenant
                                }
                        }
                }
        }
}
