/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.catalog.impl

import com.sphereon.catalog.authorization.CatalogAuthorization
import com.sphereon.catalog.authorization.CatalogPermissionIds
import com.sphereon.catalog.authorization.CatalogResourceIds
import com.sphereon.catalog.authorization.DenyAllCatalogAuthorization
import com.sphereon.catalog.command.GetWalletCatalogSourcesArgs
import com.sphereon.catalog.command.PutWalletCatalogSourcesArgs
import com.sphereon.catalog.command.PutWalletCatalogSourcesCommand
import com.sphereon.catalog.impl.command.GetWalletCatalogSourcesCommandImpl
import com.sphereon.catalog.impl.command.PutWalletCatalogSourcesCommandImpl
import com.sphereon.catalog.model.AttestationCatalog
import com.sphereon.catalog.model.AttestationCatalogStatus
import com.sphereon.catalog.model.AttestationSchemaRecord
import com.sphereon.catalog.model.CatalogSchemaProvenance
import com.sphereon.catalog.model.SchemaMeta
import com.sphereon.catalog.model.SchemaUriRef
import com.sphereon.catalog.model.effectiveCatalogs
import com.sphereon.catalog.persistence.memory.InMemoryAttestationCatalogStore
import com.sphereon.catalog.persistence.memory.InMemoryWalletCatalogSelectionStore
import com.sphereon.catalog.store.AttestationCatalogStore
import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.conf.AppConfigService
import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.ConfigService
import com.sphereon.core.api.conf.PrincipalConfigService
import com.sphereon.core.api.conf.TenantConfigService
import com.sphereon.core.api.context.ContextConfig
import com.sphereon.core.api.context.IdkScope
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.log.AsyncLogService
import com.sphereon.core.api.log.LogMessage
import com.sphereon.core.api.log.LogService
import com.sphereon.core.api.log.LoggerConfig
import com.sphereon.core.api.log.SessionLogManager
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.core.api.session.CommandLifecycleInterceptorChain
import com.sphereon.core.api.session.EmptyInterceptorChain
import com.sphereon.di.context.NoOpSessionContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private const val TENANT_A = "tenant-a"
private const val TENANT_B = "tenant-b"

/**
 * The wallet catalog selection of a tenant: no selection means every published catalog, a selection is kept in its
 * order, writes need `catalog.manage` and only name catalogs of the session tenant, and an imported catalog is
 * recognised by its records.
 */
class WalletCatalogSourceCommandsTest {
    private class Fixture {
        val store = InMemoryAttestationCatalogStore()
        val selections = InMemoryWalletCatalogSelectionStore()

        fun get(tenant: String = TENANT_A) = GetWalletCatalogSourcesCommandImpl(TestExecution(tenant), store, selections)

        fun put(tenant: String = TENANT_A) = PutWalletCatalogSourcesCommandImpl(TestExecution(tenant), store, selections, AllowAllCatalogAuthorization)

        suspend fun catalog(
            id: String,
            status: AttestationCatalogStatus = AttestationCatalogStatus.PUBLISHED,
            tenant: String = TENANT_A,
            provenances: List<CatalogSchemaProvenance> = emptyList(),
        ) {
            store.saveCatalog(tenant, AttestationCatalog(id = id, slug = "$id-slug", displayName = "Catalog $id", status = status))
            provenances.forEachIndexed { index, provenance ->
                store.saveSchema(tenant, AttestationSchemaRecord(catalogId = id, schema = schema("$id-type-$index"), provenance = provenance))
            }
        }
    }

    @Test
    fun withoutASelectionEveryPublishedCatalogIsAWalletCatalog() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("first")
            fixture.catalog("draft", AttestationCatalogStatus.DRAFT)
            fixture.catalog("second")
            fixture.catalog("disabled", AttestationCatalogStatus.DISABLED)

            val sources = fixture.get().execute(GetWalletCatalogSourcesArgs()).value

            assertTrue(sources.useAllPublished)
            assertEquals(emptyList(), sources.selectedCatalogIds)
            assertEquals(listOf("first", "second"), sources.catalogs.map { it.catalogId })
            assertEquals(listOf("first", "second"), sources.effectiveCatalogs().map { it.catalogId })
            assertEquals("Catalog first", sources.catalogs.first().displayName)
            assertEquals("first-slug", sources.catalogs.first().slug)
        }

    @Test
    fun aSelectionIsKeptInItsOrderAndAnUnpublishedEntryIsNotAWalletCatalog() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("first")
            fixture.catalog("second")
            fixture.catalog("third")
            fixture.catalog("draft", AttestationCatalogStatus.DRAFT)

            val saved = fixture.put().execute(PutWalletCatalogSourcesArgs(useAllPublished = false, catalogIds = listOf("third", "draft", "first")))

            assertTrue(saved.isOk, "$saved")
            assertFalse(saved.value.useAllPublished)
            assertEquals(listOf("third", "draft", "first"), saved.value.selectedCatalogIds)
            assertEquals(listOf("third", "first"), saved.value.effectiveCatalogs().map { it.catalogId })
            assertEquals(saved.value, fixture.get().execute(GetWalletCatalogSourcesArgs()).value)

            // A selected catalog that is disabled later drops out of the wallets, the stored selection stays.
            fixture.catalog("first", AttestationCatalogStatus.DISABLED)
            val later = fixture.get().execute(GetWalletCatalogSourcesArgs()).value
            assertEquals(listOf("third", "draft", "first"), later.selectedCatalogIds)
            assertEquals(listOf("third"), later.effectiveCatalogs().map { it.catalogId })
        }

    @Test
    fun anEmptySelectionGivesTheWalletsNoCatalogAndUseAllPublishedRestoresTheDefault() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("first")

            val none = fixture.put().execute(PutWalletCatalogSourcesArgs(useAllPublished = false)).value
            assertFalse(none.useAllPublished)
            assertEquals(emptyList(), none.effectiveCatalogs())

            val all = fixture.put().execute(PutWalletCatalogSourcesArgs(useAllPublished = true)).value
            assertTrue(all.useAllPublished)
            assertEquals(listOf("first"), all.effectiveCatalogs().map { it.catalogId })
            assertEquals(null, fixture.selections.findSelection(TENANT_A).value)
        }

    @Test
    fun aCatalogWhoseTypesWereAllImportedIsMarkedImported() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("authored", provenances = listOf(CatalogSchemaProvenance.AUTHORED))
            fixture.catalog("external", provenances = listOf(CatalogSchemaProvenance.IMPORTED, CatalogSchemaProvenance.IMPORTED))
            fixture.catalog("mixed", provenances = listOf(CatalogSchemaProvenance.IMPORTED, CatalogSchemaProvenance.LINKED_DESIGN))
            fixture.catalog("empty")

            val imported = fixture.get().execute(GetWalletCatalogSourcesArgs()).value.catalogs.associate { it.catalogId to it.imported }

            assertEquals(mapOf("authored" to false, "external" to true, "mixed" to false, "empty" to false), imported)
        }

    @Test
    fun theImportedMarkerIsReadWithoutLoadingAnyTypeRecord() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("external", provenances = listOf(CatalogSchemaProvenance.IMPORTED))
            fixture.catalog("authored", provenances = listOf(CatalogSchemaProvenance.AUTHORED))
            val recordsRead = mutableListOf<String>()
            val counting =
                object : AttestationCatalogStore by fixture.store {
                    override suspend fun listSchemas(
                        tenantId: String,
                        catalogId: String,
                    ): IdkResult<List<AttestationSchemaRecord>, IdkError> {
                        recordsRead += catalogId
                        return fixture.store.listSchemas(tenantId, catalogId)
                    }
                }

            val sources = GetWalletCatalogSourcesCommandImpl(TestExecution(TENANT_A), counting, fixture.selections).execute(GetWalletCatalogSourcesArgs()).value

            assertEquals(mapOf("external" to true, "authored" to false), sources.catalogs.associate { it.catalogId to it.imported })
            assertEquals(emptyList(), recordsRead)
        }

    @Test
    fun aSelectionNamesOnlyExistingCatalogsOfTheSessionTenantEachOnce() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("first")
            fixture.catalog("of-b", tenant = TENANT_B)
            val put = fixture.put()

            for (ids in listOf(listOf("unknown"), listOf("of-b"), listOf("first", "first"), listOf(" "))) {
                val result = put.execute(PutWalletCatalogSourcesArgs(useAllPublished = false, catalogIds = ids))
                assertTrue(result.isErr, "$ids was accepted")
                assertEquals(ErrorCategory.VALIDATION, result.error.category, "$ids")
            }
            val tooMany = (0..PutWalletCatalogSourcesCommand.MAX_CATALOGS).map { "c$it" }
            assertTrue(put.execute(PutWalletCatalogSourcesArgs(useAllPublished = false, catalogIds = tooMany)).isErr)
            assertTrue(put.execute(PutWalletCatalogSourcesArgs(useAllPublished = true, catalogIds = listOf("first"))).isErr)
            assertEquals(null, fixture.selections.findSelection(TENANT_A).value)
        }

    @Test
    fun anotherTenantNeverSeesOrChangesTheSelection() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("first")
            fixture.catalog("second")
            fixture.catalog("of-b", tenant = TENANT_B)
            fixture.put().execute(PutWalletCatalogSourcesArgs(useAllPublished = false, catalogIds = listOf("second")))

            val ofB = fixture.get(TENANT_B).execute(GetWalletCatalogSourcesArgs()).value

            assertTrue(ofB.useAllPublished)
            assertEquals(listOf("of-b"), ofB.catalogs.map { it.catalogId })
            fixture.put(TENANT_B).execute(PutWalletCatalogSourcesArgs(useAllPublished = true))
            assertEquals(listOf("second"), fixture.get().execute(GetWalletCatalogSourcesArgs()).value.selectedCatalogIds)
        }

    @Test
    fun changingTheSelectionAsksForCatalogManageOnTheWalletSelectionItself() =
        runTest {
            val fixture = Fixture()
            val asked = mutableListOf<Pair<String, String?>>()
            val recording = CatalogAuthorization { _, permission, resourceId -> asked += permission to resourceId; Ok(Unit) }

            PutWalletCatalogSourcesCommandImpl(TestExecution(TENANT_A), fixture.store, fixture.selections, recording)
                .execute(PutWalletCatalogSourcesArgs(useAllPublished = true))

            // A host can tell this write from a write to one catalog: it decides what every wallet of the tenant gets.
            assertEquals(listOf<Pair<String, String?>>(CatalogPermissionIds.MANAGE to CatalogResourceIds.WALLET_SOURCES), asked)
        }

    @Test
    fun changingTheSelectionNeedsCatalogManageAndReadingDoesNot() =
        runTest {
            val fixture = Fixture()
            fixture.catalog("first")
            val asked = mutableListOf<String>()
            val manageDenied =
                PutWalletCatalogSourcesCommandImpl(TestExecution(TENANT_A), fixture.store, fixture.selections) { _, permission, _ ->
                    asked += permission
                    Err(IdkError.FORBIDDEN_ERROR(message = "denied"))
                }

            assertTrue(manageDenied.execute(PutWalletCatalogSourcesArgs(useAllPublished = false, catalogIds = listOf("first"))).isErr)
            assertEquals(listOf(CatalogPermissionIds.MANAGE), asked)
            val defaultDenied = PutWalletCatalogSourcesCommandImpl(TestExecution(TENANT_A), fixture.store, fixture.selections, DenyAllCatalogAuthorization)
            assertTrue(defaultDenied.execute(PutWalletCatalogSourcesArgs(useAllPublished = true)).isErr)
            assertEquals(null, fixture.selections.findSelection(TENANT_A).value)
            assertTrue(fixture.get().execute(GetWalletCatalogSourcesArgs()).isOk)
        }

    private class TestExecution(
        override val tenantId: String,
    ) : SessionExecution {
        override val principalId: String = "operator"
        override val correlationId: String = "corr-wallet-catalog-sources"
        override val sessionContextManager: SessionContextManager get() = error("unused")
        override val sessionContext: SessionContext = NoOpSessionContext
        override val log: SessionLogService = SilentLog(sessionContext)
        override val interceptorChain: CommandLifecycleInterceptorChain = EmptyInterceptorChain
        override val conf: ContextConfig = UnusedConfig
    }

    private object UnusedConfig : ContextConfig {
        override val app: AppConfigService get() = throw IllegalStateException("unused")
        override val tenant: TenantConfigService get() = throw IllegalStateException("unused")
        override val principal: PrincipalConfigService get() = throw IllegalStateException("unused")

        override fun conf(level: ConfigLevel): ConfigService = throw IllegalStateException("unused")
    }

    private class SilentLog(
        override val sessionContext: SessionContext,
    ) : SessionLogService {
        override val id: String = "wallet-catalog-sources-test-log"
        override val isEnabled: Boolean = false
        override val scope: IdkScope = IdkScope.SESSION
        override val logManager: SessionLogManager get() = throw IllegalStateException("unused")

        override suspend fun setConfig(config: LoggerConfig): LogService = this

        override fun executeAsync(message: LogMessage): IdkResult<Unit, IdkErrorType> = Ok(Unit)

        override fun toAsync(): AsyncLogService = throw IllegalStateException("unused")
    }
}

private fun schema(id: String) =
    SchemaMeta(
        id = id,
        version = "1.0.0",
        rulebookURI = "https://example.test/rulebooks/$id",
        attestationLoS = "iso_18045_high",
        bindingType = "key",
        supportedFormats = listOf("dc+sd-jwt"),
        schemaURIs = listOf(SchemaUriRef("dc+sd-jwt", "https://example.test/vct/$id")),
    )
