/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server

import app.cash.sqldelight.driver.jdbc.asJdbcDriver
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
import com.sphereon.core.api.error.IdkErrorType
import com.sphereon.core.api.log.AsyncLogService
import com.sphereon.core.api.log.LogMessage
import com.sphereon.core.api.log.LogService
import com.sphereon.core.api.log.LoggerConfig
import com.sphereon.core.api.log.SessionLogManager
import com.sphereon.core.api.log.SessionLogService
import com.sphereon.core.api.session.CommandLifecycleInterceptorChain
import com.sphereon.core.api.session.EmptyInterceptorChain
import com.sphereon.crypto.key.persistence.KeyReferenceHistoryCapability
import com.sphereon.crypto.key.persistence.NoOpKeyReferenceStore
import com.sphereon.crypto.key.persistence.impl.ManagedKeyReferenceRegistrar
import com.sphereon.crypto.kms.rest.server.adapter.KeysHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.ProvidersHttpAdapter
import com.sphereon.crypto.kms.rest.server.command.DeleteKeyServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.ImportKeyServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.ProviderDeleteKeyServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.command.ProviderImportKeyServiceCommandImpl
import com.sphereon.crypto.kms.rest.server.service.KmsRestService
import com.sphereon.crypto.kms.rest.server.service.ProvidersRestService
import java.lang.reflect.Proxy
import com.sphereon.crypto.key.persistence.sqlite.KeyReferenceDatabaseSqlite
import com.sphereon.crypto.key.persistence.sqlite.SqliteKeyReferenceStoreImpl
import com.sphereon.di.context.TenantContextData
import com.sphereon.di.context.UserContext
import com.sphereon.di.session.SessionContext
import com.sphereon.di.session.SessionContextManager
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kotlin.uuid.Uuid

internal const val TEST_TENANT = "tenant-1"

/** A real SQLite key reference store on a private in-memory database. */
internal fun sqliteKeyReferenceStore(): SqliteKeyReferenceStoreImpl {
    val dataSource =
        HikariDataSource(
            HikariConfig().apply {
                jdbcUrl = "jdbc:sqlite:file:kms_rest_keyref_${Uuid.random()}?mode=memory&cache=shared"
                maximumPoolSize = 1
            },
        )
    val driver = dataSource.asJdbcDriver()
    KeyReferenceDatabaseSqlite.Schema.create(driver)
    return SqliteKeyReferenceStoreImpl(KeyReferenceDatabaseSqlite(driver), KeyReferenceHistoryCapability.DURABLE)
}

/** A registrar without persistence, for routes that never reach it. */
internal fun unusedRegistrar(): ManagedKeyReferenceRegistrar = ManagedKeyReferenceRegistrar(NoOpKeyReferenceStore(), testSessionExecution())

/** An interface instance that fails the test on any call. */
internal inline fun <reified T : Any> unusedInstance(): T =
    Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { _, method, _ ->
        error("${T::class.simpleName}.${method.name} must not be called")
    } as T

/** A lazily resolved dependency that fails the test when a route resolves it. */
internal inline fun <reified T : Any> unusedLazy(): Lazy<T> = lazy { error("${T::class.simpleName} must not be resolved") }

/** A keys adapter whose import and delete routes run their route commands over [service]. */
internal fun keysAdapterWithRouteCommands(
    service: KmsRestService,
    execution: SessionExecution = testSessionExecution(),
): KeysHttpAdapter =
    KeysHttpAdapter(
        kmsService = service,
        registerCommand = unusedInstance(),
        registrar = unusedRegistrar(),
        bindCommand = unusedInstance(),
        unbindCommand = unusedInstance(),
        importKeyCommand = lazyOf(ImportKeyServiceCommandImpl(execution, service)),
        deleteKeyCommand = lazyOf(DeleteKeyServiceCommandImpl(execution, service)),
    )

/** A providers adapter whose import and delete routes run their route commands over [service]. */
internal fun providersAdapterWithRouteCommands(
    service: ProvidersRestService,
    execution: SessionExecution = testSessionExecution(),
): ProvidersHttpAdapter =
    ProvidersHttpAdapter(
        providersService = service,
        presentation = unusedInstance(),
        registrar = unusedRegistrar(),
        importKeyCommand = ProviderImportKeyServiceCommandImpl(execution, service),
        deleteKeyCommand = ProviderDeleteKeyServiceCommandImpl(execution, service),
    )

internal fun testSessionExecution(
    tenantId: String = TEST_TENANT,
    interceptorChain: CommandLifecycleInterceptorChain = EmptyInterceptorChain,
): SessionExecution =
    object : SessionExecution {
        override val tenantId: String = tenantId
        override val principalId: String = "principal-1"
        override val correlationId: String = "correlation-1"
        override val sessionContextManager: SessionContextManager get() = error("unused")
        override val sessionContext: SessionContext =
            object : SessionContext {
                override val sessionId: String = "session-1"
                override val context: UserContext =
                    object : UserContext {
                        override val id: String = "user-1"
                        override val tenant: TenantContextData =
                            object : TenantContextData {
                                override val tenantId: String = tenantId
                            }
                        override val principal: Any? = "principal-1"
                        override val secureDetails = null
                    }
            }
        override val log: SessionLogService = NoOpTestSessionLogService(sessionContext)
        override val interceptorChain: CommandLifecycleInterceptorChain = interceptorChain
        override val conf: ContextConfig = NoOpTestContextConfig
    }

private object NoOpTestContextConfig : ContextConfig {
    override val app: AppConfigService get() = error("unused")
    override val tenant: TenantConfigService get() = error("unused")
    override val principal: PrincipalConfigService get() = error("unused")

    override fun conf(level: ConfigLevel): ConfigService = error("unused")
}

private class NoOpTestSessionLogService(
    override val sessionContext: SessionContext,
) : SessionLogService {
    override val id: String = "key-binding-test-log"
    override val isEnabled: Boolean = false
    override val scope: IdkScope = IdkScope.SESSION
    override val logManager: SessionLogManager get() = throw NotImplementedError("unused")

    override suspend fun setConfig(config: LoggerConfig): LogService = this

    override fun executeAsync(message: LogMessage): IdkResult<Unit, IdkErrorType> = Ok(Unit)

    override fun toAsync(): AsyncLogService = throw NotImplementedError("unused")
}
