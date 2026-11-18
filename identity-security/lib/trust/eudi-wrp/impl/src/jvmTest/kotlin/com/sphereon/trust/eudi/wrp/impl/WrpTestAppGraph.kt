/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.core.defaults.app.DefaultRootScopeProvider
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.di.app.AbstractAppGraph
import com.sphereon.di.app.AppGraph
import com.sphereon.di.app.RootScopeProvider
import com.sphereon.di.context.PrincipalType
import com.sphereon.di.session.SessionInstance
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.DependencyGraph
import dev.zacsweers.metro.Named
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.createGraphFactory

@DependencyGraph(AppScope::class)
abstract class JvmWrpTestAppGraph : AbstractAppGraph() {
    @DependencyGraph.Factory
    fun interface Factory {
        fun create(
            @Provides application: Any,
            @Provides @Named("appId") appId: String,
            @Provides @Named("profile") profile: String,
            @Provides @Named("version") version: String,
            @Provides rootScopeProvider: RootScopeProvider,
        ): JvmWrpTestAppGraph
    }
}

/** The real application and session graphs with a software KMS registered as default provider. */
class WrpTestContext(
    testInstance: Any,
    sessionId: String = "wrp-test",
) {
    val app: AppGraph =
        createGraphFactory<JvmWrpTestAppGraph.Factory>()
            .create(
                application = testInstance,
                appId = testInstance.javaClass.name,
                profile = "console-log-profile",
                version = "test",
                rootScopeProvider = DefaultRootScopeProvider(),
            ).also { it.initRootScopeProvider() }
    val session: SessionInstance =
        app.userContextManager.getAnonymous().sessionContextManager.createOrGetFromId(sessionId, principalType = PrincipalType.USER)

    val wrp: WrpCertificateGraph get() = session.graph as WrpCertificateGraph

    val kms: KeyManagerService get() = session.graph.asKeyManagerServiceGraph().keyManagerService

    suspend fun registerSoftwareKms() {
        val provider =
            (app as SoftwareKmsProviderFactoryImpl.Graph).softwareKmsProvider.create(
                SoftwareKmsProviderConfig(id = "wrp-test-kms"),
                session.asCoreApiServiceGraph().serviceExecution,
            )
        kms.registerProvider(provider, makeDefaultKms = true)
    }

    fun destroy() {
        try {
            app.userContextManager.destroyAll()
        } finally {
            app.destroy()
        }
    }
}
