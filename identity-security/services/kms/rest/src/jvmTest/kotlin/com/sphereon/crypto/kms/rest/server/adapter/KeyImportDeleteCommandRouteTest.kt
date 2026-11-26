/*
 * (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.adapter

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.http.GenericHttpRequest
import com.sphereon.core.api.http.GenericHttpResponse
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterDispatcher
import com.sphereon.core.api.http.dispatch.DefaultHttpAdapterRouteSelector
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalog
import com.sphereon.core.api.http.dispatch.HttpAdapterCatalogDiagnostics
import com.sphereon.core.api.http.dispatch.HttpAdapterRouteSelection
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.core.api.session.CommandExecutionContext
import com.sphereon.core.api.session.CommandInvocationBoundary
import com.sphereon.core.api.session.CommandInvocationContext
import com.sphereon.core.api.session.CommandLifecycleInterceptor
import com.sphereon.core.api.session.CommandLifecycleInterceptorChain
import com.sphereon.core.api.session.InterceptorVerdict
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.ManagedKeyInfo
import com.sphereon.crypto.core.ManagedKeyInfoType
import com.sphereon.crypto.core.ManagedKeyReference
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.ManagedKeyPair
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.JwaCurve
import com.sphereon.crypto.core.jose.JwaKeyType
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.jose.JwkUse
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ProviderDeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ProviderImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.server.keysAdapterWithRouteCommands
import com.sphereon.crypto.kms.rest.server.providersAdapterWithRouteCommands
import com.sphereon.crypto.kms.rest.server.service.KmsRestService
import com.sphereon.crypto.kms.rest.server.service.ProvidersRestService
import com.sphereon.crypto.kms.rest.server.testSessionExecution
import com.sphereon.crypto.kms.rest.server.unusedInstance
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * The key import and delete routes, tenant-wide and provider-scoped, run as their own route commands.
 * A request that enters over HTTP therefore dispatches the route command; the key store commands it
 * reaches run one level below it. A guard that refuses those internal commands when a transport
 * dispatches them directly leaves the routes working.
 */
class KeyImportDeleteCommandRouteTest {
    @Test
    fun importAndDeleteRoutesSucceedWhileInternalKeyCommandsAreRefusedAtTheTransport() =
        runTest {
            val seen = mutableListOf<Pair<String, CommandInvocationContext>>()
            val execution = testSessionExecution(interceptorChain = chainOf(TransportRootGuard(seen)))
            val harness = Harness(execution, keyService(execution), providersService(execution))

            for (route in ROUTES) {
                val response = harness.dispatch(route)

                assertEquals(route.successStatus, response.statusCode, "${route.commandId}: ${response.body}")
            }

            assertEquals(
                listOf(
                    ImportKeyServiceCommand.COMMAND_ID to 0,
                    STORE_KEY to 1,
                    DeleteKeyServiceCommand.COMMAND_ID to 0,
                    DELETE_MANAGED_KEY to 1,
                    ProviderImportKeyServiceCommand.COMMAND_ID to 0,
                    STORE_KEY to 1,
                    ProviderDeleteKeyServiceCommand.COMMAND_ID to 0,
                    DELETE_KEY to 1,
                ),
                seen.map { (commandId, invocation) -> commandId to invocation.commandDepth },
            )
            assertTrue(seen.all { (_, invocation) -> invocation.boundary == CommandInvocationBoundary.EXTERNAL })
        }

    @Test
    fun anInternalKeyCommandDispatchedByTheTransportItselfIsRefused() =
        runTest {
            val execution = testSessionExecution(interceptorChain = chainOf(TransportRootGuard(mutableListOf())))

            for (commandId in INTERNAL_KEY_COMMANDS) {
                val result = withContext(CommandInvocationContext.externalBoundary()) { internalCommand(execution, commandId).execute(Unit) }

                assertTrue(result.isErr, commandId)
                assertEquals(ErrorCategory.FORBIDDEN, result.error.category, commandId)
            }
        }

    @Test
    fun aRefusedRouteCommandIsForbiddenAndNeverReportedAsAMissingKey() =
        runTest {
            var serviceCalls = 0
            val denyAll =
                object : CommandLifecycleInterceptor {
                    override val name: String = "test-deny-key-routes"

                    override suspend fun beforeExecute(
                        context: CommandExecutionContext,
                        args: Any,
                    ): InterceptorVerdict = InterceptorVerdict.Deny("test denial")
                }
            val execution = testSessionExecution(interceptorChain = chainOf(denyAll))
            val keys =
                object : KmsRestService by unusedInstance<KmsRestService>() {
                    override suspend fun storeKey(
                        keyInfo: ResolvedKeyInfoType<*>,
                        certChain: Array<String>?,
                    ): ManagedKeyInfoType<*> {
                        serviceCalls++
                        error("a refused import reached the key service")
                    }

                    override suspend fun deleteKey(
                        aliasOrKid: String,
                        providerId: String?,
                    ): Boolean {
                        serviceCalls++
                        error("a refused delete reached the key service")
                    }
                }
            val providers =
                object : ProvidersRestService by unusedInstance<ProvidersRestService>() {
                    override suspend fun providerImportKey(
                        providerId: String,
                        keyInfo: ResolvedKeyInfoType<*>,
                        certChain: Array<String>?,
                    ): ManagedKeyInfoType<*> {
                        serviceCalls++
                        error("a refused import reached the provider service")
                    }

                    override suspend fun providerDeleteKey(
                        providerId: String,
                        aliasOrKid: String,
                    ): Boolean {
                        serviceCalls++
                        error("a refused delete reached the provider service")
                    }
                }
            val harness = Harness(execution, keys, providers)

            for (route in ROUTES) {
                val response = harness.dispatch(route)

                assertEquals(403, response.statusCode, "${route.commandId}: ${response.body}")
                assertTrue(response.body?.contains("Key not found") != true, route.commandId)
            }
            assertEquals(0, serviceCalls)
        }

    @Test
    fun aDeleteThatRemovedNothingIsStillNotFound() =
        runTest {
            val execution = testSessionExecution()
            val keys =
                object : KmsRestService by unusedInstance<KmsRestService>() {
                    override suspend fun deleteKey(
                        aliasOrKid: String,
                        providerId: String?,
                    ): Boolean = false
                }
            val providers =
                object : ProvidersRestService by unusedInstance<ProvidersRestService>() {
                    override suspend fun providerDeleteKey(
                        providerId: String,
                        aliasOrKid: String,
                    ): Boolean = false
                }
            val harness = Harness(execution, keys, providers)

            for (route in ROUTES.filter { it.method == "DELETE" }) {
                assertEquals(404, harness.dispatch(route).statusCode, route.commandId)
            }
        }

    @Test
    fun commandDescriptorsMatchTheImportAndDeleteRoutes() {
        assertEquals("kms.keys.import", ImportKeyServiceCommand.COMMAND_ID)
        assertEquals("/keys/import", ImportKeyServiceCommand.ENDPOINT.pathPattern)
        assertEquals("kms.keys.delete", DeleteKeyServiceCommand.COMMAND_ID)
        assertEquals("/keys/{aliasOrKid}", DeleteKeyServiceCommand.ENDPOINT.pathPattern)
        assertEquals("kms.providers.import-key", ProviderImportKeyServiceCommand.COMMAND_ID)
        assertEquals("/providers/{providerId}/keys/import", ProviderImportKeyServiceCommand.ENDPOINT.pathPattern)
        assertEquals("kms.providers.delete-key", ProviderDeleteKeyServiceCommand.COMMAND_ID)
        assertEquals("/providers/{providerId}/keys/{aliasOrKid}", ProviderDeleteKeyServiceCommand.ENDPOINT.pathPattern)
    }

    /** Both adapters behind the route selector and dispatcher the HTTP ingress uses. */
    private class Harness(
        execution: SessionExecution,
        keys: KmsRestService,
        providers: ProvidersRestService,
    ) {
        private val keysAdapter = keysAdapterWithRouteCommands(keys, execution)
        private val providersAdapter = providersAdapterWithRouteCommands(providers, execution)
        private val adapterIds = setOf(keysAdapter.id, providersAdapter.id)
        private val selector =
            DefaultHttpAdapterRouteSelector(
                object : HttpAdapterCatalog {
                    override val descriptions = listOf(keysAdapter.describe(), providersAdapter.describe())
                    override val diagnostics = HttpAdapterCatalogDiagnostics(emptyList())

                    override fun describeAll() = descriptions

                    override fun descriptionById(id: String) = descriptions.singleOrNull { it.id == id }

                    override fun requireNoCollisions() = Unit
                },
            )
        private val dispatcher =
            DefaultHttpAdapterDispatcher(
                mapOf(keysAdapter.id to lazyOf(keysAdapter), providersAdapter.id to lazyOf(providersAdapter)),
                execution,
            )

        /** Selects the route as the ingress does and dispatches it inside a fresh external boundary. */
        suspend fun dispatch(route: Route): GenericHttpResponse {
            val selected = selector.select(route.method, route.path, adapterIds)
            val match = assertIs<HttpAdapterRouteSelection.Selected>(selected).match
            assertEquals(route.adapterId, match.adapterId)
            assertEquals(route.commandId, match.handlerCommandId)
            val request = GenericHttpRequest.withTextBody(method = route.method, path = route.path, body = route.body)
            return withContext(CommandInvocationContext.externalBoundary()) { dispatcher.dispatch(request, match) }
        }
    }

    private data class Route(
        val adapterId: String,
        val method: String,
        val path: String,
        val body: String?,
        val commandId: String,
        val successStatus: Int,
    )

    /**
     * Records every command and applies the rule a deployment's command guard applies to commands that
     * are internal to the service: such a command is refused when it is the command the transport
     * dispatched, and runs when another command calls it.
     */
    private class TransportRootGuard(
        private val seen: MutableList<Pair<String, CommandInvocationContext>>,
    ) : CommandLifecycleInterceptor {
        override val name: String = "test-transport-root-guard"

        override suspend fun beforeExecute(
            context: CommandExecutionContext,
            args: Any,
        ): InterceptorVerdict {
            val invocation = currentCoroutineContext()[CommandInvocationContext] ?: error("command ran outside an invocation context")
            seen += context.commandId to invocation
            val transportRoot = invocation.boundary == CommandInvocationBoundary.EXTERNAL && invocation.isRootCommand
            return if (transportRoot && context.commandId in INTERNAL_KEY_COMMANDS) {
                InterceptorVerdict.Deny("command '${context.commandId}' is internal to this service")
            } else {
                InterceptorVerdict.Continue
            }
        }
    }

    private fun chainOf(interceptor: CommandLifecycleInterceptor): CommandLifecycleInterceptorChain =
        object : CommandLifecycleInterceptorChain {
            override val interceptors: List<CommandLifecycleInterceptor> = listOf(interceptor)
        }

    /** A key service whose store and delete run the internal key command a real key manager runs. */
    private fun keyService(execution: SessionExecution): KmsRestService =
        object : KmsRestService by unusedInstance<KmsRestService>() {
            override suspend fun storeKey(
                keyInfo: ResolvedKeyInfoType<*>,
                certChain: Array<String>?,
            ): ManagedKeyInfoType<*> {
                internalCommand(execution, STORE_KEY).execute(Unit).requireOk(STORE_KEY)
                return storedKey()
            }

            override suspend fun deleteKey(
                aliasOrKid: String,
                providerId: String?,
            ): Boolean {
                internalCommand(execution, DELETE_MANAGED_KEY).execute(Unit).requireOk(DELETE_MANAGED_KEY)
                return true
            }

            override suspend fun getKey(
                aliasOrKid: String,
                providerId: String?,
            ): ManagedKeyInfoType<*> = error("getKey must not be called")

            override suspend fun listKeys(providerId: String?): Array<ManagedKeyReference> = error("listKeys must not be called")

            override suspend fun generateKey(
                alias: String?,
                use: JwkUse?,
                keyOperations: Array<KeyOperations>?,
                alg: SignatureAlgorithm?,
                providerId: String?,
            ): ManagedKeyPair = error("generateKey must not be called")
        }

    private fun providersService(execution: SessionExecution): ProvidersRestService =
        object : ProvidersRestService by unusedInstance<ProvidersRestService>() {
            override suspend fun providerImportKey(
                providerId: String,
                keyInfo: ResolvedKeyInfoType<*>,
                certChain: Array<String>?,
            ): ManagedKeyInfoType<*> {
                assertEquals(PROVIDER_ID, providerId)
                internalCommand(execution, STORE_KEY).execute(Unit).requireOk(STORE_KEY)
                return storedKey()
            }

            override suspend fun providerDeleteKey(
                providerId: String,
                aliasOrKid: String,
            ): Boolean {
                assertEquals(PROVIDER_ID, providerId)
                assertEquals(KEY_ALIAS, aliasOrKid)
                internalCommand(execution, DELETE_KEY).execute(Unit).requireOk(DELETE_KEY)
                return true
            }
        }

    private fun IdkResult<Unit, IdkError>.requireOk(commandId: String) {
        check(isOk) { "internal command '$commandId' was refused below the route command: ${error.message.defaultMessage}" }
    }

    private fun storedKey(): ManagedKeyInfoType<*> =
        ManagedKeyInfo.fromKeyInfo(
            KeyInfo(
                key = Jwk(kty = JwaKeyType.EC, kid = KEY_ALIAS, crv = JwaCurve.P_256, x = PUBLIC_X, y = PUBLIC_Y),
                alias = KEY_ALIAS,
                providerId = PROVIDER_ID,
            ),
        )

    private companion object {
        const val PROVIDER_ID = "resource-1"
        const val KEY_ALIAS = "key-1"
        const val PUBLIC_X = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
        const val PUBLIC_Y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"

        /** Published RFC 7515 example key material, not a real key. */
        const val PRIVATE_D = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"

        const val STORE_KEY = "kms.key.store"
        const val DELETE_KEY = "kms.key.delete"
        const val DELETE_MANAGED_KEY = "kms.key.delete-managed"
        val INTERNAL_KEY_COMMANDS = setOf(STORE_KEY, DELETE_KEY, DELETE_MANAGED_KEY)

        const val IMPORT_BODY =
            """{"keyInfo":{"key":{"kty":"EC","crv":"P-256","x":"$PUBLIC_X","y":"$PUBLIC_Y","d":"$PRIVATE_D"},"alias":"$KEY_ALIAS","providerId":"$PROVIDER_ID"}}"""

        val ROUTES =
            listOf(
                Route(KeysHttpAdapter.ID, "POST", "/keys/import", IMPORT_BODY, ImportKeyServiceCommand.COMMAND_ID, 201),
                Route(KeysHttpAdapter.ID, "DELETE", "/keys/$KEY_ALIAS", null, DeleteKeyServiceCommand.COMMAND_ID, 204),
                Route(
                    ProvidersHttpAdapter.ID,
                    "POST",
                    "/providers/$PROVIDER_ID/keys/import",
                    IMPORT_BODY,
                    ProviderImportKeyServiceCommand.COMMAND_ID,
                    201,
                ),
                Route(
                    ProvidersHttpAdapter.ID,
                    "DELETE",
                    "/providers/$PROVIDER_ID/keys/$KEY_ALIAS",
                    null,
                    ProviderDeleteKeyServiceCommand.COMMAND_ID,
                    204,
                ),
            )

        /** Stands in for a key command the key manager or a provider runs inside the service. */
        fun internalCommand(
            execution: SessionExecution,
            commandId: String,
        ) = object : TypedServiceCommandAdapter<Unit, Unit, IdkError>(
            commandId = commandId,
            execution = execution,
            inputTypeToken = typeToken<Unit>(),
            outputTypeToken = typeToken<Unit>(),
        ) {
            override suspend fun doExecute(
                args: Unit,
                applyDuring: (Unit) -> Unit,
            ): IdkResult<Unit, IdkError> = Ok(Unit)
        }
    }
}
