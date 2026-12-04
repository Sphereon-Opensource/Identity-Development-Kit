/*
 * © 2026 Sphereon International B.V.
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

package com.sphereon.crypto.kms.rest.server.adapter.describe

import com.sphereon.core.api.http.describe.HttpAdapterDescription
import com.sphereon.core.api.http.describe.HttpAdapterDescriptorProvider
import com.sphereon.core.api.http.describe.HttpAdapterMount
import com.sphereon.core.api.http.describe.HttpEndpointDescriptor
import com.sphereon.core.api.http.describe.HttpMethod
import com.sphereon.core.api.http.describe.MediaType
import com.sphereon.crypto.core.kms.command.CreateCompositeSignatureCommand
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyCommand
import com.sphereon.crypto.core.kms.command.GenerateKemKeyCommand
import com.sphereon.crypto.core.kms.command.HpkeOpenCommand
import com.sphereon.crypto.core.kms.command.HpkeSealCommand
import com.sphereon.crypto.core.kms.command.KemDecapsulateCommand
import com.sphereon.crypto.core.kms.command.KemEncapsulateCommand
import com.sphereon.crypto.core.kms.command.VerifyCompositeSignatureCommand
import com.sphereon.crypto.kms.rest.api.command.IssueCertificateFromCsrServiceCommand
import com.sphereon.crypto.kms.rest.api.command.IssueCertificateServiceCommand
import com.sphereon.crypto.kms.rest.server.adapter.CapabilitiesHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.CertificatesHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.EncryptionHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.InventoryHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.KeysHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.ProvidersHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.ResolversHttpAdapter
import com.sphereon.crypto.kms.rest.server.adapter.SignaturesHttpAdapter
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * AppScope descriptor provider for KeysHttpAdapter.
 *
 * This provides metadata-only information about the adapter's endpoints,
 * allowing the HttpAdapterCatalog to be built at startup without instantiating
 * SessionScope adapters.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class KeysHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = KeysHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount =
                HttpAdapterMount(
                    serverPrefix = "",
                    adapterBasePath = "/keys",
                ),
            endpoints =
                listOf(
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/keys/{aliasOrKid}",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "getKey",
                        commandId = "kms.keys.get",
                        handlerCommandId = "kms.keys.get",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/keys/",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "listKeys",
                        commandId = "kms.keys.list",
                        handlerCommandId = "kms.keys.list",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/keys/",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "generateKey",
                        commandId = "kms.keys.generate",
                        handlerCommandId = "kms.keys.generate",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/keys/import",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "importKey",
                        commandId = "kms.keys.import",
                        handlerCommandId = "kms.keys.import",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/keys/register",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "registerKeyReference",
                        commandId = "kms.keys.register",
                        handlerCommandId = "kms.keys.register",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.DELETE,
                        pathPattern = "/keys/{aliasOrKid}",
                        operationId = "deleteKey",
                        commandId = "kms.keys.delete",
                        handlerCommandId = "kms.keys.delete",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/keys/{aliasOrKid}/bindings",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "bindKey",
                        commandId = "kms.keys.bind",
                        handlerCommandId = "kms.keys.bind",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.DELETE,
                        pathPattern = "/keys/{aliasOrKid}/bindings",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "unbindKey",
                        commandId = "kms.keys.unbind",
                        handlerCommandId = "kms.keys.unbind",
                    ),
                ),
        )
}

/**
 * AppScope descriptor provider for ProvidersHttpAdapter.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class ProvidersHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = ProvidersHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount =
                HttpAdapterMount(
                    serverPrefix = "",
                    adapterBasePath = "/providers",
                ),
            endpoints =
                listOf(
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/providers/",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "listKeyProviders",
                        commandId = "kms.providers.list",
                        handlerCommandId = "kms.providers.list",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/providers/{providerId}",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "getKeyProvider",
                        commandId = "kms.providers.get",
                        handlerCommandId = "kms.providers.get",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/providers/{providerId}/keys",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "providerListKeys",
                        commandId = "kms.providers.list-keys",
                        handlerCommandId = "kms.providers.list-keys",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/providers/{providerId}/keys/{aliasOrKid}",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "providerGetKey",
                        commandId = "kms.providers.get-key",
                        handlerCommandId = "kms.providers.get-key",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/providers/{providerId}/keys",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "providerGenerateKey",
                        commandId = "kms.providers.generate-key",
                        handlerCommandId = "kms.providers.generate-key",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/providers/{providerId}/keys/import",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "providerImportKey",
                        commandId = "kms.providers.import-key",
                        handlerCommandId = "kms.providers.import-key",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.DELETE,
                        pathPattern = "/providers/{providerId}/keys/{aliasOrKid}",
                        operationId = "providerDeleteKey",
                        commandId = "kms.providers.delete-key",
                        handlerCommandId = "kms.providers.delete-key",
                    ),
                ),
        )
}

/**
 * AppScope descriptor provider for CapabilitiesHttpAdapter.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class CapabilitiesHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = CapabilitiesHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount = HttpAdapterMount(serverPrefix = "", adapterBasePath = ""),
            endpoints =
                listOf(
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/capabilities",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "listCapabilities",
                        commandId = "kms.capabilities.list",
                        handlerCommandId = "kms.capabilities.list",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/providers/{providerId}/capabilities",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "getProviderCapabilities",
                        commandId = "kms.capabilities.get",
                        handlerCommandId = "kms.capabilities.get",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/providers/query",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "queryProviders",
                        commandId = "kms.providers.query",
                        handlerCommandId = "kms.providers.query",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/providers/query/best",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "queryBestProvider",
                        commandId = "kms.provider.query",
                        handlerCommandId = "kms.provider.query",
                    ),
                ),
        )
}

/**
 * AppScope descriptor provider for EncryptionHttpAdapter.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class EncryptionHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = EncryptionHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount = HttpAdapterMount(serverPrefix = "", adapterBasePath = "/encryption"),
            endpoints =
                listOf(
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/encrypt",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "encrypt",
                        commandId = "kms.encryption.encrypt",
                        handlerCommandId = "kms.encryption.encrypt",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/decrypt",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "decrypt",
                        commandId = "kms.encryption.decrypt",
                        handlerCommandId = "kms.encryption.decrypt",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/wrap",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "wrapKey",
                        commandId = "kms.encryption.wrap",
                        handlerCommandId = "kms.encryption.wrap",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/unwrap",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "unwrapKey",
                        commandId = "kms.encryption.unwrap",
                        handlerCommandId = "kms.encryption.unwrap",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/key-agreement",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "performKeyAgreement",
                        commandId = "kms.encryption.agree",
                        handlerCommandId = "kms.encryption.agree",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/kem/generate",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "generateKemKey",
                        commandId = GenerateKemKeyCommand.COMMAND_ID,
                        handlerCommandId = GenerateKemKeyCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/kem/encapsulate",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "kemEncapsulate",
                        commandId = KemEncapsulateCommand.COMMAND_ID,
                        handlerCommandId = KemEncapsulateCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/kem/decapsulate",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "kemDecapsulate",
                        commandId = KemDecapsulateCommand.COMMAND_ID,
                        handlerCommandId = KemDecapsulateCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/hpke/seal",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "hpkeSeal",
                        commandId = HpkeSealCommand.COMMAND_ID,
                        handlerCommandId = HpkeSealCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/encryption/hpke/open",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "hpkeOpen",
                        commandId = HpkeOpenCommand.COMMAND_ID,
                        handlerCommandId = HpkeOpenCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                ),
        )
}

/**
 * AppScope descriptor provider for CertificatesHttpAdapter.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class CertificatesHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = CertificatesHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount = HttpAdapterMount(serverPrefix = "", adapterBasePath = ""),
            endpoints =
                listOf(
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/certificates/csr",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "generateCertificateSigningRequest",
                        commandId = "kms.certificates.csr",
                        handlerCommandId = "kms.certificates.csr",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/certificates/issue",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "issueCertificate",
                        commandId = IssueCertificateServiceCommand.COMMAND_ID,
                        handlerCommandId = IssueCertificateServiceCommand.COMMAND_ID,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/certificates/issue-from-csr",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "issueCertificateFromCsr",
                        commandId = IssueCertificateFromCsrServiceCommand.COMMAND_ID,
                        handlerCommandId = IssueCertificateFromCsrServiceCommand.COMMAND_ID,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/certificates/register",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "registerCertificateReference",
                        commandId = "kms.certificates.register",
                        handlerCommandId = "kms.certificates.register",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/certificate-references",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "listCertificateReferences",
                        commandId = "kms.certificate-references.list",
                        handlerCommandId = "kms.certificate-references.list",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/certificate-references/{id}",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "getCertificateReference",
                        commandId = "kms.certificate-references.get",
                        handlerCommandId = "kms.certificate-references.get",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/certificates",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "listTrustedCertificateAliases",
                        commandId = "kms.certificates.list",
                        handlerCommandId = "kms.certificates.list",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/certificates/{alias}",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "getTrustedCertificate",
                        commandId = "kms.certificates.get",
                        handlerCommandId = "kms.certificates.get",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/certificates/{alias}",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "storeTrustedCertificate",
                        commandId = "kms.certificates.store",
                        handlerCommandId = "kms.certificates.store",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.DELETE,
                        pathPattern = "/certificates/{alias}",
                        operationId = "deleteTrustedCertificate",
                        commandId = "kms.certificates.delete",
                        handlerCommandId = "kms.certificates.delete",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/certificate-chains",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "listCertificateChainAliases",
                        commandId = "kms.certificate-chains.list",
                        handlerCommandId = "kms.certificate-chains.list",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/certificate-chains/{alias}",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "getCertificateChain",
                        commandId = "kms.certificate-chains.get",
                        handlerCommandId = "kms.certificate-chains.get",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/certificate-chains/{alias}",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "storeCertificateChain",
                        commandId = "kms.certificate-chains.store",
                        handlerCommandId = "kms.certificate-chains.store",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.DELETE,
                        pathPattern = "/certificate-chains/{alias}",
                        operationId = "deleteCertificateChain",
                        commandId = "kms.certificate-chains.delete",
                        handlerCommandId = "kms.certificate-chains.delete",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/certificate-authorities/{caAlias}/revocations",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "revokeCertificate",
                        commandId = "kms.certificate-authorities.revoke",
                        handlerCommandId = "kms.certificate-authorities.revoke",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/certificate-authorities/{caAlias}/crl",
                        produces = setOf(MediaType.Custom("application/pkix-crl")),
                        operationId = "getCertificateRevocationList",
                        commandId = "kms.certificate-authorities.crl",
                        handlerCommandId = "kms.certificate-authorities.crl",
                    ),
                ),
        )
}

/**
 * AppScope descriptor provider for ResolversHttpAdapter.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class ResolversHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = ResolversHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount =
                HttpAdapterMount(
                    serverPrefix = "",
                    adapterBasePath = "/resolvers",
                ),
            endpoints =
                listOf(
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/resolvers/",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "listResolvers",
                        commandId = "kms.resolvers.list",
                        handlerCommandId = "kms.resolvers.list",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.GET,
                        pathPattern = "/resolvers/{resolverId}",
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "getResolver",
                        commandId = "kms.resolvers.get",
                        handlerCommandId = "kms.resolvers.get",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/resolvers/{resolverId}/resolve",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "resolvePublicKey",
                        commandId = "kms.resolvers.resolve",
                        handlerCommandId = "kms.resolvers.resolve",
                    ),
                ),
        )
}

/**
 * AppScope descriptor provider for SignaturesHttpAdapter.
 */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class SignaturesHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = SignaturesHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount =
                HttpAdapterMount(
                    serverPrefix = "",
                    adapterBasePath = "/signatures",
                ),
            endpoints =
                listOf(
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/signatures/raw/create",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "createRawSignature",
                        commandId = "kms.signatures.create-raw",
                        handlerCommandId = "kms.signatures.create-raw",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/signatures/raw/verify",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "verifyRawSignature",
                        commandId = "kms.signatures.verify-raw",
                        handlerCommandId = "kms.signatures.verify-raw",
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/signatures/composite/generate",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "generateCompositeKeyPair",
                        commandId = GenerateCompositeKeyCommand.COMMAND_ID,
                        handlerCommandId = GenerateCompositeKeyCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/signatures/composite/sign",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "createCompositeSignature",
                        commandId = CreateCompositeSignatureCommand.COMMAND_ID,
                        handlerCommandId = CreateCompositeSignatureCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                    HttpEndpointDescriptor(
                        method = HttpMethod.POST,
                        pathPattern = "/signatures/composite/verify",
                        consumes = setOf(MediaType.ApplicationJson),
                        produces = setOf(MediaType.ApplicationJson),
                        operationId = "verifyCompositeSignature",
                        commandId = VerifyCompositeSignatureCommand.COMMAND_ID,
                        handlerCommandId = VerifyCompositeSignatureCommand.COMMAND_ID,
                        maxRequestBodyBytes = 1_048_576,
                    ),
                ),
        )
}

/** AppScope descriptor provider for [InventoryHttpAdapter]. */
@Inject
@SingleIn(AppScope::class)
@ContributesIntoSet(AppScope::class, binding = binding<HttpAdapterDescriptorProvider>())
class InventoryHttpAdapterDescriptorProvider : HttpAdapterDescriptorProvider {
    override val id: String = InventoryHttpAdapter.ID

    override fun describe(): HttpAdapterDescription =
        HttpAdapterDescription(
            id = id,
            mount =
                HttpAdapterMount(
                    serverPrefix = "",
                    adapterBasePath = "",
                ),
            endpoints =
                listOf(
                    com.sphereon.crypto.core.agility.GetCryptoInventoryCommand.ENDPOINT,
                ),
        )
}
