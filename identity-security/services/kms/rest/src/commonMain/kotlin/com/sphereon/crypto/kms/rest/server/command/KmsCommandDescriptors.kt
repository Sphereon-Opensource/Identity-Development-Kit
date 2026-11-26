package com.sphereon.crypto.kms.rest.server.command

import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.crypto.core.kms.command.DeleteKeyCertificateChainCommand
import com.sphereon.crypto.core.kms.command.StoreKeyCertificateChainCommand
import com.sphereon.crypto.kms.rest.api.command.BindKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.DeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.UnbindKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.GenerateKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.GetKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.IssueCertificateFromCsrServiceCommand
import com.sphereon.crypto.kms.rest.api.command.IssueCertificateServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ListKeysServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ProviderDeleteKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ProviderImportKeyServiceCommand
import com.sphereon.crypto.kms.rest.api.command.RegisterKeyReferenceServiceCommand
import com.sphereon.crypto.kms.rest.api.command.RegisterCertificateReferenceServiceCommand
import com.sphereon.crypto.kms.rest.api.command.GetCertificateReferenceServiceCommand
import com.sphereon.crypto.kms.rest.api.command.ListCertificateReferencesServiceCommand
import com.sphereon.crypto.kms.rest.api.command.RevokeCertificateServiceCommand
import com.sphereon.crypto.kms.rest.api.command.GetCertificateRevocationListServiceCommand
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.IntoMap
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.StringKey

@ContributesTo(SessionScope::class)
interface KmsCommandDescriptors {
    @Provides @IntoMap
    @StringKey(StoreKeyCertificateChainCommand.COMMAND_ID)
    fun storeKeyCertificateChain(impl: StoreKeyCertificateChainCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(DeleteKeyCertificateChainCommand.COMMAND_ID)
    fun deleteKeyCertificateChain(impl: DeleteKeyCertificateChainCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(GetKeyServiceCommand.COMMAND_ID)
    fun getKeyService(impl: GetKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(ListKeysServiceCommand.COMMAND_ID)
    fun listKeysService(impl: ListKeysServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(ImportKeyServiceCommand.COMMAND_ID)
    fun importKeyService(impl: ImportKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(GenerateKeyServiceCommand.COMMAND_ID)
    fun generateKeyService(impl: GenerateKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(DeleteKeyServiceCommand.COMMAND_ID)
    fun deleteKeyService(impl: DeleteKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(ProviderImportKeyServiceCommand.COMMAND_ID)
    fun providerImportKeyService(impl: ProviderImportKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(ProviderDeleteKeyServiceCommand.COMMAND_ID)
    fun providerDeleteKeyService(impl: ProviderDeleteKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(IssueCertificateServiceCommand.COMMAND_ID)
    fun issueCertificateService(impl: IssueCertificateServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(IssueCertificateFromCsrServiceCommand.COMMAND_ID)
    fun issueCertificateFromCsrService(impl: IssueCertificateFromCsrServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(RegisterKeyReferenceServiceCommand.COMMAND_ID)
    fun registerKeyReferenceService(impl: RegisterKeyReferenceServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(BindKeyServiceCommand.COMMAND_ID)
    fun bindKeyService(impl: BindKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(UnbindKeyServiceCommand.COMMAND_ID)
    fun unbindKeyService(impl: UnbindKeyServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(RegisterCertificateReferenceServiceCommand.COMMAND_ID)
    fun registerCertificateReferenceService(impl: RegisterCertificateReferenceServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(ListCertificateReferencesServiceCommand.COMMAND_ID)
    fun listCertificateReferencesService(impl: ListCertificateReferencesServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(GetCertificateReferenceServiceCommand.COMMAND_ID)
    fun getCertificateReferenceService(impl: GetCertificateReferenceServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(RevokeCertificateServiceCommand.COMMAND_ID)
    fun revokeCertificateService(impl: RevokeCertificateServiceCommandImpl): ServiceCommand<*, *, *> = impl

    @Provides @IntoMap
    @StringKey(GetCertificateRevocationListServiceCommand.COMMAND_ID)
    fun getCertificateRevocationListService(impl: GetCertificateRevocationListServiceCommandImpl): ServiceCommand<*, *, *> = impl
}
