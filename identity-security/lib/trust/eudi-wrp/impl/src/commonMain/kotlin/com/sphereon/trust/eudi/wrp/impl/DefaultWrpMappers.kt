/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0
 */

package com.sphereon.trust.eudi.wrp.impl

import com.sphereon.di.session.SessionScope
import com.sphereon.trust.eudi.wrp.WrpClaim
import com.sphereon.trust.eudi.wrp.WrpCredential
import com.sphereon.trust.eudi.wrp.WrpCredentialMeta
import com.sphereon.trust.eudi.wrp.WrpLocalizedValue
import com.sphereon.trust.eudi.wrp.WrpMappers
import com.sphereon.trust.eudi.wrp.WrpRegisteredCredential
import com.sphereon.trust.eudi.wrp.WrpRegistrationCertificate
import com.sphereon.trust.eudi.wrp.WrpUris
import com.sphereon.trust.eudi.wrp.registry.Claim
import com.sphereon.trust.eudi.wrp.registry.Credential
import com.sphereon.trust.eudi.wrp.registry.IntendedUse
import com.sphereon.trust.eudi.wrp.registry.MetaType
import com.sphereon.trust.eudi.wrp.registry.MultiLangString
import com.sphereon.trust.eudi.wrp.registry.Policy
import com.sphereon.trust.eudi.wrp.registry.ProvidedAttestation
import com.sphereon.trust.eudi.wrp.registry.WalletRelyingPartyService
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding

/** WRPRC (TS 119 475) and TS5 registrar model mapping. */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<WrpMappers>())
class DefaultWrpMappers : WrpMappers {
    override fun toIntendedUse(certificate: WrpRegistrationCertificate): IntendedUse =
        IntendedUse(
            purpose = certificate.purpose?.map { MultiLangString(lang = it.lang, content = it.value) },
            privacyPolicy = certificate.privacyPolicy?.let { listOf(Policy(policyURI = it)) },
            intendedUseIdentifier = certificate.intendedUseId,
            credentials = certificate.credentials?.map(::toTs5Credential),
        )

    override fun applyIntendedUse(
        base: WrpRegistrationCertificate,
        intendedUse: IntendedUse,
    ): WrpRegistrationCertificate =
        base.copy(
            credentials = intendedUse.credentials?.mapNotNull(::toWrpCredential) ?: base.credentials,
            purpose =
                intendedUse.purpose
                    ?.mapNotNull { m -> if (m.lang != null && m.content != null) WrpLocalizedValue(m.lang!!, m.content!!) else null }
                    ?: base.purpose,
            intendedUseId = intendedUse.intendedUseIdentifier ?: base.intendedUseId,
            privacyPolicy = intendedUse.privacyPolicy?.firstNotNullOfOrNull { it.policyURI } ?: base.privacyPolicy,
        )

    override fun toService(certificate: WrpRegistrationCertificate): WalletRelyingPartyService {
        val entitlements = certificate.entitlements.orEmpty()
        val hasIntendedUse = certificate.credentials != null || certificate.purpose != null || certificate.intendedUseId != null
        return WalletRelyingPartyService(
            serviceTradeName = certificate.serviceName ?: certificate.name,
            serviceIdentifier = certificate.serviceId,
            supportURI = certificate.supportUri,
            srvDescription = certificate.srvDescription?.map { MultiLangString(lang = it.lang, content = it.value) },
            intendedUses = if (hasIntendedUse) listOf(toIntendedUse(certificate)) else null,
            entitlements = entitlements.filterNot { it.startsWith(WrpUris.SUB_ENTITLEMENT_PREFIX) }.ifEmpty { null },
            subEntitlements = entitlements.filter { it.startsWith(WrpUris.SUB_ENTITLEMENT_PREFIX) }.ifEmpty { null },
            providesAttestations =
                certificate.providesAttestations?.map { credential ->
                    ProvidedAttestation(
                        format = credential.format,
                        type = credential.meta?.doctypeValue ?: credential.meta?.vctValues?.firstOrNull() ?: credential.meta?.schemaUri,
                    )
                },
            isIntermediary = false,
        )
    }

    override fun registeredCredentials(intendedUse: IntendedUse): List<WrpRegisteredCredential> =
        intendedUse.credentials.orEmpty().filter { it.format != null }.map { credential ->
            WrpRegisteredCredential(
                format = credential.format!!,
                vctValues = credential.meta?.vctValues.orEmpty(),
                doctype = credential.meta?.doctypeValue,
                claimPaths = credential.claims.orEmpty().map { it.path },
            )
        }

    private fun toTs5Credential(credential: WrpCredential): Credential =
        Credential(
            format = credential.format,
            meta = credential.meta?.let { MetaType(vctValues = it.vctValues, doctypeValue = it.doctypeValue) },
            claims = credential.claim?.map { Claim(path = it.path) },
        )

    private fun toWrpCredential(credential: Credential): WrpCredential? =
        WrpCredential(
            format = credential.format ?: return null,
            meta = credential.meta?.let { WrpCredentialMeta(vctValues = it.vctValues, doctypeValue = it.doctypeValue) },
            claim = credential.claims?.map { WrpClaim(path = it.path) },
        )
}
