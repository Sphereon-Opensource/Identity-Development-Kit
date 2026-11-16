/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.wallet.wscd.crypto

import com.sphereon.core.api.context.SessionExecution
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.x509.X509VerifyService
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.etsi.signature.jades.JAdESValidationOptions
import com.sphereon.trust.etsi.signature.jades.JAdESValidator
import com.sphereon.trust.etsi.signature.jades.JAdESValidatorImpl
import com.sphereon.wallet.credential.CredentialSealSignatureCheck
import com.sphereon.wallet.credential.CredentialSealVerifier
import com.sphereon.wallet.wscd.software.KmsProviderBootstrap
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding

/**
 * Checks JAdES seals over sealed credential files with the session's key manager, once the
 * session's software KMS provider is registered. The check itself is [KmsCredentialSealVerifier].
 */
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CredentialSealVerifier>())
class SoftwareWscdCredentialSealVerifier(
    keyManagerService: KeyManagerService,
    x509VerifyService: X509VerifyService,
    execution: SessionExecution,
    private val providerRegistrar: KmsProviderBootstrap,
) : CredentialSealVerifier {
    private val delegate = KmsCredentialSealVerifier(keyManagerService, x509VerifyService, execution)

    override suspend fun verifyJadesSeal(sealedFile: ByteArray): CredentialSealSignatureCheck {
        providerRegistrar.ensureRegistered()
        return delegate.verifyJadesSeal(sealedFile)
    }
}

/**
 * Checks JAdES seals over sealed credential files with a key manager whose providers its host has
 * already set up (a wallet host that manages wallets for its users, for example).
 *
 * The validator is built here rather than taken from the host graph, so a host never has to carry
 * the ETSI trust module's other bindings (trust-list resolution and trust-list commands). The seal
 * signature is verified with the `x5c` signing certificate; the certificate chain is not validated
 * here, because chain trust is decided through the wallet's trust domains.
 */
class KmsCredentialSealVerifier(
    keyManagerService: KeyManagerService,
    x509VerifyService: X509VerifyService,
    execution: SessionExecution,
) : CredentialSealVerifier {
    private val jadesValidator: JAdESValidator =
        JAdESValidatorImpl(
            keyManagerService = keyManagerService,
            x509VerifyService = x509VerifyService,
            execution = execution,
        )

    override suspend fun verifyJadesSeal(sealedFile: ByteArray): CredentialSealSignatureCheck {
        val result =
            jadesValidator.validate(
                jwsData = sealedFile,
                options = JAdESValidationOptions(validateSigningCertificate = true, validateCertificateChain = false),
            )
        return CredentialSealSignatureCheck(
            signatureValid = result.signatureValid,
            valid = result.valid,
            errors = result.errors,
            signingTime = result.signingTime,
        )
    }
}
