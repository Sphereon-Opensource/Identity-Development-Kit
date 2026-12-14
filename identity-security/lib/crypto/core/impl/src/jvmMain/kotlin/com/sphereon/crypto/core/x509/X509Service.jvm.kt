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
 *
 */

package com.sphereon.crypto.core.x509

import com.sphereon.crypto.core.CryptoConst
import com.sphereon.crypto.core.DefaultCallbacks
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.ForScope
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.IntoSet
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import software.amazon.app.platform.scope.Scope
import software.amazon.app.platform.scope.Scoped
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.Security
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXCertPathValidatorResult
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.ZoneId
import java.time.ZonedDateTime
import java.util.Date
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import dev.zacsweers.metro.ExposeImplBinding
import org.bouncycastle.jce.provider.BouncyCastleProvider

private fun ensureBouncyCastleProvider(): String {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
        Security.addProvider(BouncyCastleProvider())
    }
    return BouncyCastleProvider.PROVIDER_NAME
}

fun X509CoroutinesCallback.register() = DefaultCallbacks.setX509Default(X509VerifyServiceJvmAdapter())

fun registerCoseCryptoCoroutinesCallbackAsDefault(callback: X509CoroutinesCallback) = callback.register()

/**
 * Marker interface extending X509CoroutinesCallback for injection purposes.
 * This avoids generic type issues with kotlin-inject.
 */
interface X509CoroutinesCallbackJvm : X509CoroutinesCallback

/**
 * Automatic registration for JVM X509 callback.
 *
 * This class is automatically discovered and initialized when the SessionScope is created,
 * ensuring that the X509 callback is available even when using legacy DefaultCallbacks directly.
 */
@Inject
@SingleIn(com.sphereon.di.session.SessionScope::class)
@ContributesBinding(com.sphereon.di.session.SessionScope::class, binding = binding<X509CoroutinesCallbackJvm>())
@ContributesBinding(com.sphereon.di.session.SessionScope::class, binding = binding<X509CoroutinesCallback>())
@Suppress("TooGenericExceptionCaught")
@ExposeImplBinding
class X509VerifyServiceJvmAdapter :
    X509CoroutinesCallbackJvm,
    Scoped {
    override fun onEnterScope(scope: Scope) {
        DefaultCallbacks.setX509Default(this)
    }

    override fun verifyCertificateChainUsingPlatformCallback(verifyContext: X509ValidationContext): X509VerificationResultType {
        // Note: The disabled check is already handled in validateToContext(), but we keep it here
        // as a safeguard for direct callback invocation
        if (!verifyContext.request.enabled) {
            return verifyContext.disabledResult()
        }

        return try {
            val verifiedAt = verifyContext.verificationAt
            val certificateChain = verifyContext.certificateChain

            // Prepare validation date
            val zdt =
                ZonedDateTime.of(
                    verifiedAt.year,
                    verifiedAt.month,
                    verifiedAt.day,
                    verifiedAt.hour,
                    verifiedAt.minute,
                    verifiedAt.second,
                    verifiedAt.nanosecond,
                    ZoneId.systemDefault(),
                )
            val validationDate = Date.from(zdt.toInstant())

            // Parse certificate chain with Bouncy Castle so classical + post-quantum (ML-DSA RFC 9881,
            // SLH-DSA RFC 9909) certificates and PKIX paths validate cleanly on Java 21+.
            val bcProvider = ensureBouncyCastleProvider()
            val cf = CertificateFactory.getInstance("X.509", bcProvider)
            require(certificateChain.isNotEmpty()) { "No certificate chain provided" }

            // Determine trust anchors. The request carries the chain to validate in `chainPEM`
            // / `chainDER` and the trust anchors separately in `trustedCerts`. Earlier this
            // function read `chainPEM` here, which is the chain itself — meaning the validator
            // built `TrustAnchor`s from the leaf + intermediates and could only succeed when the
            // chain happened to anchor at one of those certs (effectively self-trusting any
            // submitted chain). Read from `trustedCerts` instead, falling back to the JVM
            // default trust store only when no explicit anchors were configured.
            val trustedCertsPemArray: Array<String>? = verifyContext.request.trustedCerts
            val anchors: Set<TrustAnchor> =
                if (trustedCertsPemArray != null && trustedCertsPemArray.isNotEmpty()) {
                    val pemAnchors = pemAndDerToCertificateChain(pemChain = trustedCertsPemArray, derChain = null)
                    pemAnchors
                        .map { pem ->
                            val tc =
                                cf.generateCertificate(
                                    ByteArrayInputStream(pem.der),
                                ) as X509Certificate
                            TrustAnchor(tc, null)
                        }.toSet()
                } else {
                    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                    tmf.init(null as KeyStore?)
                    tmf.trustManagers
                        .filterIsInstance<X509TrustManager>()
                        .flatMap { it.acceptedIssuers.toList() }
                        .map { TrustAnchor(it, null) }
                        .toSet()
                }

            // Explicit certificate trust can pin the target signing certificate, independently
            // of CA path trust. Compare complete DER, never merely subject or public key.
            // The pin is only for the supplied leaf, not another element of its chain.
            val leaf = cf.generateCertificate(ByteArrayInputStream(certificateChain.first().der)) as X509Certificate
            if (!trustedCertsPemArray.isNullOrEmpty() && anchors.any { it.trustedCert.encoded.contentEquals(leaf.encoded) }) {
                leaf.checkValidity(validationDate)
                require(leaf.keyUsage == null || leaf.keyUsage.getOrNull(0) == true) { "Explicitly pinned certificate does not permit digital signatures" }
                // Unlike PKIX, a direct pin has no path checker to process extensions.
                // Only basic constraints and key usage are understood by this branch.
                require(leaf.criticalExtensionOIDs.orEmpty().all { it == "2.5.29.19" || it == "2.5.29.15" }) {
                    "Explicitly pinned certificate contains an unhandled critical extension"
                }
                return verifyContext.successResult()
            }

            // Build and validate CertPath
            val params =
                PKIXParameters(anchors).apply {
                    isRevocationEnabled = false
                    date = validationDate
                    sigProvider = bcProvider
                }
            val chainCerts = certificateChain.map { cf.generateCertificate(ByteArrayInputStream(it.der)) as X509Certificate }
            // RFC 5280 §6.1: a PKIX CertPath must exclude the trust anchor itself. When a chain
            // includes an issuing/intermediate CA that is directly pinned as a TrustAnchor (such as
            // an ETSI TS 119 602 WRPAC issuing CA), truncate the path before that anchor and check
            // the matched anchor's validity period explicitly.
            val matchedAnchorIndex =
                if (!trustedCertsPemArray.isNullOrEmpty()) {
                    chainCerts.indexOfFirst { cert ->
                        anchors.any { it.trustedCert.encoded.contentEquals(cert.encoded) }
                    }.takeIf { it > 0 }
                } else {
                    null
                }
            val pathCerts =
                if (matchedAnchorIndex != null) {
                    chainCerts[matchedAnchorIndex].checkValidity(validationDate)
                    chainCerts.subList(0, matchedAnchorIndex)
                } else {
                    chainCerts
                }
            val certPath = cf.generateCertPath(pathCerts)
            val validator = CertPathValidator.getInstance("PKIX", bcProvider)
            validator.validate(certPath, params) as PKIXCertPathValidatorResult

            // Successful verification
            verifyContext.successResult()
        } catch (ex: Exception) {
            verifyContext.errorResult(ex)
        }
    }

    @ContributesTo(com.sphereon.di.session.SessionScope::class)
    interface X509VerifyServiceJvmAdapterScopedModule {
        @Provides
        @IntoSet
        @ForScope(com.sphereon.di.session.SessionScope::class)
        fun provideScoped(impl: X509VerifyServiceJvmAdapter): Scoped = impl
    }
}
