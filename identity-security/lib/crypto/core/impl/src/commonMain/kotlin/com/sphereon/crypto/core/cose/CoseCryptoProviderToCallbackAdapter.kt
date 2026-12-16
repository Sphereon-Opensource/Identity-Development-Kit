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

package com.sphereon.crypto.core.cose

import com.sphereon.core.api.Encoding
import com.sphereon.core.api.toException
import com.sphereon.crypto.core.CoseCryptoCallbackCoroutines
import com.sphereon.crypto.core.CoseJoseKeyMappingService
import com.sphereon.crypto.core.DefaultCallbacks
import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.KeyType
import com.sphereon.crypto.core.KeyVisibility
import com.sphereon.crypto.core.PKIException
import com.sphereon.crypto.core.ResolvedKeyInfo
import com.sphereon.crypto.core.ResolvedKeyInfoType
import com.sphereon.crypto.core.defaultCreateMac0
import com.sphereon.crypto.core.generic.KeyOperations
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.generic.VerifySignatureResult
import com.sphereon.crypto.core.generic.VerifySignatureResultType
import com.sphereon.crypto.core.interop.getPublicKeyJwk
import com.sphereon.crypto.core.interop.toCertificateDto
import com.sphereon.crypto.core.interop.x509CertificateFromDer
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.KmsProvider
import com.sphereon.crypto.core.kms.requireManagedSigningKeySelection
import com.sphereon.crypto.core.kms.KeyResolverService
import com.sphereon.crypto.core.kms.resolveManagedSigningKeySelection
import com.sphereon.crypto.core.kms.command.CreateRawSignatureArgs
import com.sphereon.crypto.core.kms.command.CreateRawSignatureCommand
import com.sphereon.crypto.core.sign.keyCompatibilityFailure
import com.sphereon.crypto.core.sign.SimpleSignatureService
import com.sphereon.crypto.jose.jws.command.verifyResolvedPublicJwkSignature
import com.sphereon.crypto.kms.command.toSigningCommandKeyInfo
import com.sphereon.di.session.SessionScope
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

/**
 * Marker interface for CoseCryptoCallbackCoroutines to enable injection.
 * This avoids generic type issues with kotlin-inject.
 */
interface CoseCryptoCallbackCoroutinesMarker : CoseCryptoCallbackCoroutines

/**
 * Automatic registration adapter for COSE crypto callbacks.
 *
 * This class is automatically discovered and initialized when the SessionScope is created,
 * ensuring that COSE crypto callbacks are available even when using legacy DefaultCallbacks directly.
 *
 * Uses Provider pattern to break circular dependencies.
 *
 * @param keyManagerServiceProvider Lazy provider for KeyManagerService to avoid circular dependency
 * @param rawSignatureServiceProvider Lazy provider for SimpleSignatureService
 * @param publicKeyResolverServiceProvider Lazy provider for KeyResolverService
 */

@Suppress("TooGenericExceptionCaught")
@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<CoseCryptoCallbackCoroutinesMarker>())
@ContributesBinding(SessionScope::class, binding = binding<CoseCryptoCallbackCoroutines>())
class CoseCryptoProviderToCallbackAdapter(
    private val keyManagerServiceProvider: dev.zacsweers.metro.Provider<KeyManagerService>,
    private val rawSignatureServiceProvider: dev.zacsweers.metro.Provider<SimpleSignatureService>? = null,
    private val publicKeyResolverServiceProvider: dev.zacsweers.metro.Provider<KeyResolverService>? = null,
    private val coseHeaderCborCodec: CoseHeaderCborCodec = CoseHeaderCborCodecImpl(),
    private val createRawSignatureCommandProvider: dev.zacsweers.metro.Provider<CreateRawSignatureCommand>? = null,
) : CoseCryptoCallbackCoroutinesMarker,
    Scoped {
    private val keyManagerService: KeyManagerService? by lazy {
        try {
            keyManagerServiceProvider()
        } catch (_: Exception) {
            null
        }
    }

    private val rawSignatureService: SimpleSignatureService? by lazy {
        try {
            rawSignatureServiceProvider?.invoke()
        } catch (_: Exception) {
            null
        }
    }

    private val publicKeyResolverService: KeyResolverService? by lazy {
        try {
            publicKeyResolverServiceProvider?.invoke()
        } catch (_: Exception) {
            null
        }
    }

    private val createRawSignatureCommand: CreateRawSignatureCommand? by lazy {
        try {
            createRawSignatureCommandProvider?.invoke()
        } catch (_: Exception) {
            null
        }
    }

    init {
        // Note: We cannot validate providers in init block as that would trigger the circular dependency.
        // Validation is deferred to actual usage time via the lazy properties and assertion methods.
    }

    override fun onEnterScope(scope: Scope) {
        // Register with DefaultCallbacks for backward compatibility
        DefaultCallbacks.setCoseCryptoDefault(this)
    }

    private suspend fun assertedSignatureProvider(
        alg: SignatureAlgorithm? = null,
        kms: String? = null,
    ): SimpleSignatureService =
        (keyManagerService?.getProvider(providerId = kms, alg = alg) ?: rawSignatureService)
            ?: throw PKIException("No signature provider available. Either keyManager or rawSignatureService must be provided.")

    private suspend fun assertedPublicKeyProvider(keyInfo: KeyInfoType<*>): KeyResolverService {
        val kms = keyManagerService
        val keyType = keyInfo.keyType
        // If the key has a provider ID, check if that KMS provider also implements KeyResolverService
        // and supports the key type
        val providerAsResolver =
            keyInfo.providerId?.let { providerId ->
                try {
                    val provider = kms?.getProviderById(providerId)
                    val resolver = provider as? KeyResolverService
                    // Check if the resolver supports the key type
                    if (resolver != null && keyType != null && resolver.allSupportedKeyTypes().contains(keyType)) {
                        resolver
                    } else {
                        null
                    }
                } catch (_: Exception) {
                    null
                }
            }
        // If the provider is a suitable resolver, use it; otherwise find a resolver by keyType
        return providerAsResolver ?: kms?.getResolverByKeyTypeOrIdentifier(
            keyType = keyType,
            resolverId = null,
        ) ?: publicKeyResolverService ?: throw PKIException("Could not deduce key resolver from key info, default resolver, or provided resolver")
    }

    /**
     * Signs the provided input data using the specified key and algorithm.
     *
     * @param input The data to be signed, along with the key and algorithm information.
     * @return The generated signature as a ByteArray.
     */
    override suspend fun sign(
        input: ToBeSignedCbor,
        requireX5Chain: Boolean?,
    ): ByteArray {
        val keyInfo = input.keyInfo
        val alg = keyInfo.signatureAlgorithm ?: input.alg
        createRawSignatureCommand?.let { command ->
            val result =
                command.execute(
                    CreateRawSignatureArgs(
                        keyInfo = keyInfo.toSigningCommandKeyInfo(),
                        input = input.value,
                        requireX5Chain = requireX5Chain == true,
                    ),
                )
            return result.getOrElse { throw PKIException(it.message.defaultMessage ?: "COSE signature creation failed") }.signature
        }
        keyManagerService?.let {
            return it.createRawSignature(keyInfo, input.value, requireX5Chain == true)
        }
        val fallback = assertedSignatureProvider(alg = alg, kms = keyInfo.providerId)
        if (fallback is KmsProvider) {
            fallback.requireManagedSigningKeySelection(keyInfo)
        } else if (keyInfo.key == null && keyInfo.alias != null && keyInfo.kid != null) {
            throw PKIException(
                "Cannot prove managed signing key selector: raw signature service does not expose canonical key resolution for alias '${keyInfo.alias}' and requested kid '${keyInfo.kid}'",
            )
        }
        return fallback.createRawSignature(keyInfo, input.value, requireX5Chain == true)
    }

    /**
     * Verifies a COSE_Sign1 message using the provided key information.
     *
     * @param input The COSE_Sign1 message to verify.
     * @param keyInfo The key information used for verification.
     * @return The result of the signature verification.
     */
    override suspend fun verify1(
        input: CoseSign1<*>,
        keyInfo: KeyInfoType<*>?,
        requireX5Chain: Boolean?,
    ): VerifySignatureResultType<CoseKeyType> {
        // RFC 9052 §3.1: x5chain is a header parameter that may appear in EITHER the protected
        // OR unprotected header of a COSE_Sign1. ISO 18013-5 §9.1.2.4 specifically allows mdoc
        // IssuerAuth to carry x5chain in the protected header (and conformance test mdocs do).
        // Check both — protected first, since that's where the issuer's authenticated chain
        // belongs when integrity-protected (RFC 9052 §1.4 "the protected header is integrity
        // protected by the signature").
        val chain =
            input.protectedHeader.x5chain?.value
                ?: input.unprotectedHeader?.x5chain?.value
        var chainKeyInfo: ResolvedKeyInfoType<Jwk>? = null
        if (chain?.isNotEmpty() == true && keyInfo == null) {
            val cert = x509CertificateFromDer(chain.first().value)
            val jwk = Jwk.from(cert.toCertificateDto().getPublicKeyJwk(x5c = chain.map { it.encodeValueTo(Encoding.BASE64) }.toTypedArray()))
            chainKeyInfo = ResolvedKeyInfo.fromKey(jwk)
        }
        require(chainKeyInfo != null || keyInfo != null) { "No key info supplied for verify1" }
        val resolvedKeyInfo = chainKeyInfo ?: this.resolvePublicKey(keyInfo!!)
        val key = resolvedKeyInfo.key
        // Algorithm precedence per RFC 9052 §4.4 ("Signing and Verification Process"):
        //   the COSE_Sign1 protected header `alg` is the authoritative algorithm. The COSE
        //   key may carry an `alg` constraint (RFC 9052 §7.1) but it isn't always set —
        //   ISO 18013-5 mdoc DeviceKeys typically omit it and rely on the COSE_Sign1 header.
        // Order of attempts:
        //   1. Resolved keyInfo's signatureAlgorithm (caller hint).
        //   2. The key's own alg (when present, e.g. JWK with alg).
        //   3. The COSE_Sign1 protected header alg (RFC 9052 authoritative source).
        val alg =
            input.protectedHeader.alg?.let { protectedAlg ->
                SignatureAlgorithm.tryFromCoseForKey(protectedAlg, resolvedKeyInfo).getOrElse { throw it.toException() }
            }
                ?: resolvedKeyInfo.signatureAlgorithm
                ?: key.getSignatureAlgorithm()
                ?: throw IllegalArgumentException(
                    "No alg was supplied for key (and the COSE_Sign1 protected header carried none).",
                )
        resolvedKeyInfo.keyCompatibilityFailure(alg, KeyOperations.VERIFY)?.let { failure ->
            throw IllegalArgumentException(failure)
        }
        require(input.payload?.value !== null) { "Null payload supplied to verify signature" }

        val recalculatedToBeSignedCbor =
            createToBeSignedCbor(
                protectedHeader = input.protectedHeader,
                payload = checkNotNull(input.payload) { "Null payload supplied to verify signature" },
                keyInfo = resolvedKeyInfo,
                alg = alg,
                headerCodec = coseHeaderCborCodec,
            ).getOrElse { throw it.toException() }
        // A detached mdoc signature can be checked with the MSO's inline public key.
        // Never retry a denied managed-key operation through the public verifier.
        val inline = keyInfo?.key as? CoseKeyType
        val validSig =
            if (inline != null && inline.d == null && keyInfo.keyVisibility == KeyVisibility.PUBLIC &&
                keyInfo.alias == null && keyInfo.providerId == null && keyInfo.x5c.isNullOrEmpty() &&
                keyInfo !is com.sphereon.crypto.core.ManagedKeyInfoType<*> &&
                alg == SignatureAlgorithm.ECDSA_SHA256
            ) {
                verifyResolvedPublicJwkSignature(
                    keyInfo = CoseJoseKeyMappingService.toJwkKeyInfo(resolvedKeyInfo),
                    headerAlg = "ES256",
                    input = recalculatedToBeSignedCbor.value,
                    signature = input.signature.value,
                )
            } else {
                keyManagerService?.isValidRawSignature(
                    resolvedKeyInfo,
                    input = recalculatedToBeSignedCbor.value,
                    signature = input.signature.value,
                ) ?: assertedSignatureProvider(alg = alg, kms = resolvedKeyInfo.providerId).isValidRawSignature(
                    resolvedKeyInfo,
                    input = recalculatedToBeSignedCbor.value,
                    signature = input.signature.value,
                )
            }
        return VerifySignatureResult(
            keyInfo = CoseJoseKeyMappingService.toCoseKeyInfo(resolvedKeyInfo),
            error = !validSig,
            critical = !validSig,
            message =
                if (validSig) {
                    "Signature valid"
                } else {
                    "Signature invalid"
                },
            name = com.sphereon.crypto.core.CryptoConst.COSE_LITERAL,
        )
    }

    override suspend fun mac0(
        input: CoseMac0InputCbor,
        sharedSecret: ByteArray,
        alg: SignatureAlgorithm,
    ) = defaultCreateMac0(input, sharedSecret, alg)

    /**
     * Resolves a public key based on the provided key information.
     *
     * @param keyInfo Contains information about the key to be resolved, possibly including the key identifier (kid), key type, and other optional parameters.
     * @return The resolved public key as an instance of Key.
     */
    override suspend fun <KeyType : com.sphereon.crypto.core.KeyType> resolvePublicKey(keyInfo: KeyInfoType<KeyType>): ResolvedKeyInfoType<KeyType> {
        resolveNamedManagedPublicKey(keyInfo)?.let { return it }
        resolveManagedPublicKeyThroughKeyStore(keyInfo)?.let { return it }
        val inlineKey = keyInfo.key
        if (inlineKey != null && keyInfo.x5c.isNullOrEmpty() && inlineKey.getX509CertificateChain().isNullOrEmpty()) {
            @Suppress("UNCHECKED_CAST")
            val publicKey = inlineKey.toPublicKey() as KeyType
            return ResolvedKeyInfo(
                kid = keyInfo.kid,
                key = publicKey,
                opts = keyInfo.opts,
                keyVisibility = KeyVisibility.PUBLIC,
                signatureAlgorithm = keyInfo.signatureAlgorithm ?: publicKey.getSignatureAlgorithm(),
                alias = keyInfo.alias,
                x5c = null,
                providerId = keyInfo.providerId,
                keyType = keyInfo.keyType,
                keyEncoding = keyInfo.keyEncoding,
                noCache = keyInfo.noCache,
            )
        }
        // Note: When only a kid is supplied, the first matching provider is used.
        // For multi-provider scenarios, include providerId in keyInfo for deterministic resolution.
        return assertedPublicKeyProvider(keyInfo = keyInfo).resolvePublicKey(
            keyInfo = keyInfo,
        ) // We call this method from the verification, so let's not verify ourselves as well!
    }

    /**
     * Resolves a compound managed-key selector through its explicitly named KMS provider.
     *
     * KMS providers are not required to implement [KeyResolverService]. The canonical selector
     * guard therefore runs before the provider's key-store lookup, and the result is deliberately
     * projected to public COSE material for pre-signing and verification.
     */
    @Suppress("UNCHECKED_CAST")
    private suspend fun <KT : KeyType> resolveNamedManagedPublicKey(keyInfo: KeyInfoType<KT>): ResolvedKeyInfoType<KT>? {
        if (keyInfo.key != null) return null
        val alias = keyInfo.alias ?: return null
        val providerId = keyInfo.providerId ?: return null
        val provider = localProvider(providerId) ?: return null

        val canonical = provider.resolveManagedSigningKeySelection(keyInfo).toResolvedPublicKeyInfo()
        val publicCose = CoseJoseKeyMappingService.toResolvedCoseKeyInfo(canonical)
        return ResolvedKeyInfo(
            kid = keyInfo.kid ?: publicCose.kid ?: canonical.kid,
            key = publicCose.key,
            opts = keyInfo.opts,
            keyVisibility = KeyVisibility.PUBLIC,
            signatureAlgorithm = keyInfo.signatureAlgorithm ?: publicCose.signatureAlgorithm,
            alias = alias,
            x5c = keyInfo.x5c ?: publicCose.x5c,
            providerId = providerId,
            keyType = keyInfo.keyType ?: publicCose.keyType,
            keyEncoding = keyInfo.keyEncoding ?: publicCose.keyEncoding,
            noCache = keyInfo.noCache,
        ) as ResolvedKeyInfoType<KT>
    }

    /**
     * The provider behind an id when this process hosts it, otherwise null.
     *
     * A key records the provider id of the KMS that minted it, and a service that reaches its KMS
     * over the command transport hosts neither that provider nor its registry entry. Asking the
     * local registry for such an id is a question this process cannot answer, so the miss selects
     * the key-store route below instead of failing the whole resolution.
     */
    private suspend fun localProvider(providerId: String): KmsProvider? =
        try {
            keyManagerService?.getProviderById(providerId)
        } catch (_: Exception) {
            null
        }

    /**
     * Resolves a managed alias through the key store rather than a provider instance.
     *
     * The key store answers over the KMS command boundary, so the service that owns the key
     * resolves it under its own provider id and the selector's id travels unchanged. Nothing
     * local stands in for a provider this process does not host. Only public material comes
     * back: what a caller needs here is the pre-signing and verification key, never the private
     * half the owning KMS keeps.
     */
    @Suppress("UNCHECKED_CAST")
    private suspend fun <KT : KeyType> resolveManagedPublicKeyThroughKeyStore(keyInfo: KeyInfoType<KT>): ResolvedKeyInfoType<KT>? {
        if (keyInfo.key != null) return null
        val alias = keyInfo.alias?.takeIf { it.isNotBlank() } ?: return null
        val kms = keyManagerService ?: return null

        val managed = kms.getKey(keyInfo)
        val canonical = managed.toResolvedPublicKeyInfo()
        val publicCose = CoseJoseKeyMappingService.toResolvedCoseKeyInfo(canonical)
        return ResolvedKeyInfo(
            kid = keyInfo.kid ?: publicCose.kid ?: canonical.kid,
            key = publicCose.key,
            opts = keyInfo.opts,
            keyVisibility = KeyVisibility.PUBLIC,
            signatureAlgorithm = keyInfo.signatureAlgorithm ?: publicCose.signatureAlgorithm,
            alias = alias,
            x5c = keyInfo.x5c ?: publicCose.x5c,
            providerId = keyInfo.providerId ?: managed.providerId,
            keyType = keyInfo.keyType ?: publicCose.keyType,
            keyEncoding = keyInfo.keyEncoding ?: publicCose.keyEncoding,
            noCache = keyInfo.noCache,
        ) as ResolvedKeyInfoType<KT>
    }
}

@ContributesTo(SessionScope::class)
interface CoseCryptoProviderToCallbackAdapterScopedModule {
    @Provides
    @IntoSet
    @ForScope(SessionScope::class)
    fun provideScoped(impl: CoseCryptoCallbackCoroutinesMarker): Scoped = impl as Scoped
}
