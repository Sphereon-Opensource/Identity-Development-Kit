/* Copyright 2026 Sphereon International B.V. Licensed under the Apache License, Version 2.0. */
package com.sphereon.wallet.unit.attestation

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.di.session.SessionScope
import com.sphereon.wallet.unit.WalletProviderAttestationSignerRef
import com.sphereon.wallet.unit.WalletSolutionRef
import com.sphereon.wallet.unit.WalletStatusSubjectRef
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonElement

/** OAuth wallet identity, distinct from an onboarding WIA's wallet-instance association. */
@Serializable
data class WalletOid4vciClientIdentity(
    val profileId: String,
    val clientId: String,
    val redirectUri: String,
    val authorizationServerIssuer: String,
    val walletUnitId: String,
    val walletAccountId: String,
    val credentialIssuer: String,
)

/** Server-owned provider configuration. It is never accepted from an offer or launch metadata. */
data class WalletOid4vciClientProfile(
    val identity: WalletOid4vciClientIdentity,
    val walletSolution: WalletSolutionRef,
    val signer: WalletProviderAttestationSignerRef,
    val clientStatus: WalletStatusSubjectRef? = null,
    val statusMaintenanceExpiresAtEpochSeconds: Long? = null,
    val parEndpoint: String,
    val tokenEndpoint: String,
    val credentialEndpoint: String,
    val expiresAtEpochSeconds: Long,
    val attestationLifetimeSeconds: Long = 300,
    val attestationProfile: WalletOid4vciClientAttestationProfile = WalletOid4vciClientAttestationProfile.GENERIC_OAUTH,
    /** Authoritative certification evidence, preserved without imposing an undefined TS03 schema. */
    val certificationInformation: JsonElement? = null,
    /** Actual provider integrity-verification time; lifecycle state alone is not integrity evidence. */
    val instanceIntegrityVerifiedAtEpochSeconds: Long? = null,
)

@Serializable
data class ResolveWalletOid4vciClientProfileArgs(
    val walletUnitId: String,
    val walletAccountId: String,
    val authorizationServerIssuer: String,
    val interactionSessionId: String,
    val credentialIssuer: String,
)

/** Chosen by the provider's server policy, never by an offer or caller downgrade. */
@Serializable
enum class WalletOid4vciClientAttestationProfile { GENERIC_OAUTH, FULL_CS04 }

@Serializable
enum class WalletOid4vciClientKeyPurpose { CLIENT_ATTESTATION_POP, DPOP }

@Serializable
enum class WalletOid4vciClientOperation { PROFILE_READ, KEY_PREPARE, CLIENT_AUTHENTICATION, DPOP_PROOF }

@Serializable
data class ResolveWalletOid4vciClientKeyArgs(
    val walletUnitId: String,
    val walletAccountId: String,
    val authorizationServerIssuer: String,
    val profileId: String,
    val purpose: WalletOid4vciClientKeyPurpose,
    val operationBinding: String,
    val interactionSessionId: String,
    val credentialIssuer: String,
)

@Serializable
data class WalletOid4vciClientPublicKey(
    val keyRef: String,
    val purpose: WalletOid4vciClientKeyPurpose,
    val publicJwk: JsonObject,
)

@Serializable
data class AuthenticateWalletOid4vciClientArgs(
    val walletUnitId: String,
    val walletAccountId: String,
    val authorizationServerIssuer: String,
    val profileId: String,
    val operationBinding: String,
    val endpoint: String,
    val challenge: String? = null,
    val interactionSessionId: String,
    val credentialIssuer: String,
) {
    override fun toString(): String = "AuthenticateWalletOid4vciClientArgs([redacted])"
}

@Serializable
data class WalletOid4vciClientAuthenticationResult(
    val clientId: String,
    val clientAttestationJwt: String,
    val clientAttestationPopJwt: String,
    val clientInstanceJwkThumbprint: String,
) {
    override fun toString(): String = "WalletOid4vciClientAuthenticationResult([redacted])"
}

@Serializable
data class CreateWalletOid4vciDpopProofArgs(
    val walletUnitId: String,
    val walletAccountId: String,
    val authorizationServerIssuer: String,
    val profileId: String,
    val operationBinding: String,
    val httpMethod: String,
    val httpUrl: String,
    val nonce: String? = null,
    val accessToken: String? = null,
    val interactionSessionId: String,
    val credentialIssuer: String,
) {
    override fun toString(): String = "CreateWalletOid4vciDpopProofArgs([redacted])"
}

@Serializable
data class WalletOid4vciDpopProofResult(val proofJwt: String) {
    override fun toString(): String = "WalletOid4vciDpopProofResult([redacted])"
}

/** Captured native authority carried only between backend services, never a remote signing input. */
@Serializable
data class WalletOid4vciClientBinding(
    val tenantId: String,
    val principalId: String,
    val walletUnitId: String,
    val walletAccountId: String,
    val walletInstanceId: String,
    val profileId: String,
    val authorizationServerIssuer: String,
    val operationBinding: String?,
    val operation: WalletOid4vciClientOperation,
    val interactionSessionId: String,
    val endpoint: String? = null,
    val credentialIssuer: String,
)

/** Actual validated discovery captured by the owning native interaction, not a remote URL selector. */
data class WalletOid4vciClientDiscoveryBinding(
    val tenantId: String,
    val principalId: String,
    val walletUnitId: String,
    val walletAccountId: String,
    val interactionSessionId: String,
    val credentialIssuer: String,
    val authorizationServerIssuer: String,
    val parEndpoint: String,
    val tokenEndpoint: String,
    val credentialEndpoint: String,
    val operationBinding: String,
    val revision: Long,
    val capturedAtEpochSeconds: Long,
    val expiresAtEpochSeconds: Long,
    val redirectUri: String,
)

interface WalletOid4vciClientDiscoverySource {
    suspend fun resolve(args: ResolveWalletOid4vciClientProfileArgs): IdkResult<WalletOid4vciClientDiscoveryBinding, IdkError>
}

@Inject @SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<WalletOid4vciClientDiscoverySource>())
class UnavailableWalletOid4vciClientDiscoverySource : WalletOid4vciClientDiscoverySource {
    override suspend fun resolve(args: ResolveWalletOid4vciClientProfileArgs): IdkResult<WalletOid4vciClientDiscoveryBinding, IdkError> = unavailable()
}

/** Must enforce original caller ownership and, for signing, the actual persisted protocol operation. */
interface WalletOid4vciClientAccessAuthorizer {
    suspend fun authorize(binding: WalletOid4vciClientBinding): IdkResult<Unit, IdkError>
}

interface WalletOid4vciClientProfileSource {
    suspend fun resolve(args: ResolveWalletOid4vciClientProfileArgs): IdkResult<WalletOid4vciClientProfile, IdkError>
}

/**
 * Dedicated provider-owned PoP/DPoP custody. Implementations must recheck the exact binding,
 * purpose and persisted key ownership; these methods are not exposed as raw-sign commands.
 */
interface WalletOid4vciClientProofKeyAuthority {
    suspend fun resolve(binding: WalletOid4vciClientBinding, purpose: WalletOid4vciClientKeyPurpose): IdkResult<WalletOid4vciClientPublicKey, IdkError>
    suspend fun sign(binding: WalletOid4vciClientBinding, key: WalletOid4vciClientPublicKey, signingInput: ByteArray): IdkResult<ByteArray, IdkError>
}

@Inject @SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<WalletOid4vciClientAccessAuthorizer>())
class UnavailableWalletOid4vciClientAccessAuthorizer : WalletOid4vciClientAccessAuthorizer {
    override suspend fun authorize(binding: WalletOid4vciClientBinding): IdkResult<Unit, IdkError> = unavailable()
}

@Inject @SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<WalletOid4vciClientProfileSource>())
class UnavailableWalletOid4vciClientProfileSource : WalletOid4vciClientProfileSource {
    override suspend fun resolve(args: ResolveWalletOid4vciClientProfileArgs): IdkResult<WalletOid4vciClientProfile, IdkError> = unavailable()
}

@Inject @SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<WalletOid4vciClientProofKeyAuthority>())
class UnavailableWalletOid4vciClientProofKeyAuthority : WalletOid4vciClientProofKeyAuthority {
    override suspend fun resolve(binding: WalletOid4vciClientBinding, purpose: WalletOid4vciClientKeyPurpose): IdkResult<WalletOid4vciClientPublicKey, IdkError> = unavailable()
    override suspend fun sign(binding: WalletOid4vciClientBinding, key: WalletOid4vciClientPublicKey, signingInput: ByteArray): IdkResult<ByteArray, IdkError> = unavailable()
}

private fun <T> unavailable(): IdkResult<T, IdkError> = Err(IdkError.UNSUPPORTED_OPERATION_ERROR(
    operation = "wallet-oid4vci-client-authentication", reason = "No authoritative Wallet Provider client profile and custody are configured"))
