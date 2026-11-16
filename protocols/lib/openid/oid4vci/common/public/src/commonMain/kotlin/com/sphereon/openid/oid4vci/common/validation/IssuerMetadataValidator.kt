/*
 * (c) 2026 Sphereon International B.V.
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

package com.sphereon.openid.oid4vci.common.validation

import com.sphereon.core.api.http.util.validateHttpsUrlSyntax
import com.sphereon.openid.oid4vc.common.CredentialFormat
import com.sphereon.openid.oid4vc.common.vcdm.VcdmProfiles
import com.sphereon.openid.oid4vci.common.model.CredentialConfigurationSupported
import com.sphereon.openid.oid4vci.common.model.BatchCredentialIssuance
import com.sphereon.openid.oid4vci.common.model.CredentialIssuerMetadata
import com.sphereon.openid.oid4vci.common.model.MetadataCredentialResponseEncryption
import io.konform.validation.Validation
import io.konform.validation.constraints.minLength

val issuerMetadataValidator =
    Validation<CredentialIssuerMetadata> {
        CredentialIssuerMetadata::credentialIssuer {
            minLength(1) hint "credential_issuer is required"
            constrain("credential_issuer must be an absolute HTTPS identifier without query or fragment") {
                isHttpsIssuerIdentifier(it)
            }
        }
        CredentialIssuerMetadata::credentialEndpoint {
            minLength(1) hint "credential_endpoint is required"
            constrain("credential_endpoint must be an absolute HTTPS URL") { isHttpsEndpoint(it) }
        }
        CredentialIssuerMetadata::authorizationServers ifPresent {
            constrain("authorization_servers must not be empty when present") { it.isNotEmpty() }
            constrain("authorization_servers must contain absolute HTTPS issuer identifiers") {
                it.all(::isHttpsIssuerIdentifier)
            }
        }
        CredentialIssuerMetadata::credentialConfigurationsSupported {
            constrain("credential_configurations_supported must not be empty") { it.isNotEmpty() }
            constrain("a VCDM credential format must carry the VCDM version of its credential_definition @context") { configurations ->
                configurations.values.all(::formatMatchesDefinitionVcdmVersion)
            }
        }
        CredentialIssuerMetadata::credentialResponseEncryption ifPresent {
            MetadataCredentialResponseEncryption::encValuesSupported {
                constrain("credential_response_encryption.enc_values_supported must not be empty") { it.isNotEmpty() }
            }
        }
        CredentialIssuerMetadata::batchCredentialIssuance ifPresent {
            BatchCredentialIssuance::batchSize {
                constrain("batch_credential_issuance.batch_size must be > 0") { it > 0 }
            }
        }
        CredentialIssuerMetadata::preferredKeyStorageStatusPeriod ifPresent {
            constrain("preferred_key_storage_status_period must be > 0") { it > 0 }
        }
    }

private fun isHttpsIssuerIdentifier(value: String): Boolean =
    validateHttpsUrlSyntax(value, allowQuery = false).isOk

private fun isHttpsEndpoint(value: String): Boolean =
    validateHttpsUrlSyntax(value, allowQuery = true).isOk

/**
 * VCDM 1.1 is advertised as `jwt_vc_json`, `jwt_vc_json-ld` or `ldp_vc`; VCDM 2.0 as `vc`, `vc+jwt`, `vc+sd-jwt` or `vc+cose`. A configuration
 * whose `credential_definition.@context` names the base context of the other VCDM version is inconsistent. Formats that do
 * not pin a VCDM version (`dc+sd-jwt`, `mso_mdoc`) and unknown formats are not judged here.
 */
private fun formatMatchesDefinitionVcdmVersion(configuration: CredentialConfigurationSupported): Boolean {
    val format = CredentialFormat.fromValueLenient(configuration.format) ?: return true
    val contexts = configuration.credentialDefinition?.context ?: return true
    return contexts.all { context ->
        when (context) {
            VcdmProfiles.V1_1_CONTEXT -> format.isCompatibleWithVcdmVersion("1.1")
            VcdmProfiles.V2_0_CONTEXT -> format.isCompatibleWithVcdmVersion("2.0")
            else -> true
        }
    }
}
