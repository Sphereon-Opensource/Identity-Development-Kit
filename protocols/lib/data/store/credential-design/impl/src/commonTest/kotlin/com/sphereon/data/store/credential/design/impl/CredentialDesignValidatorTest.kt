/*
 * Copyright 2023-2026 Sphereon International B.V.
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

package com.sphereon.data.store.credential.design.impl

import com.sphereon.data.store.credential.design.command.ImportExternalDesignArgs
import com.sphereon.data.store.credential.design.command.CreateCredentialDesignArgs
import com.sphereon.data.store.credential.design.command.CreateIssuerDesignArgs
import com.sphereon.data.store.credential.design.command.CreateRenderVariantArgs
import com.sphereon.data.store.credential.design.command.ResolveCredentialDesignArgs
import com.sphereon.data.store.credential.design.model.ClaimLabel
import com.sphereon.data.store.credential.design.model.ClaimPathSegment
import com.sphereon.data.store.credential.design.model.ClaimPresentation
import com.sphereon.data.store.credential.design.model.CreateCredentialDesignInput
import com.sphereon.data.store.credential.design.model.CreateIssuerDesignInput
import com.sphereon.data.store.credential.design.model.CreateRenderVariantInput
import com.sphereon.data.store.credential.design.model.CredentialDesignModuleConfig
import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import com.sphereon.data.store.credential.design.model.CredentialDesignValidationConfig
import com.sphereon.data.store.credential.design.model.CredentialTypeDescriptor
import com.sphereon.data.store.credential.design.model.CredentialTypeFormat
import com.sphereon.data.store.credential.design.model.DesignEntityType
import com.sphereon.data.store.credential.design.model.DesignSourceType
import com.sphereon.data.store.credential.design.model.ImportExternalDesignInput
import com.sphereon.data.store.credential.design.model.DesignBinding
import com.sphereon.data.store.credential.design.model.DesignHostingMode
import com.sphereon.data.store.credential.design.model.EntityLocaleDesign
import com.sphereon.data.store.credential.design.model.LocalizedCredentialDisplay
import com.sphereon.data.store.credential.design.model.RenderVariantKind
import com.sphereon.data.store.credential.design.model.ResolveCredentialDesignInput
import com.sphereon.data.store.credential.design.model.VctHostingMode
import com.sphereon.data.store.credential.design.validation.importExternalDesignValidator
import com.sphereon.data.store.credential.design.validation.createCredentialDesignValidator
import com.sphereon.data.store.credential.design.validation.createIssuerDesignValidator
import com.sphereon.data.store.credential.design.validation.createRenderVariantValidator
import com.sphereon.data.store.credential.design.validation.credentialDesignRecordValidator
import com.sphereon.data.store.credential.design.validation.moduleConfigValidator
import com.sphereon.data.store.credential.design.validation.resolveCredentialDesignValidator
import io.konform.validation.Invalid
import io.konform.validation.Valid
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Clock

class CredentialDesignValidatorTest {
    private val defaultConfig = CredentialDesignValidationConfig()

    @Test
    fun credentialImportRequiresExplicitCanonicalTypeBeforeFetching() {
        val input = ImportExternalDesignInput(
            entityType = DesignEntityType.CREDENTIAL,
            bindings = listOf(DesignBinding(credentialConfigurationId = "test")),
            sourceUrl = "https://example.com/design",
            sourceType = DesignSourceType.MANUAL_IMPORT,
        )
        assertTrue(importExternalDesignValidator(ImportExternalDesignArgs("tenant", input)) is Invalid)
    }

    @Test
    fun credentialImportRequiresMatchingExplicitType() {
        val input = ImportExternalDesignInput(
            entityType = DesignEntityType.CREDENTIAL,
            bindings = listOf(DesignBinding(vct = "urn:example:pid")),
            sourceUrl = "https://example.com/design",
            sourceType = DesignSourceType.MANUAL_IMPORT,
            credentialType = sdJwtType("urn:example:pid"),
        )
        assertTrue(importExternalDesignValidator(ImportExternalDesignArgs("tenant", input)) is Valid)
        assertTrue(importExternalDesignValidator(ImportExternalDesignArgs("tenant", input.copy(credentialType = sdJwtType("urn:other")))) is Invalid)
    }

    @Test
    fun oid4vciImportRequiresIndependentSourceConfigurationKey() {
        val input = ImportExternalDesignInput(
            entityType = DesignEntityType.CREDENTIAL,
            bindings = listOf(DesignBinding(credentialConfigurationId = "destination")),
            sourceUrl = "https://example.com/issuer",
            sourceType = DesignSourceType.OID4VCI_CREDENTIAL_CONFIGURATION,
            credentialType = sdJwtType("https://example.com/Award"),
        )
        assertTrue(importExternalDesignValidator(ImportExternalDesignArgs("tenant", input)) is Invalid)
        assertTrue(importExternalDesignValidator(ImportExternalDesignArgs("tenant", input.copy(sourceConfigurationId = "award_sdjwt"))) is Valid)
    }

    @Test
    fun issuerImportDoesNotRequireCredentialType() {
        val input = ImportExternalDesignInput(
            entityType = DesignEntityType.ISSUER,
            bindings = listOf(DesignBinding(issuerId = "issuer")),
            sourceUrl = "https://example.com/design",
            sourceType = DesignSourceType.MANUAL_IMPORT,
        )
        assertTrue(importExternalDesignValidator(ImportExternalDesignArgs("tenant", input)) is Valid)
    }


    private fun sdJwtType(vct: String) = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = vct)

    private fun credentialDesignRecord(credentialType: CredentialTypeDescriptor? = sdJwtType("urn:example:pid"),): CredentialDesignRecord {
        val now = Clock.System.now()
        return CredentialDesignRecord(
            id = kotlin.uuid.Uuid.random(),
            tenantId = "tenant-1",
            hostingMode = DesignHostingMode.LOCAL,
            bindings = listOf(DesignBinding(vct = "urn:example:pid")),
            displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Person ID")),
            createdAt = now,
            updatedAt = now,
            credentialType = credentialType,
        )
    }

    @Test
    fun validCreateCredentialDesignPasses() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "tenant-1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "urn:example:pid")),
                        credentialType = sdJwtType("urn:example:pid"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Person ID")),
                    ),
            )
        assertTrue(validator(args) is Valid)
    }

    private fun claim(vararg labels: ClaimLabel) =
        ClaimPresentation(path = listOf(ClaimPathSegment.Property("address"), ClaimPathSegment.Property("street")), labels = labels.toList())

    @Test
    fun credentialDesignRecordWithWellFormedOrNoClaimLabelsPasses() {
        val record =
            credentialDesignRecord().copy(
                claims = listOf(claim(ClaimLabel("en", "Street", entryValues = mapOf("main" to "Main street"))), claim()),
            )

        assertTrue(credentialDesignRecordValidator(record) is Valid)
    }

    @Test
    fun credentialDesignRecordRejectsClaimLabelsWithoutALanguageOrTextAndNamesTheClaim() {
        val malformed =
            listOf(
                ClaimLabel("", "Street"),
                ClaimLabel(" ", "Street"),
                ClaimLabel("en", " "),
                ClaimLabel("en", "Street", entryValues = mapOf("main" to "")),
                ClaimLabel("en", "Street", entryValues = mapOf(" " to "Main street")),
            )
        for (label in malformed) {
            val result = credentialDesignRecordValidator(credentialDesignRecord().copy(claims = listOf(claim(ClaimLabel("nl", "Straat"), label))))

            assertTrue(result is Invalid, "$label must be rejected")
            val error = result.errors.single()
            assertTrue(error.message.contains("Claim 'address.street'"), error.message)
            assertTrue(error.dataPath.contains("claims"), error.dataPath)
        }
    }

    @Test
    fun credentialDesignRecordWithoutCredentialTypeFails() {
        val result = credentialDesignRecordValidator(credentialDesignRecord(credentialType = null))

        assertTrue(result is Invalid)
    }

    @Test
    fun credentialDesignRecordWithEmptyFormatTypeFails() {
        val result =
            credentialDesignRecordValidator(
                credentialDesignRecord(credentialType = CredentialTypeDescriptor(CredentialTypeFormat.W3C_VC)),
            )

        assertTrue(result is Invalid)
    }

    @Test
    fun credentialDesignRecordWithAmbiguousFormatTypeFails() {
        val result =
            credentialDesignRecordValidator(
                credentialDesignRecord(
                    credentialType =
                        CredentialTypeDescriptor(
                            format = CredentialTypeFormat.W3C_VC,
                            type = "EmployeeCredential",
                            vct = "urn:example:employee",
                        ),
                ),
            )

        assertTrue(result is Invalid)
    }

    @Test
    fun emptyTenantIdFails() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "test")),
                        credentialType = sdJwtType("test"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Test")),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun emptyBindingsFails() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = emptyList(),
                        credentialType = sdJwtType("test"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Test")),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun emptyDisplaysFails() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "test")),
                        credentialType = sdJwtType("test"),
                        displays = emptyList(),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun tooManyBindingsFails() {
        val config = CredentialDesignValidationConfig(maxBindingsPerDesign = 2)
        val validator = createCredentialDesignValidator(config)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = (1..3).map { DesignBinding(vct = "vct-$it") },
                        credentialType = sdJwtType("vct-1"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Test")),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun tooManyEntryCodesFails() {
        val config = CredentialDesignValidationConfig(maxEntryCodesPerClaim = 3)
        val validator = createCredentialDesignValidator(config)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "test")),
                        credentialType = sdJwtType("test"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Test")),
                        claims =
                            listOf(
                                ClaimPresentation(
                                    path = listOf(ClaimPathSegment.Property("status")),
                                    labels = emptyList(),
                                    entryCodes = listOf("A", "B", "C", "D"),
                                ),
                            ),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun shortLocaleInDisplayFails() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "test")),
                        credentialType = sdJwtType("test"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "x", name = "Test")),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun emptyDisplayNameFails() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "test")),
                        credentialType = sdJwtType("test"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "")),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun hostedVctPlainStringPasses() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "EmployeeBadge", vctHostingMode = VctHostingMode.HOSTED)),
                        credentialType = sdJwtType("EmployeeBadge"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Employee Badge")),
                    ),
            )
        assertTrue(validator(args) is Valid)
    }

    @Test
    fun hostedVctCanBeDerivedFromCredentialConfigurationId() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings =
                            listOf(
                                DesignBinding(
                                    credentialConfigurationId = "EmployeeBadge",
                                    vctHostingMode = VctHostingMode.HOSTED,
                                ),
                            ),
                        credentialType = sdJwtType("EmployeeBadge"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Employee Badge")),
                    ),
            )
        assertTrue(validator(args) is Valid)
    }

    @Test
    fun externalVctRequiresAbsoluteUri() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "EmployeeBadge", vctHostingMode = VctHostingMode.EXTERNAL)),
                        credentialType = sdJwtType("EmployeeBadge"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "Employee Badge")),
                    ),
            )
        assertTrue(validator(args) is Invalid)
    }

    @Test
    fun registeredVctAcceptsUrnIdentifier() {
        val validator = createCredentialDesignValidator(defaultConfig)
        val args =
            CreateCredentialDesignArgs(
                tenantId = "t1",
                input =
                    CreateCredentialDesignInput(
                        bindings = listOf(DesignBinding(vct = "urn:eudi:pid:1", vctHostingMode = VctHostingMode.REGISTERED)),
                        credentialType = sdJwtType("urn:eudi:pid:1"),
                        displays = listOf(LocalizedCredentialDisplay(locale = "en", name = "EU PID")),
                    ),
            )
        assertTrue(validator(args) is Valid)
    }

    @Test
    fun validIssuerDesignPasses() {
        val validator = createIssuerDesignValidator(defaultConfig)
        val args =
            CreateIssuerDesignArgs(
                tenantId = "t1",
                input =
                    CreateIssuerDesignInput(
                        bindings = listOf(DesignBinding(issuerUri = "https://issuer.example.com")),
                        displays = listOf(EntityLocaleDesign(locale = "en", displayName = "Example Issuer")),
                    ),
            )
        assertTrue(validator(args) is Valid)
    }

    @Test
    fun simpleCardWithNoVisualFieldsFails() {
        val result =
            createRenderVariantValidator(
                CreateRenderVariantArgs(
                    tenantId = "t1",
                    input = CreateRenderVariantInput(kind = RenderVariantKind.SIMPLE_CARD),
                ),
            )
        assertTrue(result is Invalid)
    }

    @Test
    fun simpleCardWithColorPasses() {
        val result =
            createRenderVariantValidator(
                CreateRenderVariantArgs(
                    tenantId = "t1",
                    input = CreateRenderVariantInput(kind = RenderVariantKind.SIMPLE_CARD, backgroundColor = "#FF0000"),
                ),
            )
        assertTrue(result is Valid)
    }

    @Test
    fun svgTemplateWithoutTemplateFails() {
        val result =
            createRenderVariantValidator(
                CreateRenderVariantArgs(
                    tenantId = "t1",
                    input = CreateRenderVariantInput(kind = RenderVariantKind.SVG_TEMPLATE),
                ),
            )
        assertTrue(result is Invalid)
    }

    @Test
    fun resolveRequiresDesignIdOrBinding() {
        val result =
            resolveCredentialDesignValidator(
                ResolveCredentialDesignArgs(
                    tenantId = "t1",
                    input = ResolveCredentialDesignInput(),
                ),
            )
        assertTrue(result is Invalid)
    }

    @Test
    fun resolveWithDesignIdPasses() {
        val result =
            resolveCredentialDesignValidator(
                ResolveCredentialDesignArgs(
                    tenantId = "t1",
                    input = ResolveCredentialDesignInput(designId = kotlin.uuid.Uuid.random()),
                ),
            )
        assertTrue(result is Valid)
    }

    @Test
    fun moduleConfigValidatorRejectsZeroMaxBindings() {
        val config =
            CredentialDesignModuleConfig(
                validation = CredentialDesignValidationConfig(maxBindingsPerDesign = 0),
            )
        assertTrue(moduleConfigValidator(config) is Invalid)
    }

    @Test
    fun moduleConfigValidatorAcceptsDefaults() {
        assertTrue(moduleConfigValidator(CredentialDesignModuleConfig()) is Valid)
    }
}
