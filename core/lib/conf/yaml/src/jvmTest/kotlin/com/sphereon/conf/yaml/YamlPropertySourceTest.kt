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

package com.sphereon.conf.yaml

import com.sphereon.core.api.conf.ConfigLevel
import com.sphereon.core.api.conf.DefaultConfigBinder
import com.sphereon.core.api.conf.DefaultPropertySources
import com.sphereon.core.api.conf.MapPropertySource
import com.sphereon.core.api.conf.ProtectedPropertySourcesResolver
import kotlinx.io.files.Path
import kotlinx.serialization.Serializable
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class YamlPropertySourceTest {
    private val nonexistentPath = Path("/nonexistent")

    private fun testConfigDir(): Path {
        val url =
            this::class.java.classLoader.getResource("config/application.yml")
                ?: error("Test resource config/application.yml not found")
        return Path(
            java.io
                .File(url.toURI())
                .parentFile.absolutePath,
        )
    }

    @Test
    fun loadsFromClasspath() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        assertEquals("localhost", source.getPropertyAsString("database.host"))
        assertEquals("5432", source.getPropertyAsString("database.port"))
        assertEquals("software", source.getPropertyAsString("kms.providers.default.type"))
    }

    @Test
    fun normalizesHyphenatedKeys() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        // pool-size in YAML should be normalized to pool.size
        assertNotNull(
            source.getPropertyAsString("database.pool.size"),
            "Hyphenated YAML key pool-size should be normalized to pool.size",
        )
        assertEquals("10", source.getPropertyAsString("database.pool.size"))
    }

    @Test
    fun profileOverridesBase() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                profile = "production",
                filePrefix = "application",
            )

        // Profile should override base values
        assertEquals("prod-db.example.com", source.getPropertyAsString("database.host"))
        assertEquals("50", source.getPropertyAsString("database.pool.size"))
        // Non-overridden values should still come from base
        assertEquals("5432", source.getPropertyAsString("database.port"))
    }

    @Test
    fun returnsNullForMissingKeys() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        assertNull(source.getPropertyAsString("nonexistent.key"))
        assertFalse(source.hasProperty("nonexistent.key"))
    }

    @Test
    fun hasPropertyReturnsTrueForExistingKeys() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        assertTrue(source.hasProperty("database.host"))
        assertTrue(source.hasProperty("kms.providers.default.type"))
    }

    @Test
    fun usesLowOrder() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        assertEquals(70, source.getOrder())
    }

    @Test
    fun getAllPropertyNamesReturnsBareKeys() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        val names = source.getAllPropertyNames()
        assertTrue(names.contains("database.host"))
        assertTrue(names.contains("database.port"))
        assertTrue(names.contains("kms.providers.default.type"))
        // No sphereon.app prefix
        assertFalse(names.any { it.startsWith("sphereon.") })
    }

    @Test
    fun silentlyIgnoresMissingFiles() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                profile = "nonexistent",
                filePrefix = "nonexistent",
            )

        // Should return empty, not throw
        assertTrue(source.getAllPropertyNames().isEmpty())
    }

    @Test
    fun sourceNameIsCorrect() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        assertEquals("yaml.app", source.getName())
    }

    // --- Scoped file-based YAML tests ---

    @Test
    fun loadsAppFromConfigDir() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = testConfigDir(),
                filePrefix = "application",
            )

        assertEquals("localhost", source.getPropertyAsString("database.host"))
        assertEquals("software", source.getPropertyAsString("kms.providers.default.type"))
    }

    @Test
    fun appProfileOverrideFromConfigDir() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = testConfigDir(),
                profile = "staging",
                filePrefix = "application",
            )

        assertEquals("staging-db.example.com", source.getPropertyAsString("database.host"))
        assertEquals("25", source.getPropertyAsString("database.pool.size"))
        // Non-overridden value from base
        assertEquals("5432", source.getPropertyAsString("database.port"))
    }

    @Test
    fun loadsTenantYaml() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.tenant",
                sourceLevel = ConfigLevel.TENANT,
                configLocation = testConfigDir(),
                filePrefix = "tenant",
                subPath = "tenant/test-tenant",
            )

        assertEquals("tenant-logo.png", source.getPropertyAsString("branding.logo"))
        assertEquals("100", source.getPropertyAsString("feature.max.users"))
    }

    @Test
    fun tenantProfileOverride() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.tenant",
                sourceLevel = ConfigLevel.TENANT,
                configLocation = testConfigDir(),
                profile = "staging",
                filePrefix = "tenant",
                subPath = "tenant/test-tenant",
            )

        // Profile override
        assertEquals("200", source.getPropertyAsString("feature.max.users"))
        // Base value still present
        assertEquals("tenant-logo.png", source.getPropertyAsString("branding.logo"))
    }

    @Test
    fun loadsPrincipalYaml() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.principal",
                sourceLevel = ConfigLevel.PRINCIPAL,
                configLocation = testConfigDir(),
                filePrefix = "principal",
                subPath = "tenant/test-tenant/principal/user-1",
            )

        assertEquals("dark", source.getPropertyAsString("preferences.theme"))
        assertEquals("en", source.getPropertyAsString("preferences.language"))
    }

    @Test
    fun tenantNormalizesHyphenatedKeys() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.tenant",
                sourceLevel = ConfigLevel.TENANT,
                configLocation = testConfigDir(),
                filePrefix = "tenant",
                subPath = "tenant/test-tenant",
            )

        // primary-color should be normalized to primary.color
        assertNotNull(
            source.getPropertyAsString("branding.primary.color"),
            "Hyphenated YAML key primary-color should be normalized to primary.color",
        )
    }

    @Test
    fun shouldLeaveTheLoadedYamlFileDeletable() {
        val configDir = Files.createTempDirectory("yaml-property-source")
        val yamlFile = configDir.resolve("application.yml")
        Files.writeString(yamlFile, "database:\n  host: released.example.com\n")

        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = Path(configDir.toString()),
                filePrefix = "application",
            )

        assertEquals("released.example.com", source.getPropertyAsString("database.host"))
        // Windows refuses to delete a file that an unclosed source still holds open; other platforms
        // delete regardless, so this assertion only bites where the leak is observable.
        assertTrue(Files.deleteIfExists(yamlFile), "the loaded YAML file must be deletable right after loading")
        Files.deleteIfExists(configDir)
    }

    @Test
    fun missingTenantDirReturnsEmpty() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.tenant",
                sourceLevel = ConfigLevel.TENANT,
                configLocation = testConfigDir(),
                filePrefix = "tenant",
                subPath = "tenant/nonexistent-tenant",
            )

        assertTrue(source.getAllPropertyNames().isEmpty())
    }

    // =========== Bracket-Quoted Literal Key Tests ===========

    @Test
    fun bracketQuotedYamlKeysPreserved() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = testConfigDir(),
                filePrefix = "application",
            )

        assertEquals("dc+sd-jwt", source.getPropertyAsString("credentials.[TestCredential].format"))
        assertEquals("test_credential", source.getPropertyAsString("credentials.[TestCredential].scope"))
        assertEquals("dc+sd-jwt", source.getPropertyAsString("credentials.[PID].format"))
        assertEquals("eu_pid", source.getPropertyAsString("credentials.[PID].scope"))
    }

    @Test
    fun bracketKeysInGetAllPropertyNames() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = testConfigDir(),
                filePrefix = "application",
            )

        val names = source.getAllPropertyNames()
        assertTrue(names.contains("credentials.[TestCredential].format"), "Should contain bracket key [TestCredential]")
        assertTrue(names.contains("credentials.[PID].format"), "Should contain bracket key [PID]")
    }

    @Test
    fun bracketKeysViaClasspath() {
        val source =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )

        assertEquals("dc+sd-jwt", source.getPropertyAsString("credentials.[TestCredential].format"))
    }

    @Test
    fun configLevelIsCorrect() {
        val appSource =
            YamlPropertySourceImpl(
                name = "yaml.app",
                sourceLevel = ConfigLevel.APP,
                configLocation = nonexistentPath,
                filePrefix = "application",
            )
        assertEquals(ConfigLevel.APP, appSource.configLevel)

        val tenantSource =
            YamlPropertySourceImpl(
                name = "yaml.tenant",
                sourceLevel = ConfigLevel.TENANT,
                configLocation = testConfigDir(),
                filePrefix = "tenant",
                subPath = "tenant/test-tenant",
            )
        assertEquals(ConfigLevel.TENANT, tenantSource.configLevel)
    }

    @Test
    fun yamlProfileListsReplaceWholeArraysWhileMapsDeepMergeInFileOrder() {
        val directory = Files.createTempDirectory("yaml-list-overlay")
        Files.writeString(
            directory.resolve("application.yml"),
            """
            settings:
              paths: [base-first, base-stale]
              nested:
                left: base-left
                right: base-right
            """.trimIndent(),
        )
        Files.writeString(
            directory.resolve("application-prod.yml"),
            """
            settings:
              paths: [profile-first, profile-stale]
              nested:
                left: profile-left
            """.trimIndent(),
        )
        Files.writeString(
            directory.resolve("application-prod.yaml"),
            """
            settings:
              paths: [last-file-first]
            """.trimIndent(),
        )

        val source = YamlPropertySourceImpl("yaml.app", ConfigLevel.APP, Path(directory.toString()), profile = "prod")

        assertEquals("last-file-first", source.getPropertyAsString("settings.paths[0]"))
        assertNull(source.getPropertyAsString("settings.paths[1]"), "shorter profile list must remove inherited indexed tail")
        assertEquals("profile-left", source.getPropertyAsString("settings.nested.left"))
        assertEquals("base-right", source.getPropertyAsString("settings.nested.right"), "map siblings still deep-merge")
        val lower = MapPropertySource(
            "lower.shape",
            mapOf(
                "settings.paths" to "lower-scalar",
                "settings.paths.child" to "lower-map-child",
                "settings.pathscope" to "same-prefix-sibling",
                "settings.nested.other" to "unrelated-sibling",
            ),
            order = 100,
        )
        val resolver = ProtectedPropertySourcesResolver(DefaultPropertySources().apply { add(source); add(lower) }, ConfigLevel.APP)
        assertNull(resolver.getProperty("settings.paths", String::class), "higher list must shadow a lower scalar at the same root")
        assertNull(resolver.getProperty("settings.paths.child", String::class), "higher list must shadow lower map descendants at its root")
        assertEquals("same-prefix-sibling", resolver.getProperty("settings.pathscope", String::class))
        val bound = DefaultConfigBinder(resolver).getConfig("settings", ProfileListBindingFixture.serializer())
        assertEquals(listOf("last-file-first"), bound?.paths)
        val properties = resolver.getSubProperties(setOf("settings"), stripPrefix = true)
        assertFalse(properties.containsKey("paths"))
        assertFalse(properties.containsKey("paths.child"))
        assertEquals("same-prefix-sibling", properties["pathscope"])
        assertEquals("unrelated-sibling", properties["nested.other"], "a sibling outside the list root remains visible")
        Files.deleteIfExists(directory.resolve("application.yml"))
        Files.deleteIfExists(directory.resolve("application-prod.yml"))
        Files.deleteIfExists(directory.resolve("application-prod.yaml"))
        Files.deleteIfExists(directory)
    }

    @Test
    fun emptyYamlProfileListBindsAsEmptyAndShadowsLowerIndexedValuesEverywhere() {
        val directory = Files.createTempDirectory("yaml-empty-list-overlay")
        Files.writeString(directory.resolve("application.yml"), "settings:\n  paths: [base-path]\n")
        Files.writeString(directory.resolve("application-prod.yml"), "settings:\n  paths: []\n")
        val yaml = YamlPropertySourceImpl("yaml.app", ConfigLevel.APP, Path(directory.toString()), profile = "prod")
        val lower = MapPropertySource(
            "lower.list",
            mapOf(
                "settings.paths[0]" to "lower-zero",
                "settings.paths[1]" to "lower-one",
                "settings.paths.from-map" to "lower-map-child",
            ),
            order = 100,
        )
        val resolver = ProtectedPropertySourcesResolver(DefaultPropertySources().apply { add(yaml); add(lower) }, ConfigLevel.APP)

        assertEquals(emptyList<Any>(), yaml.getProperty("settings.paths", List::class))
        assertEquals(emptyList<Any>(), resolver.getProperty("settings.paths", List::class))
        assertNull(resolver.getProperty("settings.paths[0]", String::class), "single-key lookup must stop at the empty list override")
        assertNull(resolver.getProperty("settings.paths[1]", String::class))
        assertFalse(resolver.containsProperty("settings.paths[0]"))
        val properties = resolver.getSubProperties(setOf("settings"), stripPrefix = true)
        assertEquals(emptyList<Any>(), properties["paths"])
        assertFalse(properties.containsKey("paths[0]"))
        assertFalse(properties.containsKey("paths[1]"))
        assertFalse(properties.containsKey("paths.from.map"))

        val binder = DefaultConfigBinder(resolver)
        val bound = binder.getConfig("settings", EmptyListBindingFixture.serializer())
        assertEquals(emptyList<String>(), bound?.paths, "explicit [] must override the target's non-empty default")

        Files.deleteIfExists(directory.resolve("application.yml"))
        Files.deleteIfExists(directory.resolve("application-prod.yml"))
        Files.deleteIfExists(directory)
    }

    @Test
    fun emptyProtectedListRetainsRootProtectionAndYamlProvenanceWithoutLeakingLowerTails() {
        val directory = Files.createTempDirectory("yaml-protected-empty-list")
        Files.writeString(directory.resolve("application.yml"), "settings:\n  paths: [base-path]\n")
        Files.writeString(directory.resolve("application-prod.yml"), "protected.settings.paths: []\n")
        val yaml = YamlPropertySourceImpl("yaml.app", ConfigLevel.APP, Path(directory.toString()), profile = "prod")
        val lower = MapPropertySource("lower.list", mapOf("settings.paths[0]" to "lower-zero"), order = 100)
        val sources = DefaultPropertySources().apply { add(yaml); add(lower) }
        val appResolver = ProtectedPropertySourcesResolver(sources, ConfigLevel.APP)
        val tenantResolver = ProtectedPropertySourcesResolver(sources, ConfigLevel.TENANT)

        val resolved = appResolver.resolvePropertyWithScope("settings.paths", ConfigLevel.APP)
        assertEquals("yaml.app", resolved?.sourceName)
        assertEquals(ConfigLevel.APP, resolved?.sourceScope)
        assertEquals(emptyList<Any>(), resolved?.rawValue)
        assertTrue(yaml.getProtection("settings.paths")?.isInterpolationProtected == true)
        assertNull(tenantResolver.getProperty("settings.paths[0]", String::class), "protected empty list must still shadow lower indexed values")
        assertFalse(tenantResolver.getSubProperties(setOf("settings"), stripPrefix = true).containsKey("paths[0]"))

        Files.deleteIfExists(directory.resolve("application.yml"))
        Files.deleteIfExists(directory.resolve("application-prod.yml"))
        Files.deleteIfExists(directory)
    }

    @Serializable
    private data class EmptyListBindingFixture(
        val paths: List<String> = listOf("non-empty-default"),
    )

    @Serializable
    private data class ProfileListBindingFixture(
        val paths: List<String> = listOf("non-empty-default"),
    )
}
