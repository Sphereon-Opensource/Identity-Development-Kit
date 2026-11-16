@file:Suppress("UnstableApiUsage")

import java.security.MessageDigest
import java.util.Base64
import org.gradle.api.GradleException

val idkJsLockProfileRaw = System.getenv("IDK_JS_LOCK_PROFILE")
val idkJsLockProfile = idkJsLockProfileRaw?.trim()?.lowercase()
val allowedIdkPacks = setOf("core", "platform", "infra", "identity-security", "protocols", "wallet-lib")

fun parseSelection(raw: String?): List<String>? = raw?.split(',')
    ?.map(String::trim)
    ?.filter(String::isNotEmpty)
    ?.distinct()
    ?.sorted()

fun encodedList(values: Collection<String>): String = values.distinct().sorted()
    .joinToString(",") { value -> Base64.getUrlEncoder().withoutPadding().encodeToString(value.encodeToByteArray()) }

fun selectionDescriptor(raw: String?): String = if (raw == null) {
    "unset"
} else {
    "set:${encodedList(parseSelection(raw).orEmpty())}"
}

fun invalidWorkspaceSelection(raw: String?): String? {
    val invalid = parseSelection(raw).orEmpty().filterNot { module ->
        module.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]*"))
    }
    return if (invalid.isEmpty()) null else invalid.joinToString()
}

fun localSourceProfileError(
    rawProfile: String?,
    rawPacks: String?,
    effectiveBuildProfile: String?,
    configureOnDemand: Boolean,
): String? {
    if (rawProfile == null) return null
    if (rawProfile.trim().lowercase() != "local-source") {
        return "Unsupported IDK_JS_LOCK_PROFILE '$rawProfile'. Allowed: local-source"
    }
    val packs = parseSelection(rawPacks).orEmpty()
    val unknownPacks = packs.filterNot(allowedIdkPacks::contains)
    if (unknownPacks.isNotEmpty()) return "Unknown IDK_LOCAL_PACKS entries for local-source lock profile: ${unknownPacks.joinToString()}"
    if (packs.isEmpty()) return "IDK_JS_LOCK_PROFILE=local-source requires a non-empty IDK_LOCAL_PACKS selection"
    if (configureOnDemand) return "IDK_JS_LOCK_PROFILE=local-source requires full configuration; disable configure-on-demand"
    if (effectiveBuildProfile?.trim()?.lowercase() == "forms") {
        return "IDK_JS_LOCK_PROFILE=local-source cannot be combined with SPHEREON_BUILD_PROFILE=forms"
    }
    return null
}

fun idkGraphDescriptor(
    rootKind: String,
    configuredPacks: Collection<String>,
    workspaceSelection: String?,
    effectiveBuildProfile: String?,
    kmpTargets: Collection<String>,
    buildXcFrameworks: Boolean,
    includedBuilds: Collection<String>,
    rootModules: Collection<String>,
): String = buildString {
    appendLine("format=idk-js-lock-source-composition-v2")
    appendLine("root=$rootKind")
    appendLine("selected-packs=${encodedList(configuredPacks)}")
    appendLine("workspace-source-modules=${selectionDescriptor(workspaceSelection)}")
    appendLine("sphereon-build-profile=${effectiveBuildProfile?.ifEmpty { "unset" } ?: "unset"}")
    appendLine("kmp-targets=${encodedList(kmpTargets)}")
    appendLine("build-xcframeworks=$buildXcFrameworks")
    appendLine("included-builds=${encodedList(includedBuilds)}")
    appendLine("root-modules=${encodedList(rootModules)}")
}

fun idkDescriptorSha256(value: String): String = MessageDigest.getInstance("SHA-256")
    .digest(value.encodeToByteArray())
    .joinToString("") { byte -> (byte.toInt() and 0xff).toString(16).padStart(2, '0') }

val effectiveBuildProfile = (System.getenv("SPHEREON_BUILD_PROFILE")
    ?: System.getProperty("sphereon.build.profile"))?.trim()?.lowercase()
val configuredPacks = parseSelection(System.getenv("IDK_LOCAL_PACKS")).orEmpty()
val workspaceSelectionRaw = System.getenv("WORKSPACE_SOURCE_MODULES")
val profileError = localSourceProfileError(
    idkJsLockProfileRaw,
    System.getenv("IDK_LOCAL_PACKS"),
    effectiveBuildProfile,
    gradle.startParameter.isConfigureOnDemand,
)
if (profileError != null) throw GradleException(profileError)

if (idkJsLockProfile == "local-source") {
    val invalidWorkspaceModules = invalidWorkspaceSelection(workspaceSelectionRaw)
    if (invalidWorkspaceModules != null) {
        throw GradleException("Invalid WORKSPACE_SOURCE_MODULES entries for the IDK local-source lock profile: $invalidWorkspaceModules")
    }
    val rootKind = if (rootProject.file("gradle/idk-local-packs.gradle.kts").isFile) "idk-root" else rootProject.projectDir.name
    if (rootKind != "idk-root" && rootKind !in allowedIdkPacks) {
        throw GradleException("Unsupported IDK lock root '$rootKind'")
    }

    val kmpTargets = (System.getProperty("kmp.targets") ?: "jvm")
        .split(',').map { it.trim().lowercase() }.filter(String::isNotEmpty).toSet().sorted()
    val buildXcFrameworks = System.getenv("BUILD_XCFRAMEWORKS")?.let { value ->
        value.equals("true", ignoreCase = true) || value == "1"
    } ?: false

    // This lock key is available during configuration, when Kotlin/JS determines
    // package-lock task dependencies. Use the current evaluated Gradle project and
    // composite-build graphs directly; source settings are never parsed here.
    val rootModules = rootProject.allprojects
        .filter { it.path != ":" }
        .map { it.path.removePrefix(":") }
        .distinct()
        .sorted()
    val includedBuilds = gradle.includedBuilds.map { it.name }.distinct().sorted()
    val unsupportedBuilds = includedBuilds.filterNot { name ->
        name.startsWith("idk-") && name.removePrefix("idk-") in allowedIdkPacks
    }
    if (unsupportedBuilds.isNotEmpty()) {
        throw GradleException("IDK local-source profile found unsupported included builds: ${unsupportedBuilds.joinToString()}")
    }
    val actualIncludedPacks = includedBuilds.map { it.removePrefix("idk-") }.sorted()
    if (rootKind == "idk-root" && actualIncludedPacks != configuredPacks) {
        throw GradleException(
            "IDK local-source pack selection mismatch: IDK_LOCAL_PACKS selects ${configuredPacks.joinToString()}, Gradle configured ${actualIncludedPacks.joinToString()}",
        )
    }
    if (rootKind != "idk-root" && actualIncludedPacks.any { it !in configuredPacks }) {
        throw GradleException(
            "IDK local-source nested build graph contains packs outside IDK_LOCAL_PACKS: ${actualIncludedPacks.filterNot(configuredPacks::contains).joinToString()}",
        )
    }

    val canonicalDescriptor = idkGraphDescriptor(
        rootKind,
        configuredPacks,
        workspaceSelectionRaw,
        effectiveBuildProfile,
        kmpTargets,
        buildXcFrameworks,
        includedBuilds,
        rootModules,
    )
    val lockKey = idkDescriptorSha256(canonicalDescriptor)
    val lockDirectory = "kotlin-js-store/source-composition/$lockKey"
    rootProject.extensions.extraProperties.set("idkJsLockProfileLockDirectory", lockDirectory)

    // Validate key invariants during configuration. Keeping this eager avoids
    // task actions capturing the applied script under Gradle configuration cache.
    check(localSourceProfileError("unknown", "core", null, false) != null) { "Unknown profiles must be rejected" }
    check(localSourceProfileError("local-source", "unknown-pack", null, false) != null) { "Unknown packs must be rejected" }
    check(localSourceProfileError("local-source", "", null, false) != null) { "An empty source-pack selection must be rejected" }
    check(localSourceProfileError("local-source", "core", "forms", false) != null) { "The Forms lock route must remain separate" }
    check(localSourceProfileError("local-source", "core", null, true) != null) { "Configure-on-demand must be rejected" }
    check(localSourceProfileError("local-source", "core", null, false) == null) { "The supported profile input should be accepted" }
    check(selectionDescriptor(null) != selectionDescriptor("")) { "Unset and explicitly empty workspace selections must differ" }
    check(selectionDescriptor("core,protocols") == selectionDescriptor("protocols,core,core")) {
        "Workspace selection order and duplicates must not change the key"
    }
    check(invalidWorkspaceSelection("core,lib-forms") == null) { "Valid workspace module names should be accepted" }
    check(invalidWorkspaceSelection("core,not a module") != null) { "Malformed workspace module names must be rejected" }
    check(idkDescriptorSha256(canonicalDescriptor) == lockKey) { "Source-composition lock key is not deterministic" }
    check(
        canonicalDescriptor == idkGraphDescriptor(
            rootKind, configuredPacks.reversed(), workspaceSelectionRaw, effectiveBuildProfile,
            kmpTargets.reversed(), buildXcFrameworks, includedBuilds.reversed(), rootModules.reversed(),
        ),
    ) { "Evaluated project and included-build ordering must not change the descriptor" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            "different-root", configuredPacks, workspaceSelectionRaw, effectiveBuildProfile,
            kmpTargets, buildXcFrameworks, includedBuilds, rootModules,
        )) != lockKey,
    ) { "The key must include root identity" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            rootKind, configuredPacks, "", effectiveBuildProfile,
            kmpTargets, buildXcFrameworks, includedBuilds, rootModules,
        )) != lockKey,
    ) { "The key must include normalized workspace module selection" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            rootKind, configuredPacks + "different-pack", workspaceSelectionRaw, effectiveBuildProfile,
            kmpTargets, buildXcFrameworks, includedBuilds, rootModules,
        )) != lockKey,
    ) { "The key must include the selected source packs" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            rootKind, configuredPacks, workspaceSelectionRaw, "different-profile",
            kmpTargets, buildXcFrameworks, includedBuilds, rootModules,
        )) != lockKey,
    ) { "The key must include the build profile" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            rootKind, configuredPacks, workspaceSelectionRaw, effectiveBuildProfile,
            listOf("different-target"), buildXcFrameworks, includedBuilds, rootModules,
        )) != lockKey,
    ) { "The key must include the KMP target graph" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            rootKind, configuredPacks, workspaceSelectionRaw, effectiveBuildProfile,
            kmpTargets, !buildXcFrameworks, includedBuilds, rootModules,
        )) != lockKey,
    ) { "The key must include the XCFramework selection" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            rootKind, configuredPacks, workspaceSelectionRaw, effectiveBuildProfile,
            kmpTargets, buildXcFrameworks, includedBuilds + "idk-different-pack", rootModules,
        )) != lockKey,
    ) { "The key must include actual included-build identities" }
    check(
        idkDescriptorSha256(idkGraphDescriptor(
            rootKind, configuredPacks, workspaceSelectionRaw, effectiveBuildProfile,
            kmpTargets, buildXcFrameworks, includedBuilds, rootModules + "changed-project",
        )) != lockKey,
    ) { "The key must include the evaluated project graph" }
    check(!canonicalDescriptor.contains(rootProject.projectDir.absolutePath)) { "Absolute checkout paths must not enter the key" }
}
