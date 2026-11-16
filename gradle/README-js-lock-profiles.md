# IDK Kotlin/JS package-lock profiles

IDK keeps the checked-in default `kotlin-js-store` locks for Maven-resolved builds. The root
`SPHEREON_BUILD_PROFILE=forms` route remains separate and unchanged. When using source-substituted
IDK packs, opt in to isolated locks with `IDK_JS_LOCK_PROFILE=local-source`.

The `local-source` profile requires a non-empty, known `IDK_LOCAL_PACKS` list and full Gradle
configuration with configure-on-demand disabled. Each root computes its lock directory eagerly
during configuration from a canonical SHA-256 descriptor containing that root's evaluated
`allprojects` paths, actual included-build identities, normalized `IDK_LOCAL_PACKS` and
`WORKSPACE_SOURCE_MODULES` selections, the effective `SPHEREON_BUILD_PROFILE`, `kmp.targets`, and
the XCFramework inclusion flag. This key is available while Kotlin/JS configures package-lock
tasks; it does not depend on a task output. Settings files are not parsed to reconstruct graph
metadata. Task names, session IDs, checkout paths and timestamps do not enter the key. Unknown
profile or pack names, a mismatch between the umbrella build's selected packs and its actual
included builds, unsupported nested builds, the Forms profile combination, and
malformed workspace module names or configure-on-demand fail before a lock is selected.

To upgrade locks for a source composition, submit one coordinator request with the exact explicit
environment (`IDK_JS_LOCK_PROFILE=local-source`, `IDK_LOCAL_PACKS`, and the intended
`WORKSPACE_SOURCE_MODULES` state), full configuration enabled, and the Kotlin package-lock task
selected in every configured root that owns a JS package. Review the generated files under each
root's `kotlin-js-store/source-composition/<sha256>/` directory. Do not copy a source-composition
lock over a checked-in default or Forms lock: each describes a different dependency graph.

The helper checks stable ordering, root/profile/target separation, project graph identity,
included-build identity, and the absence of checkout paths during configuration. The directory key
is computed eagerly and does not depend on a task action or task output, keeping the Kotlin/npm
lock lifecycle compatible with Gradle configuration cache.
