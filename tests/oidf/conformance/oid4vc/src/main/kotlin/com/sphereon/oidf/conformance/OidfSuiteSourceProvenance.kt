/*
 * (c) 2026 Sphereon International B.V.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package com.sphereon.oidf.conformance

import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

/** Verifies the checkout before its templates or nginx configuration enter a suite run. */
internal fun verifyOidfSuiteSourceDirectory(directory: Path, upstreamCommit: String) {
    val source = directory.toRealPath()
    val root = Path.of(oidfSourceGit(source, "rev-parse", "--show-toplevel").trim()).toRealPath()
    require(root == source) { "OIDF suite source must identify the Git checkout root" }
    val actualCommit = oidfSourceGit(source, "rev-parse", "HEAD").trim()
    require(actualCommit == upstreamCommit) {
        "OIDF suite source HEAD $actualCommit does not match locked commit $upstreamCommit"
    }
    val changes = oidfSourceGit(source, "status", "--porcelain", "--untracked-files=all")
    require(changes.isBlank()) { "OIDF suite source checkout must be clean before runtime fixtures are read" }
}

private fun oidfSourceGit(directory: Path, vararg arguments: String): String {
    val output = Files.createTempFile("oidf-source-provenance-", ".txt")
    try {
        val process =
            ProcessBuilder(
                listOf(
                    "git", "--no-optional-locks",
                    "-c", "safe.directory=${directory.toString().replace('\\', '/')}",
                    "-c", "core.fsmonitor=false",
                    "-C", directory.toString(),
                ) + arguments,
            ).apply {
                environment().keys.removeIf { it.startsWith("GIT_") }
                environment()["GIT_NO_REPLACE_OBJECTS"] = "1"
            }.redirectErrorStream(true)
                .redirectOutput(output.toFile())
                .start()
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            process.waitFor(5, TimeUnit.SECONDS)
            error("Timed out verifying OIDF suite source provenance")
        }
        check(process.exitValue() == 0) { "Git could not verify the OIDF suite source checkout" }
        check(Files.size(output) <= 1024 * 1024) { "OIDF source provenance output exceeded its limit" }
        return Files.readString(output)
    } finally {
        Files.deleteIfExists(output)
    }
}
