/*
 * (c) 2026 Sphereon International B.V.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package com.sphereon.oidf.conformance

import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class OidfSuiteSourceProvenanceTest {
    @field:TempDir
    lateinit var directory: Path

    @Test
    fun acceptsTheCleanLockedCheckout() {
        verifyOidfSuiteSourceDirectory(directory, initializeRepository())
    }

    @Test
    fun rejectsAnotherRevision() {
        initializeRepository()
        val failure = assertFailsWith<IllegalArgumentException> {
            verifyOidfSuiteSourceDirectory(directory, "f".repeat(40))
        }
        assertTrue(failure.message.orEmpty().contains("does not match locked commit"))
    }

    @Test
    fun rejectsModifiedRuntimeFixtures() {
        val revision = initializeRepository()
        Files.writeString(directory.resolve("nginx.conf"), "modified runtime template")
        val failure = assertFailsWith<IllegalArgumentException> {
            verifyOidfSuiteSourceDirectory(directory, revision)
        }
        assertTrue(failure.message.orEmpty().contains("must be clean"))
    }

    @Test
    fun rejectsUntrackedRuntimeInputs() {
        val revision = initializeRepository()
        Files.writeString(directory.resolve("untracked-runtime-input.kt"), "untracked")
        assertFailsWith<IllegalArgumentException> { verifyOidfSuiteSourceDirectory(directory, revision) }
    }

    @Test
    fun rejectsDirectoriesOutsideTheCheckoutRoot() {
        val revision = initializeRepository()
        val child = Files.createDirectory(directory.resolve("child"))
        val failure = assertFailsWith<IllegalArgumentException> {
            verifyOidfSuiteSourceDirectory(child, revision)
        }
        assertTrue(failure.message.orEmpty().contains("checkout root"))
    }

    @Test
    fun rejectsNonGitDirectories() {
        assertFailsWith<IllegalStateException> { verifyOidfSuiteSourceDirectory(directory, "f".repeat(40)) }
    }

    @Test
    fun startupRejectsWrongSourceBeforeCreatingTheDockerStack() {
        initializeRepository()
        val previous = System.getProperty("oidf.suite.dir")
        try {
            System.setProperty("oidf.suite.dir", directory.toString())
            val failure = assertFailsWith<IllegalArgumentException> {
                OidfSuiteEnvironment.start(lock = OidfSuiteLock.load().copy(upstreamCommit = "f".repeat(40)))
            }
            assertTrue(failure.message.orEmpty().contains("does not match locked commit"))
        } finally {
            if (previous == null) System.clearProperty("oidf.suite.dir") else System.setProperty("oidf.suite.dir", previous)
        }
    }

    private fun initializeRepository(): String {
        git("init")
        Files.writeString(directory.resolve("nginx.conf"), "locked runtime template")
        git("add", "--force", "--", "nginx.conf")
        git("commit", "-m", "Pinned suite fixture")
        return git("rev-parse", "HEAD").trim()
    }

    private fun git(vararg arguments: String): String {
        val output = Files.createTempFile("oidf-source-fixture-", ".txt")
        try {
            val process =
                ProcessBuilder(
                    listOf(
                        "git", "-c", "safe.directory=${directory.toString().replace('\\', '/')}",
                        "-c", "user.name=OIDF source fixture", "-c", "user.email=fixture@example.invalid",
                        "-c", "commit.gpgsign=false", "-c", "core.fsmonitor=false",
                        "-c", "core.hooksPath=${directory.resolve(".git/oidf-test-no-hooks")}",
                        "-C", directory.toString(),
                    ) + arguments,
                ).apply {
                    environment().keys.removeIf { it.startsWith("GIT_") }
                }.redirectErrorStream(true).redirectOutput(output.toFile()).start()
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(5, TimeUnit.SECONDS)
                error("Fixture Git command timed out")
            }
            val text = Files.readString(output)
            assertEquals(0, process.exitValue(), text)
            return text
        } finally {
            Files.deleteIfExists(output)
        }
    }
}
