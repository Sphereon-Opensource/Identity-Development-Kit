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
 */

package com.sphereon.core.api.session

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.error.IdkErrorType
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TestTimeSource

class CommandStageTimingTest {
    private val lines = mutableListOf<String>()
    private val sink: (String) -> Unit = { line -> lines += line }

    @Test
    fun configuredCommandRootsAreLimitedToExplicitLabProfiles() {
        val roots = " kms.sign.digest, tenant.admin.register, *, kms.sign.digest "
        val expected = setOf("kms.sign.digest", "tenant.admin.register")
        assertEquals(expected, CommandStageLog.configuredRoots("development", roots))
        assertEquals(expected, CommandStageLog.configuredRoots("test", roots))
        assertEquals(emptySet(), CommandStageLog.configuredRoots("production", roots))
        assertEquals(emptySet(), CommandStageLog.configuredRoots("container", roots))
        assertEquals(emptySet(), CommandStageLog.configuredRoots(null, roots))
        assertEquals(emptySet(), CommandStageLog.configuredRoots("development", null))
    }

    @Test
    fun stageAndSummaryLinesCarryOnlyFixedFields() {
        assertEquals("COMMAND_STAGE stage=work elapsedMs=4", CommandStageLog.stageLine(null, "work", 4, failed = false))
        assertEquals(
            "COMMAND_STAGE command=test.stage.nested stage=before.alpha elapsedMs=2 failed=true",
            CommandStageLog.stageLine("test.stage.nested", "before.alpha", 2, failed = true),
        )
        assertEquals(
            "COMMAND_SUMMARY command=test.stage.root totalMs=9 stagesMs=7 unaccountedMs=2",
            CommandStageLog.summaryLine("test.stage.root", 9, 7, failed = false),
        )
        assertEquals(
            "COMMAND_SUMMARY command=test.stage.root totalMs=3 stagesMs=3 unaccountedMs=0 failed=true",
            CommandStageLog.summaryLine("test.stage.root", 3, 3, failed = true),
        )
    }

    @Test
    fun summaryCountsOnlyTopLevelStages() {
        val time = TestTimeSource()
        val scope = CommandStageTimingScope("test.stage.root", sink, time)

        scope.stage(null, "outer", "") {
            time += 3.milliseconds
            scope.stage("test.stage.nested", "inner", "") { time += 2.milliseconds }
        }
        time += 1.milliseconds
        scope.finish(failed = false)

        assertEquals(
            listOf(
                "COMMAND_STAGE command=test.stage.nested stage=inner elapsedMs=2",
                "COMMAND_STAGE stage=outer elapsedMs=5",
                "COMMAND_SUMMARY command=test.stage.root totalMs=6 stagesMs=5 unaccountedMs=1",
            ),
            lines,
        )
    }

    @Test
    fun overlappingStagesCountTheirUnionWhenTheFirstFinishesEarlier() = runTest {
        val time = TestTimeSource()
        val scope = CommandStageTimingScope("test.stage.root", sink, time)
        val firstDone = CompletableDeferred<Unit>()
        val secondDone = CompletableDeferred<Unit>()
        val first = async(start = CoroutineStart.UNDISPATCHED) {
            scope.stage(null, "first", "") {
                time += 2.milliseconds
                firstDone.await()
            }
        }
        val second = async(start = CoroutineStart.UNDISPATCHED) {
            scope.stage(null, "second", "") {
                time += 3.milliseconds
                secondDone.await()
            }
        }
        firstDone.complete(Unit)
        first.await()
        time += 2.milliseconds
        secondDone.complete(Unit)
        second.await()
        scope.finish(failed = false)

        assertEquals(
            listOf(
                "COMMAND_STAGE stage=first elapsedMs=5",
                "COMMAND_STAGE stage=second elapsedMs=5",
                "COMMAND_SUMMARY command=test.stage.root totalMs=7 stagesMs=7 unaccountedMs=0",
            ),
            lines,
        )
    }

    @Test
    fun throwingStageLogsFailedRethrowsTheSameExceptionAndTheSummaryStillPrints() {
        val time = TestTimeSource()
        val scope = CommandStageTimingScope("test.stage.root", sink, time)
        val failure = IllegalStateException("boom")

        val thrown =
            try {
                scope.stage(null, "work", "") {
                    time += 4.milliseconds
                    throw failure
                }
            } catch (caught: IllegalStateException) {
                caught
            }
        scope.finish(failed = true)

        assertSame(failure, thrown)
        assertEquals(
            listOf(
                "COMMAND_STAGE stage=work elapsedMs=4 failed=true",
                "COMMAND_SUMMARY command=test.stage.root totalMs=4 stagesMs=4 unaccountedMs=0 failed=true",
            ),
            lines,
        )
    }

    @Test
    fun failingSinkNeverFailsTheTimedWork() {
        val scope = CommandStageTimingScope("test.stage.root", { throw IllegalStateException("sink down") })

        assertEquals("done", scope.stage(null, "work", "") { "done" })
        scope.finish(failed = false)
    }

    @Test
    fun commandStageOutsideAScopeOnlyRunsTheBlock() =
        runTest {
            assertNull(currentCoroutineContext()[CommandStageTimingScope])
            assertEquals("done", commandStage("work") { "done" })
            val failure = IllegalArgumentException("boom")
            val thrown =
                try {
                    commandStage("work") { throw failure }
                } catch (caught: IllegalArgumentException) {
                    caught
                }
            assertSame(failure, thrown)
        }

    @Test
    fun commandOutsideAScopeTakesThePlainPath() =
        runTest {
            val calls = mutableListOf<String>()
            val command =
                StageTestCommand(
                    id = "test.stage.plain",
                    chain = chainOf(recordingInterceptor("alpha", 10, calls), recordingInterceptor("beta", 20, calls)),
                    recorder = sink,
                    onExecute = { calls += "body" },
                )

            assertEquals("test.stage.plain", command.execute(Unit).value)
            assertEquals(
                listOf("before:alpha", "before:beta", "body", "after:beta", "after:alpha"),
                calls,
            )

            // Coroutine stack-trace recovery may copy an exception that crosses a context switch,
            // so the propagated failure is compared by type and message.
            val throwing =
                StageTestCommand(
                    id = "test.stage.plain",
                    chain = chainOf(recordingInterceptor("alpha", 10, calls)),
                    recorder = sink,
                    onExecute = { throw IllegalStateException("body failed") },
                )
            val thrown =
                try {
                    throwing.execute(Unit)
                    fail("the body exception must propagate")
                } catch (caught: IllegalStateException) {
                    caught
                }

            assertEquals("body failed", thrown.message)
            assertTrue(lines.isEmpty(), "no line outside a timing scope: $lines")
        }

    @Test
    fun nestedCommandReportsItsBodyAndTotalWithItsOwnCommandId() =
        runTest {
            val time = TestTimeSource()
            val scope = CommandStageTimingScope("test.stage.root", sink, time)
            val nested =
                StageTestCommand(
                    id = "test.stage.nested",
                    chain = chainOf(recordingInterceptor("alpha", 10, mutableListOf())),
                    onExecute = { time += 5.milliseconds },
                )

            withContext(scope) {
                scope.stage(null, "root-work", "") { nested.execute(Unit) }
            }
            scope.finish(failed = false)

            assertEquals(
                listOf(
                    "COMMAND_STAGE command=test.stage.nested stage=body elapsedMs=5",
                    "COMMAND_STAGE command=test.stage.nested stage=total elapsedMs=5",
                    "COMMAND_STAGE stage=root-work elapsedMs=5",
                    "COMMAND_SUMMARY command=test.stage.root totalMs=5 stagesMs=5 unaccountedMs=0",
                ),
                lines,
            )
        }

    @Test
    fun rootCommandOpensTheScopeOnlyForItsOwnExecution() =
        runTest {
            val nested =
                StageTestCommand(
                    id = "test.stage.nested",
                    chain = chainOf(recordingInterceptor("alpha", 10, mutableListOf())),
                )
            val root =
                StageTestCommand(
                    id = "test.stage.root",
                    chain = chainOf(recordingInterceptor("alpha", 10, mutableListOf())),
                    recorder = sink,
                    timingRoot = "test.stage.root",
                    onExecute = {
                        assertEquals("test.stage.root", currentCoroutineContext()[CommandStageTimingScope]?.command)
                        nested.execute(Unit)
                    },
                )

            assertEquals("test.stage.root", root.execute(Unit).value)
            assertNull(currentCoroutineContext()[CommandStageTimingScope])
            val afterRoot = lines.toList()
            nested.execute(Unit)

            assertEquals(afterRoot, lines, "a command started outside the root's execution gets no scope")
            assertTrue(lines.any { it.startsWith("COMMAND_STAGE command=test.stage.nested stage=body ") })
            assertTrue(lines.any { it.startsWith("COMMAND_STAGE command=test.stage.root stage=before.alpha ") })
            assertTrue(lines.none { it.startsWith("COMMAND_STAGE command=test.stage.root stage=body ") })
            assertEquals(
                listOf("body", "total"),
                lines
                    .filter { it.startsWith("COMMAND_STAGE command=test.stage.nested ") }
                    .map { it.substringAfter("stage=").substringBefore(' ') },
                "a nested command reports its body and total without individual interceptor stages",
            )
            assertTrue(lines.any { it.startsWith("COMMAND_STAGE command=test.stage.root stage=preflight ") })
            assertTrue(lines.any { it.startsWith("COMMAND_STAGE command=test.stage.root stage=context.alpha ") })
            assertTrue(lines.any { it.startsWith("COMMAND_STAGE command=test.stage.root stage=after.alpha ") })
            assertTrue(lines.last().startsWith("COMMAND_SUMMARY command=test.stage.root totalMs="))
            assertEquals(1, lines.count { it.startsWith("COMMAND_SUMMARY ") })
            lines.forEach { line -> assertTrue(LINE_FORMAT.matches(line), "unexpected line format: $line") }
        }

    @Test
    fun rootSummaryPrintsWhenTheBodyThrows() =
        runTest {
            val root =
                StageTestCommand(
                    id = "test.stage.root",
                    chain = chainOf(),
                    recorder = sink,
                    timingRoot = "test.stage.root",
                    onExecute = { throw IllegalStateException("body failed") },
                )

            val thrown =
                try {
                    root.execute(Unit)
                    fail("the body exception must propagate")
                } catch (caught: IllegalStateException) {
                    caught
                }

            assertEquals("body failed", thrown.message)
            assertTrue(lines.last().startsWith("COMMAND_SUMMARY command=test.stage.root "))
            assertTrue(lines.last().endsWith(" failed=true"))
        }

    @Test
    fun throwingInterceptorStageLogsFailedAndKeepsTheDenial() =
        runTest {
            val broken =
                object : CommandLifecycleInterceptor {
                    override val name: String = "broken"

                    override suspend fun beforeExecute(
                        context: CommandExecutionContext,
                        args: Any,
                    ): InterceptorVerdict = throw IllegalStateException("interceptor failed")
                }
            val root =
                StageTestCommand(
                    id = "test.stage.root",
                    chain = chainOf(broken),
                    recorder = sink,
                    timingRoot = "test.stage.root",
                )

            val result = root.execute(Unit)

            assertTrue(result.isErr)
            assertTrue(
                lines.any {
                    it.startsWith("COMMAND_STAGE command=test.stage.root stage=before.broken elapsedMs=") &&
                        it.endsWith(" failed=true")
                },
                "the failed interceptor stage is reported: $lines",
            )
            assertTrue(lines.none { it.contains("stage=body ") }, "a denied command runs no body: $lines")
        }

    private companion object {
        val LINE_FORMAT =
            Regex(
                "^(COMMAND_STAGE( command=[a-z0-9.-]+)? stage=[a-z0-9.-]+ elapsedMs=[0-9]+( failed=true)?" +
                    "|COMMAND_SUMMARY command=[a-z0-9.-]+ totalMs=[0-9]+ stagesMs=[0-9]+ unaccountedMs=-?[0-9]+( failed=true)?)$",
            )
    }
}

private fun chainOf(vararg interceptors: CommandLifecycleInterceptor): CommandLifecycleInterceptorChain =
    object : CommandLifecycleInterceptorChain {
        override val interceptors: List<CommandLifecycleInterceptor> = interceptors.toList()
    }

private fun recordingInterceptor(
    name: String,
    order: Int,
    calls: MutableList<String>,
): CommandLifecycleInterceptor =
    object : CommandLifecycleInterceptor {
        override val name: String = name
        override val order: Int = order

        override suspend fun beforeExecute(
            context: CommandExecutionContext,
            args: Any,
        ): InterceptorVerdict {
            calls += "before:$name"
            return InterceptorVerdict.Continue
        }

        override suspend fun afterExecute(
            context: CommandExecutionContext,
            args: Any,
            result: IdkResult<Any, IdkErrorType>?,
            denied: InterceptorVerdict.Deny?,
            durationMs: Long,
        ) {
            calls += "after:$name"
        }
    }

private class StageTestCommand(
    id: String,
    chain: CommandLifecycleInterceptorChain,
    private val recorder: (String) -> Unit = {},
    private val timingRoot: String? = null,
    private val onExecute: suspend () -> Unit = {},
) : CommandAdapter<Unit, String, IdkError>(
        id = id,
        interceptorChain = chain,
    ) {
    override fun stageTimingRoot(args: Any): String? = timingRoot

    override val stageTimingSink: (String) -> Unit get() = recorder

    override suspend fun doExecute(
        args: Unit,
        applyDuring: (Unit) -> Unit,
    ): IdkResult<String, IdkError> {
        applyDuring(args)
        onExecute()
        return IdkResult.ok(id)
    }
}
