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

import com.sphereon.core.api.conf.Env
import com.sphereon.core.api.log.Log
import kotlinx.atomicfu.atomic
import kotlinx.atomicfu.locks.SynchronizedObject
import kotlinx.atomicfu.locks.synchronized
import kotlinx.coroutines.currentCoroutineContext
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * Stage timing lines for one command execution and everything it runs.
 *
 * A command opts in through [CommandAdapter.stageTimingRoot]. For that execution it opens a
 * [CommandStageTimingScope] and carries it in the coroutine context, so every command and every
 * [commandStage] block that runs inside it reports. The command that opened the scope reports its
 * preflight, interceptor and extension stages. A nested command reports its total and body
 * durations. Without a scope nothing is measured and nothing is logged.
 *
 * Every timed stage writes one INFO line when it ends:
 * `COMMAND_STAGE command=<commandId> stage=<name> elapsedMs=<n>`, where `command` is present for
 * the lifecycle stages of a command and ` failed=true` is appended when the stage ended with an
 * exception. The command that opened the scope writes one summary line when it ends:
 * `COMMAND_SUMMARY command=<commandId> totalMs=<n> stagesMs=<n> unaccountedMs=<n>`. Overlapping
 * stages count towards `stagesMs` once. Nested and concurrent stages still write their own lines.
 *
 * Lines carry command ids, stage names, durations and a process-local timing id. A failed log
 * write is dropped, and the timed block's result and exception pass through unchanged.
 */
object CommandStageLog {
    const val STAGE_TOKEN: String = "COMMAND_STAGE"
    const val SUMMARY_TOKEN: String = "COMMAND_SUMMARY"
    private const val TAG: String = "CommandStage"
    private val commandIdPattern by lazy { Regex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$") }
    private val executionSequence = atomic(0L)
    private val enabledRoots by lazy {
        configuredRoots(Env.get("APP_PROFILE"), Env.get("SPHEREON_COMMAND_TIMING_ROOTS"))
    }

    internal fun configuredRoots(profile: String?, roots: String?): Set<String> =
        if (profile == "development" || profile == "test") {
            roots.orEmpty().split(',').map(String::trim).filter(commandIdPattern::matches).toSet()
        } else {
            emptySet()
        }

    /** Explicit deployment opt-in is accepted only on the development and test profiles. */
    fun isEnabledFor(command: String): Boolean = command in enabledRoots

    /** Writes a line to the application log at INFO. */
    val logSink: (String) -> Unit = { line -> Log.app().withTag(TAG).info(line) }

    internal fun executionLogSink(): (String) -> Unit {
        val timingId = executionSequence.incrementAndGet()
        return { line -> logSink("$line timingId=$timingId") }
    }

    fun stageLine(
        command: String?,
        stage: String,
        elapsedMs: Long,
        failed: Boolean,
    ): String =
        buildString {
            append(STAGE_TOKEN)
            if (command != null) append(" command=").append(command)
            append(" stage=").append(stage).append(" elapsedMs=").append(elapsedMs)
            if (failed) append(" failed=true")
        }

    fun summaryLine(
        command: String,
        totalMs: Long,
        stagesMs: Long,
        failed: Boolean,
    ): String =
        buildString {
            append(SUMMARY_TOKEN).append(" command=").append(command)
            append(" totalMs=").append(totalMs).append(" stagesMs=").append(stagesMs)
            append(" unaccountedMs=").append(totalMs - stagesMs)
            if (failed) append(" failed=true")
        }

    /** Hands [line] to [sink]; a sink failure is dropped so timing never fails the timed work. */
    fun report(
        sink: (String) -> Unit,
        line: String,
    ) {
        try {
            sink(line)
        } catch (_: Throwable) {
            // Stage timing is best effort.
        }
    }
}

/**
 * The stage timing of one command execution, carried in the coroutine context of that execution.
 *
 * [finish] writes the summary line with the total since construction. The stage counters cover
 * the union of time spent in stages, including concurrent work.
 */
class CommandStageTimingScope(
    val command: String,
    @PublishedApi internal val sink: (String) -> Unit = CommandStageLog.logSink,
    @PublishedApi internal val timeSource: TimeSource = TimeSource.Monotonic,
) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<CommandStageTimingScope>

    private val started = timeSource.markNow()
    private val stageLock = SynchronizedObject()
    private var coveredSince: TimeMark? = null

    @PublishedApi
    internal var openStages: Int = 0

    @PublishedApi
    internal var stagesMs: Long = 0

    @PublishedApi
    internal fun beginStage(): TimeMark = synchronized(stageLock) {
        val mark = timeSource.markNow()
        if (openStages++ == 0) coveredSince = mark
        mark
    }

    @PublishedApi
    internal fun endStage(mark: TimeMark): Long = synchronized(stageLock) {
        val elapsedMs = mark.elapsedNow().inWholeMilliseconds
        if (--openStages == 0) {
            coveredSince?.let { stagesMs += it.elapsedNow().inWholeMilliseconds }
            coveredSince = null
        }
        elapsedMs
    }

    /**
     * Runs [block] as the stage `prefix + suffix` of [stageCommand] and writes its line when it
     * ends. The name is only built when the line is written. The result and any exception of
     * [block] pass through unchanged; an exception is logged with `failed=true`.
     */
    inline fun <T> stage(
        stageCommand: String?,
        prefix: String,
        suffix: String,
        block: () -> T,
    ): T {
        val stageStarted = beginStage()
        var threw = false
        try {
            return block()
        } catch (failure: Throwable) {
            threw = true
            throw failure
        } finally {
            val elapsedMs = endStage(stageStarted)
            CommandStageLog.report(sink, CommandStageLog.stageLine(stageCommand, prefix + suffix, elapsedMs, threw))
        }
    }

    /** Writes the summary line for this scope. */
    fun finish(failed: Boolean) {
        val line = synchronized(stageLock) {
            CommandStageLog.summaryLine(command, started.elapsedNow().inWholeMilliseconds, stagesMs, failed)
        }
        CommandStageLog.report(sink, line)
    }

    override fun toString(): String = "CommandStageTimingScope($command)"
}

/**
 * Runs [block] as the stage [stage] of the current timing scope. Without a scope in the coroutine
 * context it only runs [block]: one context lookup, nothing measured and nothing logged.
 */
suspend inline fun <T> commandStage(
    stage: String,
    block: () -> T,
): T {
    val scope = currentCoroutineContext()[CommandStageTimingScope] ?: return block()
    return scope.stage(null, stage, "", block)
}

/** [block] alone without a scope, else the lifecycle stage `prefix + suffix` of [command]. */
internal inline fun <T> CommandStageTimingScope?.lifecycleStage(
    command: String,
    prefix: String,
    suffix: String,
    block: () -> T,
): T = if (this == null) block() else stage(command, prefix, suffix, block)
