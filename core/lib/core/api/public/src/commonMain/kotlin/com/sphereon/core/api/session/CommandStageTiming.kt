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

import com.sphereon.core.api.log.Log
import kotlinx.coroutines.currentCoroutineContext
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.time.TimeSource

/**
 * Stage timing lines for one command execution and everything it runs.
 *
 * A command opts in through [CommandAdapter.stageTimingRoot]. For that execution it opens a
 * [CommandStageTimingScope] and carries it in the coroutine context, so every command and every
 * [commandStage] block that runs inside it reports. The command that opened the scope reports its
 * preflight, interceptor and extension stages; a command nested in it reports its body as one
 * stage. Without a scope nothing is measured and nothing is logged.
 *
 * Every timed stage writes one INFO line when it ends:
 * `COMMAND_STAGE command=<commandId> stage=<name> elapsedMs=<n>`, where `command` is present for
 * the lifecycle stages of a command and ` failed=true` is appended when the stage ended with an
 * exception. The command that opened the scope writes one summary line when it ends:
 * `COMMAND_SUMMARY command=<commandId> totalMs=<n> stagesMs=<n> unaccountedMs=<n>`. Only stages
 * that start while no other stage of the scope is open count towards `stagesMs`, so the counted
 * stages never overlap and `unaccountedMs` is the time no top-level stage covers. Nested stages
 * still write their lines and break a top-level stage down.
 *
 * The lines carry only fixed command ids, fixed stage names and durations: never arguments,
 * bodies, URLs, tokens, principals, tenants or client identifiers. A failed log write is dropped,
 * and the timed block's result and exception pass through unchanged.
 */
object CommandStageLog {
    const val STAGE_TOKEN: String = "COMMAND_STAGE"
    const val SUMMARY_TOKEN: String = "COMMAND_SUMMARY"
    private const val TAG: String = "CommandStage"

    /** Writes a line to the application log at INFO. */
    val logSink: (String) -> Unit = { line -> Log.app().withTag(TAG).info(line) }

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
 * The scope assumes the stages it times run one after another, as the commands of one request do.
 * [finish] writes the summary line with the total since construction.
 */
class CommandStageTimingScope(
    val command: String,
    @PublishedApi internal val sink: (String) -> Unit = CommandStageLog.logSink,
    @PublishedApi internal val timeSource: TimeSource = TimeSource.Monotonic,
) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<CommandStageTimingScope>

    private val started = timeSource.markNow()

    @PublishedApi
    internal var openStages: Int = 0

    @PublishedApi
    internal var stagesMs: Long = 0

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
        val topLevel = openStages == 0
        openStages += 1
        val stageStarted = timeSource.markNow()
        var threw = false
        try {
            return block()
        } catch (failure: Throwable) {
            threw = true
            throw failure
        } finally {
            val elapsedMs = stageStarted.elapsedNow().inWholeMilliseconds
            openStages -= 1
            if (topLevel) stagesMs += elapsedMs
            CommandStageLog.report(sink, CommandStageLog.stageLine(stageCommand, prefix + suffix, elapsedMs, threw))
        }
    }

    /** Writes the summary line for this scope. */
    fun finish(failed: Boolean) {
        CommandStageLog.report(
            sink,
            CommandStageLog.summaryLine(command, started.elapsedNow().inWholeMilliseconds, stagesMs, failed),
        )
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
