/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction

import com.sphereon.core.api.log.Log
import kotlin.time.TimeSource

/**
 * Stage timing lines for wallet interaction work.
 *
 * Every timed stage writes one INFO line when it ends:
 * `WALLET_INTERACTION_STAGE stage=<name> elapsedMs=<n>`, with ` failed=true` appended when the
 * stage ended with an exception. A command that keeps a [WalletInteractionStageClock] also writes
 * one summary line, `WALLET_INTERACTION_COMMAND command=<name> totalMs=<n> stagesMs=<n> unaccountedMs=<n>`,
 * so time no stage covers shows up as the difference.
 *
 * The lines carry only fixed stage names and durations: never arguments, bodies, URLs, tokens,
 * identifiers or display names. Logging never changes the timed work: a failed log write is
 * dropped, and the block's result and exception pass through unchanged.
 */
object WalletInteractionStageLog {
    const val STAGE_TOKEN: String = "WALLET_INTERACTION_STAGE"
    const val COMMAND_TOKEN: String = "WALLET_INTERACTION_COMMAND"
    private const val TAG: String = "WalletInteractionStage"

    /** Writes a line to the application log at INFO. */
    val logSink: (String) -> Unit = { line -> Log.app().withTag(TAG).info(line) }

    fun stageLine(
        stage: String,
        elapsedMs: Long,
        failed: Boolean,
    ): String = if (failed) "$STAGE_TOKEN stage=$stage elapsedMs=$elapsedMs failed=true" else "$STAGE_TOKEN stage=$stage elapsedMs=$elapsedMs"

    fun commandLine(
        command: String,
        totalMs: Long,
        stagesMs: Long,
        failed: Boolean,
    ): String {
        val line = "$COMMAND_TOKEN command=$command totalMs=$totalMs stagesMs=$stagesMs unaccountedMs=${totalMs - stagesMs}"
        return if (failed) "$line failed=true" else line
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
 * Runs [block] and writes one stage line with its elapsed monotonic time when it ends. The result
 * and any exception of [block] pass through unchanged; an exception is logged with `failed=true`.
 * A non-local return out of [block] ends the stage normally.
 */
inline fun <T> walletInteractionStage(
    stage: String,
    noinline sink: (String) -> Unit = WalletInteractionStageLog.logSink,
    block: () -> T,
): T {
    val started = TimeSource.Monotonic.markNow()
    var threw = false
    try {
        return block()
    } catch (failure: Throwable) {
        threw = true
        throw failure
    } finally {
        WalletInteractionStageLog.report(
            sink,
            WalletInteractionStageLog.stageLine(stage, started.elapsedNow().inWholeMilliseconds, threw),
        )
    }
}

/**
 * Times one command: each [stage] writes its stage line and adds its duration to the command's
 * stage sum, and [finish] writes the summary line with the total since construction.
 */
class WalletInteractionStageClock(
    private val command: String,
    @PublishedApi internal val sink: (String) -> Unit = WalletInteractionStageLog.logSink,
) {
    private val started = TimeSource.Monotonic.markNow()

    @PublishedApi
    internal var stagesMs: Long = 0

    inline fun <T> stage(
        name: String,
        block: () -> T,
    ): T {
        val stageStarted = TimeSource.Monotonic.markNow()
        var threw = false
        try {
            return block()
        } catch (failure: Throwable) {
            threw = true
            throw failure
        } finally {
            val elapsedMs = stageStarted.elapsedNow().inWholeMilliseconds
            stagesMs += elapsedMs
            WalletInteractionStageLog.report(sink, WalletInteractionStageLog.stageLine(name, elapsedMs, threw))
        }
    }

    fun finish(failed: Boolean = false) {
        WalletInteractionStageLog.report(
            sink,
            WalletInteractionStageLog.commandLine(command, started.elapsedNow().inWholeMilliseconds, stagesMs, failed),
        )
    }
}
