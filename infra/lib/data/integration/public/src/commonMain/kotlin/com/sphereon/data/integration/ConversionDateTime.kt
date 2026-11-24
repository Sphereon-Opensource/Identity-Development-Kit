/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.data.integration

/** Thrown inside value conversion and turned into [TransformationError.ConversionFailed] by the executor. */
internal class ConversionException(
    val reason: ConversionFailureReason,
    val detail: String,
) : RuntimeException(detail)

/**
 * A parsed date or date-time. [hour] and [minute] are null for a date. [second] is null when the source
 * had no seconds. [offsetMinutes] is null when the source carried no offset.
 */
internal class DateTimeParts(
    val year: Int,
    val month: Int,
    val day: Int,
    val hour: Int?,
    val minute: Int?,
    val second: Int?,
    val nanos: Int,
    val fractionDigits: Int,
    val offsetMinutes: Int?,
) {
    val hasTime: Boolean get() = hour != null
}

private enum class DateField(val width: Int) {
    YEAR(4),
    MONTH(2),
    DAY(2),
    HOUR(2),
    MINUTE(2),
    SECOND(2),
    MILLIS(3),
    OFFSET(0),
}

private class PatternToken(
    val field: DateField?,
    val literal: String,
)

private fun invalid(detail: String): Nothing = throw ConversionException(ConversionFailureReason.INVALID_CONVERSION, detail)

private fun badSource(detail: String): Nothing = throw ConversionException(ConversionFailureReason.INVALID_SOURCE_VALUE, detail)

private fun lossy(detail: String): Nothing = throw ConversionException(ConversionFailureReason.LOSSY, detail)

private fun isIsoFormat(format: String?): Boolean = format == null || format == "iso"

private fun compilePattern(pattern: String): List<PatternToken> {
    val tokens = mutableListOf<PatternToken>()
    val seen = mutableSetOf<DateField>()
    var i = 0
    while (i < pattern.length) {
        val ch = pattern[i]
        when {
            ch == '\'' -> {
                val end = pattern.indexOf('\'', i + 1)
                if (end < 0 || end == i + 1) invalid("unterminated or empty quoted literal in date pattern")
                tokens += PatternToken(null, pattern.substring(i + 1, end))
                i = end + 1
            }
            ch.isLetter() -> {
                var j = i
                while (j < pattern.length && pattern[j] == ch) j++
                val run = pattern.substring(i, j)
                val field =
                    when (run) {
                        "yyyy" -> DateField.YEAR
                        "MM" -> DateField.MONTH
                        "dd" -> DateField.DAY
                        "HH" -> DateField.HOUR
                        "mm" -> DateField.MINUTE
                        "ss" -> DateField.SECOND
                        "SSS" -> DateField.MILLIS
                        "XXX" -> DateField.OFFSET
                        else -> invalid("unsupported date pattern letters '$run'")
                    }
                if (!seen.add(field)) invalid("date pattern repeats ${field.name}")
                tokens += PatternToken(field, "")
                i = j
            }
            else -> {
                tokens += PatternToken(null, ch.toString())
                i++
            }
        }
    }
    if (!(seen.containsAll(listOf(DateField.YEAR, DateField.MONTH, DateField.DAY)))) {
        invalid("a date pattern must contain yyyy, MM and dd")
    }
    if ((DateField.HOUR in seen) != (DateField.MINUTE in seen)) invalid("a date pattern needs HH and mm together")
    if (DateField.SECOND in seen && DateField.MINUTE !in seen) invalid("a date pattern needs mm for ss")
    if (DateField.MILLIS in seen && DateField.SECOND !in seen) invalid("a date pattern needs ss for SSS")
    if (DateField.OFFSET in seen && DateField.HOUR !in seen) invalid("a date pattern needs HH for XXX")
    return tokens
}

private fun isLeap(year: Int): Boolean = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0

private fun daysInMonth(
    year: Int,
    month: Int,
): Int =
    when (month) {
        1, 3, 5, 7, 8, 10, 12 -> 31
        4, 6, 9, 11 -> 30
        else -> if (isLeap(year)) 29 else 28
    }

private fun build(
    year: Int,
    month: Int,
    day: Int,
    hour: Int?,
    minute: Int?,
    second: Int?,
    nanos: Int,
    fractionDigits: Int,
    offsetMinutes: Int?,
): DateTimeParts {
    if (month !in 1..12) badSource("month out of range")
    if (day !in 1..daysInMonth(year, month)) badSource("day out of range")
    if (hour != null && hour !in 0..23) badSource("hour out of range")
    if (minute != null && minute !in 0..59) badSource("minute out of range")
    if (second != null && second !in 0..59) badSource("second out of range")
    if (offsetMinutes != null && (offsetMinutes < -23 * 60 - 59 || offsetMinutes > 23 * 60 + 59)) badSource("offset out of range")
    return DateTimeParts(year, month, day, hour, minute, second, nanos, fractionDigits, offsetMinutes)
}

private class Cursor(val text: String) {
    var pos = 0

    fun digits(width: Int): Int {
        if (pos + width > text.length) badSource("value ended early")
        var n = 0
        for (k in 0 until width) {
            val c = text[pos + k]
            if (c !in '0'..'9') badSource("expected digits")
            n = n * 10 + (c - '0')
        }
        pos += width
        return n
    }

    fun expect(literal: String) {
        if (!text.startsWith(literal, pos)) badSource("expected '$literal'")
        pos += literal.length
    }

    fun peek(): Char? = text.getOrNull(pos)

    fun atEnd(): Boolean = pos == text.length
}

private fun Cursor.offset(): Int {
    val c = peek() ?: badSource("expected an offset")
    if (c == 'Z') {
        pos++
        return 0
    }
    if (c != '+' && c != '-') badSource("expected an offset")
    pos++
    val h = digits(2)
    expect(":")
    val m = digits(2)
    val total = h * 60 + m
    return if (c == '-') -total else total
}

internal fun parseDateTime(
    text: String,
    format: String?,
): DateTimeParts = if (isIsoFormat(format)) parseIso(text) else parsePattern(text, compilePattern(format!!))

private fun parseIso(text: String): DateTimeParts {
    val c = Cursor(text)
    val year = c.digits(4)
    c.expect("-")
    val month = c.digits(2)
    c.expect("-")
    val day = c.digits(2)
    if (c.atEnd()) return build(year, month, day, null, null, null, 0, 0, null)
    c.expect("T")
    val hour = c.digits(2)
    c.expect(":")
    val minute = c.digits(2)
    var second: Int? = null
    var nanos = 0
    var fractionDigits = 0
    if (c.peek() == ':') {
        c.pos++
        second = c.digits(2)
        if (c.peek() == '.') {
            c.pos++
            val start = c.pos
            while (c.peek()?.let { it in '0'..'9' } == true) c.pos++
            fractionDigits = c.pos - start
            if (fractionDigits !in 1..9) badSource("fraction must have 1 to 9 digits")
            nanos = text.substring(start, c.pos).padEnd(9, '0').toInt()
        }
    }
    val offset = if (c.atEnd()) null else c.offset()
    if (!c.atEnd()) badSource("unexpected trailing characters")
    return build(year, month, day, hour, minute, second, nanos, fractionDigits, offset)
}

private fun parsePattern(
    text: String,
    tokens: List<PatternToken>,
): DateTimeParts {
    val c = Cursor(text)
    val values = mutableMapOf<DateField, Int>()
    for (t in tokens) {
        val f = t.field
        when {
            f == null -> c.expect(t.literal)
            f == DateField.OFFSET -> values[f] = c.offset()
            else -> values[f] = c.digits(f.width)
        }
    }
    if (!c.atEnd()) badSource("unexpected trailing characters")
    val millis = values[DateField.MILLIS]
    return build(
        values.getValue(DateField.YEAR),
        values.getValue(DateField.MONTH),
        values.getValue(DateField.DAY),
        values[DateField.HOUR],
        values[DateField.MINUTE],
        values[DateField.SECOND],
        (millis ?: 0) * 1_000_000,
        if (millis != null) 3 else 0,
        values[DateField.OFFSET],
    )
}

private fun Int.pad(width: Int): String = toString().padStart(width, '0')

private fun offsetText(minutes: Int): String {
    if (minutes == 0) return "Z"
    val abs = if (minutes < 0) -minutes else minutes
    return (if (minutes < 0) "-" else "+") + (abs / 60).pad(2) + ":" + (abs % 60).pad(2)
}

internal fun formatDateTime(
    parts: DateTimeParts,
    format: String?,
): String {
    if (isIsoFormat(format)) {
        val sb = StringBuilder()
        sb.append(parts.year.pad(4)).append('-').append(parts.month.pad(2)).append('-').append(parts.day.pad(2))
        if (parts.hasTime) {
            sb.append('T').append(parts.hour!!.pad(2)).append(':').append(parts.minute!!.pad(2))
            if (parts.second != null) {
                sb.append(':').append(parts.second.pad(2))
                if (parts.fractionDigits > 0) {
                    sb.append('.').append(parts.nanos.pad(9).substring(0, parts.fractionDigits))
                }
            }
            parts.offsetMinutes?.let { sb.append(offsetText(it)) }
        }
        return sb.toString()
    }
    val tokens = compilePattern(format!!)
    val fields = tokens.mapNotNull { it.field }.toSet()
    val needsTime = DateField.HOUR in fields
    if (needsTime && !parts.hasTime) invalid("the target pattern needs a time the source value does not carry")
    if (DateField.OFFSET in fields && parts.offsetMinutes == null) invalid("the target pattern needs an offset the source value does not carry")
    if (parts.hasTime) {
        if (!needsTime && (parts.hour != 0 || parts.minute != 0)) lossy("the target pattern drops the time of day")
        if (DateField.SECOND !in fields && (parts.second ?: 0) != 0) lossy("the target pattern drops the seconds")
        if (DateField.MILLIS !in fields && parts.nanos != 0) lossy("the target pattern drops the fraction of a second")
        if (DateField.MILLIS in fields && parts.nanos % 1_000_000 != 0) lossy("the target pattern holds milliseconds only")
        if (DateField.OFFSET !in fields && (parts.offsetMinutes ?: 0) != 0) lossy("the target pattern drops the offset")
    }
    val sb = StringBuilder()
    for (t in tokens) {
        when (t.field) {
            null -> sb.append(t.literal)
            DateField.YEAR -> sb.append(parts.year.pad(4))
            DateField.MONTH -> sb.append(parts.month.pad(2))
            DateField.DAY -> sb.append(parts.day.pad(2))
            DateField.HOUR -> sb.append(parts.hour!!.pad(2))
            DateField.MINUTE -> sb.append(parts.minute!!.pad(2))
            DateField.SECOND -> sb.append((parts.second ?: 0).pad(2))
            DateField.MILLIS -> sb.append((parts.nanos / 1_000_000).pad(3))
            DateField.OFFSET -> sb.append(offsetText(parts.offsetMinutes!!))
        }
    }
    return sb.toString()
}
