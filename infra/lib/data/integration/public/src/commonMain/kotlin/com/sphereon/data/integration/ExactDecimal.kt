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

/**
 * An exact decimal number: [unscaled] times ten to the power of minus [scale]. It is kept normalized (no trailing
 * zero in [unscaled], zero as `0` with scale `0`), so two equal numbers have equal fields. Every operation that
 * cannot keep the exact value reports it by returning null instead of rounding.
 */
internal class ExactDecimal private constructor(
    val unscaled: Long,
    val scale: Int,
) {
    val isZero: Boolean get() = unscaled == 0L

    val isOne: Boolean get() = unscaled == 1L && scale == 0

    /** Whether the value has no fractional part. */
    val isInteger: Boolean get() = scale <= 0

    /** The value as a Long, or null when it has a fractional part or does not fit. */
    fun toLongOrNull(): Long? {
        if (scale > 0) return null
        var value = unscaled
        repeat(-scale) { value = multiplyExact(value, 10L) ?: return null }
        return value
    }

    /** The exact product, or null when it needs more digits than a Long holds. */
    fun times(other: ExactDecimal): ExactDecimal? {
        val product = multiplyExact(unscaled, other.unscaled) ?: return null
        return of(product, scale.toLong() + other.scale)
    }

    /** The exact quotient, or null when [other] is zero or the quotient has no finite decimal expansion that fits. */
    fun div(other: ExactDecimal): ExactDecimal? {
        if (other.isZero) return null
        if (isZero) return ZERO
        var numerator = unscaled
        var denominator = other.unscaled
        if (denominator < 0) {
            numerator = negateExact(numerator) ?: return null
            denominator = negateExact(denominator) ?: return null
        }
        val common = gcd(numerator, denominator)
        numerator /= common
        denominator /= common
        var resultScale = scale.toLong() - other.scale
        repeat(MAX_DIVISION_STEPS) {
            if (numerator % denominator == 0L) return of(numerator / denominator, resultScale)
            numerator = multiplyExact(numerator, 10L) ?: return null
            resultScale += 1
        }
        return null
    }

    /** Canonical plain notation: no exponent, no trailing zeros, `-` for negative values, `0` for zero. */
    override fun toString(): String {
        if (isZero) return "0"
        val negative = unscaled < 0
        val digits = if (negative) unscaled.toString().drop(1) else unscaled.toString()
        val body =
            when {
                scale <= 0 -> digits + "0".repeat(-scale)
                scale >= digits.length -> "0." + "0".repeat(scale - digits.length) + digits
                else -> digits.substring(0, digits.length - scale) + "." + digits.substring(digits.length - scale)
            }
        return if (negative) "-$body" else body
    }

    override fun equals(other: Any?): Boolean = other is ExactDecimal && other.unscaled == unscaled && other.scale == scale

    override fun hashCode(): Int = 31 * unscaled.hashCode() + scale

    companion object {
        /** The largest power of ten an exact value may carry either way; beyond it a value is out of range. */
        const val MAX_SCALE: Int = 400

        private const val MAX_DIVISION_STEPS: Int = 64

        val ZERO: ExactDecimal = ExactDecimal(0L, 0)

        /** [unscaled] times ten to the minus [scale], normalized; null when the scale leaves the supported range. */
        fun of(
            unscaled: Long,
            scale: Long,
        ): ExactDecimal? {
            if (unscaled == 0L) return ZERO
            var value = unscaled
            var exponent = scale
            while (value % 10L == 0L) {
                value /= 10L
                exponent -= 1
            }
            if (exponent > MAX_SCALE || exponent < -MAX_SCALE) return null
            return ExactDecimal(value, exponent.toInt())
        }

        fun of(value: Long): ExactDecimal = checkNotNull(of(value, 0L))

        /**
         * Parses plain decimal notation with an optional sign, fraction and exponent (`-12.50`, `1.5e3`). Returns
         * [Parsed.Invalid] for anything else and [Parsed.OutOfRange] for a number whose digits or exponent cannot be
         * held exactly.
         */
        fun parse(text: String): Parsed {
            var i = 0
            val negative = i < text.length && text[i] == '-'
            if (i < text.length && (text[i] == '+' || text[i] == '-')) i++
            val integerStart = i
            while (i < text.length && text[i] in '0'..'9') i++
            if (i == integerStart) return Parsed.Invalid
            val integerDigits = text.substring(integerStart, i)
            var fractionDigits = ""
            if (i < text.length && text[i] == '.') {
                i++
                val fractionStart = i
                while (i < text.length && text[i] in '0'..'9') i++
                if (i == fractionStart) return Parsed.Invalid
                fractionDigits = text.substring(fractionStart, i)
            }
            var exponent = 0L
            if (i < text.length && (text[i] == 'e' || text[i] == 'E')) {
                i++
                val exponentStart = i
                if (i < text.length && (text[i] == '+' || text[i] == '-')) i++
                val digitsStart = i
                while (i < text.length && text[i] in '0'..'9') i++
                if (i == digitsStart) return Parsed.Invalid
                val exponentText = text.substring(exponentStart, i).trimStart('+')
                // An exponent this long is out of range whatever its digits; its value is not needed.
                if (i != text.length) return Parsed.Invalid
                if (i - digitsStart > 6) return Parsed.OutOfRange
                exponent = exponentText.toLong()
            }
            if (i != text.length) return Parsed.Invalid

            val significant = (integerDigits + fractionDigits).trimStart('0')
            if (significant.isEmpty()) return Parsed.Value(ZERO)
            val trimmed = significant.trimEnd('0')
            val scale = fractionDigits.length.toLong() - exponent - (significant.length - trimmed.length)
            val unscaled = (if (negative) "-$trimmed" else trimmed).toLongOrNull() ?: return Parsed.OutOfRange
            val value = of(unscaled, scale) ?: return Parsed.OutOfRange
            return Parsed.Value(value)
        }

        private fun multiplyExact(
            a: Long,
            b: Long,
        ): Long? {
            if (a == 0L || b == 0L) return 0L
            val product = a * b
            if ((a == -1L && b == Long.MIN_VALUE) || (b == -1L && a == Long.MIN_VALUE) || product / b != a) return null
            return product
        }

        private fun negateExact(value: Long): Long? = if (value == Long.MIN_VALUE) null else -value

        private fun gcd(
            a: Long,
            b: Long,
        ): Long {
            var x = if (a < 0) -a else a
            var y = if (b < 0) -b else b
            while (y != 0L) {
                val t = x % y
                x = y
                y = t
            }
            return if (x == 0L) 1L else x
        }
    }

    /** The outcome of [parse]: a value, not a number, or a number that cannot be held exactly. */
    sealed interface Parsed {
        class Value(val value: ExactDecimal) : Parsed

        object Invalid : Parsed

        object OutOfRange : Parsed
    }
}

/**
 * Exact decimal arithmetic on decimal text, for callers that compute a conversion's `unitFactor`. Values are plain
 * decimal notation (`1000`, `0.01`, `-2.5e-3`); results are canonical plain notation without an exponent.
 */
object ExactDecimals {
    /** The canonical form of [value], or null when it is not a decimal number that can be held exactly. */
    fun canonical(value: String): String? = (ExactDecimal.parse(value) as? ExactDecimal.Parsed.Value)?.value?.toString()

    /**
     * [numerator] divided by [denominator] in canonical form, or null when either is not an exact decimal, the
     * denominator is zero, or the quotient has no finite decimal expansion (one third, one sixtieth).
     */
    fun ratio(
        numerator: String,
        denominator: String,
    ): String? {
        val n = (ExactDecimal.parse(numerator) as? ExactDecimal.Parsed.Value)?.value ?: return null
        val d = (ExactDecimal.parse(denominator) as? ExactDecimal.Parsed.Value)?.value ?: return null
        return n.div(d)?.toString()
    }
}
