/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.protocol.oid4vci

/**
 * Lexical scanner over the text of an OID4VCI Credential Response (OID4VCI 1.0 section 8.3). It
 * returns the exact source text of each `credentials[i].credential` value, so an `ldp_vc`
 * credential can be stored byte for byte as the issuer sent it instead of being re-serialized.
 *
 * The scanner only tracks JSON structure (objects, arrays, strings with escapes, bare literals); it
 * does not interpret values. Member names are compared after unescaping. A duplicate `credentials`
 * or `credential` member makes the response ambiguous and is refused.
 */
internal object CredentialResponseTextScanner {
    fun credentialValueTexts(responseText: String): List<String> = Cursor(responseText).credentialValueTexts()

    private class Cursor(private val text: String) {
        private var pos = 0

        fun credentialValueTexts(): List<String> {
            if (text.startsWith(BYTE_ORDER_MARK)) pos = 1
            skipWhitespace()
            consume('{')
            var credentials: List<String>? = null
            forEachMember { name ->
                if (name == "credentials") {
                    if (credentials != null) fail("duplicate 'credentials' member")
                    credentials = credentialItems()
                } else {
                    skipValue()
                }
            }
            skipWhitespace()
            if (pos != text.length) fail("unexpected content after the response object")
            return credentials ?: fail("no 'credentials' member")
        }

        private fun credentialItems(): List<String> {
            consume('[')
            val values = mutableListOf<String>()
            skipWhitespace()
            if (peek() == ']') {
                pos++
                return values
            }
            while (true) {
                skipWhitespace()
                if (peek() != '{') fail("credentials item ${values.size} is not an object")
                pos++
                var credential: String? = null
                forEachMember { name ->
                    if (name == "credential") {
                        if (credential != null) fail("duplicate 'credential' member in credentials item ${values.size}")
                        val start = pos
                        skipValue()
                        credential = text.substring(start, pos)
                    } else {
                        skipValue()
                    }
                }
                values += credential ?: fail("credentials item ${values.size} has no 'credential' member")
                skipWhitespace()
                when (next()) {
                    ',' -> continue
                    ']' -> return values
                    else -> fail("malformed credentials array")
                }
            }
        }

        /** Iterates the members of an object whose opening brace was consumed; leaves [pos] at the value start for [onMember]. */
        private inline fun forEachMember(onMember: (String) -> Unit) {
            skipWhitespace()
            if (peek() == '}') {
                pos++
                return
            }
            while (true) {
                skipWhitespace()
                if (peek() != '"') fail("expected a member name")
                val name = readString()
                skipWhitespace()
                consume(':')
                skipWhitespace()
                onMember(name)
                skipWhitespace()
                when (next()) {
                    ',' -> continue
                    '}' -> return
                    else -> fail("malformed object")
                }
            }
        }

        private fun skipValue() {
            skipWhitespace()
            when (peek()) {
                '{' -> {
                    pos++
                    forEachMember { skipValue() }
                }
                '[' -> {
                    pos++
                    skipWhitespace()
                    if (peek() == ']') {
                        pos++
                        return
                    }
                    while (true) {
                        skipValue()
                        skipWhitespace()
                        when (next()) {
                            ',' -> continue
                            ']' -> return
                            else -> fail("malformed array")
                        }
                    }
                }
                '"' -> readString()
                else -> {
                    val start = pos
                    while (pos < text.length && text[pos] !in LITERAL_TERMINATORS && !text[pos].isJsonWhitespace()) pos++
                    if (pos == start) fail("expected a value")
                }
            }
        }

        private fun readString(): String {
            consume('"')
            val decoded = StringBuilder()
            while (true) {
                val c = next()
                when (c) {
                    '"' -> return decoded.toString()
                    '\\' ->
                        when (val escaped = next()) {
                            '"', '\\', '/' -> decoded.append(escaped)
                            'b' -> decoded.append('\b')
                            'f' -> decoded.append('\u000C')
                            'n' -> decoded.append('\n')
                            'r' -> decoded.append('\r')
                            't' -> decoded.append('\t')
                            'u' -> {
                                if (pos + 4 > text.length) fail("truncated unicode escape")
                                val code = text.substring(pos, pos + 4).toIntOrNull(16) ?: fail("malformed unicode escape")
                                decoded.append(code.toChar())
                                pos += 4
                            }
                            else -> fail("malformed string escape")
                        }
                    else -> {
                        if (c < ' ') fail("unescaped control character in string")
                        decoded.append(c)
                    }
                }
            }
        }

        private fun skipWhitespace() {
            while (pos < text.length && text[pos].isJsonWhitespace()) pos++
        }

        private fun peek(): Char = if (pos < text.length) text[pos] else fail("unexpected end of response")

        private fun next(): Char = peek().also { pos++ }

        private fun consume(c: Char) {
            if (next() != c) fail("expected '$c'")
        }

        private fun fail(reason: String): Nothing =
            throw IllegalArgumentException("OID4VCI credential response text cannot be scanned at offset $pos: $reason")

        private fun Char.isJsonWhitespace(): Boolean = this == ' ' || this == '\t' || this == '\n' || this == '\r'
    }

    private val BYTE_ORDER_MARK = Char(0xFEFF).toString()
    private val LITERAL_TERMINATORS = setOf(',', '}', ']', ':', '"', '{', '[')
}
