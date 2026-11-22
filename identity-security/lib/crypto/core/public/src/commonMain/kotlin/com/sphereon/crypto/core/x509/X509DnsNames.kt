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
 *
 */

package com.sphereon.crypto.core.x509

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.Pkcs10CsrAttribute
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension

/**
 * DNS names for the dNSName general name of a subject alternative name (RFC 5280 section 4.2.1.6), and the PKCS#10
 * extensionRequest attribute (RFC 2986, PKCS#9) that asks a CA for them.
 *
 * Only fully qualified host names in the preferred name syntax (RFC 1034 section 3.5, RFC 1123 section 2.1) are
 * accepted: at least two labels, letters, digits and hyphens, no wildcard labels, no IP address literals, no scheme,
 * port or path. Names are compared and returned in lower case without a trailing dot.
 */
object X509DnsNames {
    /** Maximum length of a DNS name in text form (RFC 1035 section 2.3.4, without the trailing dot). */
    const val MAX_LENGTH = 253

    private val labelPattern = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
    private val forbiddenCharacters = setOf('/', ':', '@', '?', '#', '[', ']', ' ', '\\')

    /**
     * Returns why [name] is not an acceptable DNS name, or null when it is.
     */
    fun problem(name: String): String? {
        val text = name.trim()
        if (text.isEmpty()) return "A DNS name must not be empty"
        if (text.contains("://")) return "'$name' is a URL; give the host name only"
        if (text.contains('*')) return "'$name' is a wildcard name; wildcard DNS names are not supported"
        if (text.any { it in forbiddenCharacters }) {
            return if (isIpv6Literal(text)) "'$name' is an IP address, not a DNS name" else "'$name' must be a host name without scheme, port or path"
        }
        val normalized = normalize(text)
        if (normalized.isEmpty() || normalized.length > MAX_LENGTH) return "'$name' must be 1 to $MAX_LENGTH characters long"
        val labels = normalized.split('.')
        if (labels.all { label -> label.isNotEmpty() && label.all { it.isDigit() } }) return "'$name' is an IP address, not a DNS name"
        if (labels.size < 2) return "'$name' must be a fully qualified host name with at least two labels"
        labels.forEach { label ->
            if (!labelPattern.matches(label)) {
                return "'$name' has an invalid label '$label': use 1 to 63 letters, digits or hyphens, not starting or ending with a hyphen"
            }
        }
        if (labels.last().all { it.isDigit() }) return "'$name' has an all-numeric top-level label"
        return null
    }

    /** True when [name] is an acceptable DNS name. */
    fun isValid(name: String): Boolean = problem(name) == null

    /** Lower case, trimmed and without a trailing dot. Does not validate. */
    fun normalize(name: String): String = name.trim().lowercase().removeSuffix(".")

    /**
     * Validates and normalizes [names], dropping duplicates and keeping the first occurrence order.
     *
     * @throws IllegalArgumentException naming the first invalid name
     */
    fun requireValid(names: List<String>): List<String> {
        names.forEach { name -> problem(name)?.let { throw IllegalArgumentException(it) } }
        return names.map { normalize(it) }.distinct()
    }

    /** extnValue of a subjectAltName extension holding [names] as dNSName general names. */
    fun encodeSubjectAlternativeName(names: List<String>): ByteArray =
        X509ExtensionEncoder.encodeGeneralNames(requireValid(names).map { X509GeneralNameSpec.dns(it) })

    /**
     * A PKCS#10 extensionRequest attribute asking for a non-critical subjectAltName extension with [names] as
     * dNSName general names. The CA decides whether it honours the request.
     *
     * @throws IllegalArgumentException when [names] is empty or holds an invalid name
     */
    fun extensionRequest(names: List<String>): Pkcs10CsrAttribute {
        require(names.isNotEmpty()) { "An extension request needs at least one DNS name" }
        return Pkcs10CsrAttribute.ExtensionRequest(
            listOf(
                X509CertificateExtension(
                    oid = ObjectIdentifier(X509ExtensionOids.SUBJECT_ALTERNATIVE_NAME),
                    critical = false,
                    value = encodeSubjectAlternativeName(names),
                ),
            ),
        )
    }

    private fun isIpv6Literal(text: String): Boolean =
        text.contains(':') &&
            try {
                X509ExtensionEncoder.parseIpAddress(text).size == 16
            } catch (notAnAddress: IllegalArgumentException) {
                false
            }
}
