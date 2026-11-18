/*
 * Copyright (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.service

import com.sphereon.core.compat.LocalDateTimeKMP
import com.sphereon.crypto.core.kms.X509CertificateExtensionSpec
import com.sphereon.crypto.core.x509.GeneralNameType
import com.sphereon.crypto.core.x509.KeyUsageFlag
import com.sphereon.crypto.core.x509.X509BasicConstraintsSpec
import com.sphereon.crypto.core.x509.X509CertificatePolicySpec
import com.sphereon.crypto.core.x509.X509CertificateProfile
import com.sphereon.crypto.core.x509.X509GeneralNameSpec
import com.sphereon.crypto.core.x509.X509StringEncoding
import com.sphereon.crypto.kms.rest.api.generated.models.CertificateIssuanceProfile
import com.sphereon.crypto.kms.rest.api.generated.models.X509GeneralName
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import com.sphereon.crypto.core.x509.X509NameAttribute as SdkNameAttribute
import com.sphereon.crypto.kms.rest.api.generated.models.X509NameAttribute as RestNameAttribute

/**
 * Maps the KMS REST issuance fields to the certificate authority model.
 */
internal object CertificateIssuanceRequestMapper {
    private val offsetSuffix = Regex("(Z|z|[+-][0-9]{2}:?[0-9]{2})$")

    fun profile(rest: CertificateIssuanceProfile?): X509CertificateProfile {
        if (rest == null) return X509CertificateProfile.EMPTY
        return X509CertificateProfile(
            basicConstraints =
                rest.basicConstraints?.let {
                    X509BasicConstraintsSpec(ca = it.ca, pathLength = it.pathLength, critical = it.critical ?: true)
                },
            keyUsage = rest.keyUsage?.map { KeyUsageFlag.fromValue(it.value) }?.toSet().orEmpty(),
            keyUsageCritical = rest.keyUsageCritical ?: true,
            extendedKeyUsages = rest.extendedKeyUsages?.toList().orEmpty(),
            extendedKeyUsageCritical = rest.extendedKeyUsageCritical ?: false,
            subjectAlternativeNames = rest.subjectAlternativeNames?.map(::generalName).orEmpty(),
            certificatePolicies =
                rest.certificatePolicies?.map { X509CertificatePolicySpec(it.policyId, it.cpsUris?.toList().orEmpty()) }.orEmpty(),
            crlDistributionPointUris = rest.crlDistributionPointUris?.toList().orEmpty(),
            caIssuersUris = rest.caIssuersUris?.toList().orEmpty(),
            ocspUris = rest.ocspUris?.toList().orEmpty(),
            extensions = rest.extensions?.map { X509CertificateExtensionSpec(it.oid, it.critical ?: false, it.value.value) }.orEmpty(),
        )
    }

    fun nameAttributes(rest: Array<RestNameAttribute>?): List<SdkNameAttribute>? =
        rest?.takeIf { it.isNotEmpty() }?.map { attribute ->
            SdkNameAttribute(attribute.type, attribute.value, attribute.encoding?.value?.let(::stringEncoding))
        }

    fun generalName(rest: X509GeneralName): X509GeneralNameSpec {
        val type =
            when (rest.type.value) {
                "dns" -> GeneralNameType.DNS_NAME
                "uri" -> GeneralNameType.URI
                "email" -> GeneralNameType.RFC822_NAME
                "ip" -> GeneralNameType.IP_ADDRESS
                "otherName" -> GeneralNameType.OTHER_NAME
                "registeredId" -> GeneralNameType.REGISTERED_ID
                else -> throw IllegalArgumentException("Unsupported general name type '${rest.type.value}'")
            }
        return X509GeneralNameSpec(
            type = type,
            value = rest.value,
            otherNameTypeId = rest.otherNameTypeId,
            otherNameEncoding = rest.otherNameEncoding?.value?.let(::stringEncoding) ?: X509StringEncoding.UTF8,
        )
    }

    fun stringEncoding(value: String): X509StringEncoding =
        when (value.lowercase()) {
            "utf8" -> X509StringEncoding.UTF8
            "printable" -> X509StringEncoding.PRINTABLE
            "ia5" -> X509StringEncoding.IA5
            else -> throw IllegalArgumentException("Unsupported string encoding '$value'")
        }

    /** Accepts an RFC 3339 instant or an ISO local date-time, which is read as UTC. */
    fun instant(value: String): Instant {
        val text = value.trim()
        return try {
            if (offsetSuffix.containsMatchIn(text)) {
                Instant.parse(text)
            } else {
                LocalDateTimeKMP.fromString(text).toInstant().let { Instant.fromEpochSeconds(it.epochSeconds, it.nanosecondsOfSecond) }
            }
        } catch (invalid: Exception) {
            throw IllegalArgumentException("Invalid date-time '$value'", invalid)
        }
    }

    fun notBefore(value: String?): Instant = value?.let(::instant) ?: Clock.System.now()

    fun notAfter(value: String?): Instant = value?.let(::instant) ?: (Clock.System.now() + 365.days)

    fun serialNumber(value: Int?): ByteArray? =
        value?.let {
            require(it > 0) { "serialNumber must be positive" }
            byteArrayOf((it ushr 24).toByte(), (it ushr 16).toByte(), (it ushr 8).toByte(), it.toByte())
        }
}
