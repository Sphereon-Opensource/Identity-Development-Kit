package com.sphereon.data.store.credential.design.persistence

import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import com.sphereon.data.store.credential.design.model.CredentialTypeFormat

/** VCT identities carried by one exact design record, preserving existing binding semantics. */
fun credentialDesignVcts(record: CredentialDesignRecord): Set<String> =
    (record.bindings.mapNotNull { it.vct } + listOfNotNull(record.credentialType?.takeIf {
        it.format == CredentialTypeFormat.SD_JWT_VC
    }?.vct)).filter(String::isNotBlank).toSet()

/** Reservation set for the current record and every still-published immutable record. */
fun reservedCredentialDesignVcts(current: CredentialDesignRecord, published: Iterable<CredentialDesignRecord>): Set<String> =
    credentialDesignVcts(current) + published.flatMap(::credentialDesignVcts)
