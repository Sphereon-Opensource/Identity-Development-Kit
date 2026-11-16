package com.sphereon.openid.oid4vci.issuer.format

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonObject

/** Prepared from exact owner-verified governed evidence; invoked on the actual claims selected for signing. */
fun interface PreparedGovernedContentValidator {
    suspend fun validate(claims: JsonObject): IdkResult<Unit, IdkError>
}

/** Optional role-specific implementation; raw issuance never requires it. */
interface GovernedContentValidatorFactory {
    fun prepare(sourceJson: String, sourceSha256: String, format: String): IdkResult<PreparedGovernedContentValidator, IdkError>
}

/** A format handler that invokes the prepared validator on the actual content before signing. */
interface GovernedContentValidatingFormatHandler
