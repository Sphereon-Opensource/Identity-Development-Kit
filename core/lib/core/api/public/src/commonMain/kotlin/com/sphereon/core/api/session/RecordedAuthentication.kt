package com.sphereon.core.api.session

import kotlinx.coroutines.currentCoroutineContext
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/**
 * How a person signed in when they asked for work that runs later on their behalf, such as a command that waited for
 * someone else's approval. The deferred run has no token of its own, so an authorization check reads the assurance
 * facts from here instead: the level ([acr]), the methods ([amr]) and the sign-in time ([authTimeEpochSeconds]).
 *
 * The facts are as they were at request time and are never refreshed. A check that requires a recent sign-in measures
 * it against [authTimeEpochSeconds], so a run that comes too late needs a fresh step-up and fails. A check must only
 * use the facts for the same [subject] in the same [tenantId] as the run.
 */
class RecordedAuthentication(
    val subject: String,
    val tenantId: String,
    val acr: String? = null,
    val amr: List<String> = emptyList(),
    val authTimeEpochSeconds: Long? = null,
) : AbstractCoroutineContextElement(Key) {
    /** True when these facts belong to [principalId] in [tenant]. */
    fun appliesTo(principalId: String?, tenant: String?): Boolean = principalId == subject && tenant == tenantId

    companion object Key : CoroutineContext.Key<RecordedAuthentication> {
        suspend fun current(): RecordedAuthentication? = currentCoroutineContext()[Key]
    }
}
