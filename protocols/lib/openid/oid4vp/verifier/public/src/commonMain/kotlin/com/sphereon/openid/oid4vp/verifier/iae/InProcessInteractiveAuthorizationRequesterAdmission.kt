/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vp.verifier.iae

import com.sphereon.core.api.error.IdkError
import com.sphereon.di.context.PrincipalType
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.binding

/** Admits only the authorization server's in-process requester workload, the caller when the AS and verifier share a process. */
@Inject
@ContributesBinding(SessionScope::class, binding = binding<InteractiveAuthorizationRequesterAdmission>())
class InProcessInteractiveAuthorizationRequesterAdmission(
    private val execution: SessionExecution,
) : InteractiveAuthorizationRequesterAdmission {
    override fun violation(): IdkError? = if (execution.isInProcessInteractiveAuthorizationRequester()) null else refusal()

    companion object {
        fun refusal(): IdkError = IdkError.FORBIDDEN_ERROR(message = "Only the Interactive Authorization requester may use this command")
    }
}

/**
 * Whether the session runs as the in-process requester workload [CreateIaeVerifierRequestCommand.REQUESTER_PRINCIPAL_ID].
 * Server code opens that session in this process without a token; a session that carries a bearer was opened from a
 * request, so a token that names the requester id is never taken for it.
 */
fun SessionExecution.isInProcessInteractiveAuthorizationRequester(): Boolean {
    val caller = sessionContext.context
    return caller.principalType == PrincipalType.WORKLOAD &&
        caller.principal.toString() == CreateIaeVerifierRequestCommand.REQUESTER_PRINCIPAL_ID &&
        caller.secureDetails?.jwt.isNullOrBlank()
}
