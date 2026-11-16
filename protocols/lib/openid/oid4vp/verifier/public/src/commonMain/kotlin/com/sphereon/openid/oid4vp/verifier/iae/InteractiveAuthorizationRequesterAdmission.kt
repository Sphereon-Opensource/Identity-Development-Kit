/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.openid.oid4vp.verifier.iae

import com.sphereon.core.api.error.IdkError

/**
 * Decides whether the calling session is the authorization server asking for, or verifying, an Interactive
 * Authorization presentation ([CreateIaeVerifierRequestCommand], [VerifyIaePresentationCommand]). Both commands refuse
 * every other caller themselves, whatever the deployed policy admits.
 *
 * The default admits only the authorization server's in-process workload
 * [CreateIaeVerifierRequestCommand.REQUESTER_PRINCIPAL_ID]. A deployment whose authorization server runs in another
 * service replaces it to also admit that service's authenticated workload for the session tenant.
 */
interface InteractiveAuthorizationRequesterAdmission {
    /** A FORBIDDEN error unless the calling session is the Interactive Authorization requester; null admits it. */
    fun violation(): IdkError?
}
