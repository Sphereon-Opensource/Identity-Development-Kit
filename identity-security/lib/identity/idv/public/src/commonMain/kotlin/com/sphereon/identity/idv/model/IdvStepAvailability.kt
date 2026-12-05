/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.identity.idv.model

/**
 * Tells whether a step can work for the person of a run before it is offered. Where a flow lets the person pick one
 * of several ways, a way that cannot work for them (a passkey sign-in for an account without a passkey) is left off
 * the list. This only shapes what is offered: the step itself still refuses what it cannot do.
 */
interface IdvStepAvailability {
    /** False when a step of [definition] cannot work for the person of [execution]; true when it can or this cannot tell. */
    suspend fun available(execution: IdvExecution, definition: IdvMethodDefinition): Boolean
}
