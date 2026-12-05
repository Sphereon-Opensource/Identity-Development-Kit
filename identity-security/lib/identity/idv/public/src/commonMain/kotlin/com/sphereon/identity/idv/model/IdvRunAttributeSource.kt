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

import com.sphereon.attribute.flow.AttributePath
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.error.IdkError
import kotlinx.serialization.json.JsonElement

/**
 * Adds what the server knows to a run once one of its steps completed, before the run moves on. The engine records the
 * attributes as verified with [producerId] as their producer, so a later step can depend on them
 * ([IdvNode.runOnlyIfAttributePresent]) and a driver can tell them from what a person typed. A source that cannot
 * answer fails the step: a run never moves on as if the server knew nothing.
 */
interface IdvRunAttributeSource {
    /** The producer the attributes are recorded under; stable, so drivers can check where an attribute came from. */
    val producerId: String

    /** The attributes to add after [nodeId] completed with [result]; empty when this source has nothing to add. */
    suspend fun afterStep(
        execution: IdvExecution,
        nodeId: IdvNodeId,
        result: IdvNodeResult,
    ): IdkResult<Map<AttributePath, JsonElement>, IdkError>
}
