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

package com.sphereon.di.context

import com.sphereon.di.Order
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.SingleIn
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@OptIn(ExperimentalObjCName::class)
@ObjCName("TenantAware", exact = true)
interface TenantAware {
    val tenant: TenantContextData
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("PrincipalAware", exact = true)
interface PrincipalAware {
    val principal: Any?
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("TenantContextData", exact = true)
interface TenantContextData {
    val tenantId: String
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("TenantResolutionHandler", exact = true)
interface TenantResolutionHandler {
    suspend fun resolveTenant(tenantInput: TenantInput): TenantAware
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("PrincipalResolutionHandler", exact = true)
interface PrincipalResolutionHandler {
    fun resolvePrincipal(
        principalInput: PrincipalInput,
        tenantAware: TenantAware,
    ): PrincipalAware
}

/**
 * Marker interface for Tenant context input for the resolution process
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("TenantInput", exact = true)
interface TenantInput {
    val tenant: Any
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("TenantInputString", exact = true)
interface TenantInputString : TenantInput {
    override val tenant: String
}

/**
 * A request address, such as a host or a path, that names a tenant only through a resolver that maps it. The address
 * itself is never a tenant id, so a resolver that takes its input literally does not accept it: an address that no
 * mapping resolver knows stays unresolved.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("AddressTenantInput", exact = true)
interface AddressTenantInput : TenantInput

/**
 * Marker interface for Tenant context input for the resolution process
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("PrincipalInput", exact = true)
interface PrincipalInput {
    val principal: Any
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("PrincipalInputString", exact = true)
interface PrincipalInputString : PrincipalInput {
    override val principal: String
}

/**
 * A principal input that carries its own authoritative classification.
 *
 * [UserContextManager.createOrGetFromInputs] cannot infer a classification from
 * an identity string, so it treats every plain [PrincipalInput] as
 * [PrincipalType.USER]. That default is wrong for the synthetic system
 * principals that internal dispatchers (Temporal worker, scheduler) execute
 * commands under: the very same identity arrives back over the transport as a
 * workload token and is classified [PrincipalType.WORKLOAD]. Both paths key the
 * same user context by `tenant:principal`, so the second one to arrive is
 * rejected with "Principal classification mismatch for existing context".
 *
 * A dispatcher that knows what it is implements this interface on its input so
 * the internal path declares the same classification the transport will derive
 * from the token it mints. Plain [PrincipalInput] implementations are unchanged
 * and keep defaulting to [PrincipalType.USER].
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("ClassifiedPrincipalInput", exact = true)
interface ClassifiedPrincipalInput : PrincipalInput {
    val principalType: PrincipalType
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("TenantResolver", exact = true)
interface TenantResolver : Comparable<TenantResolver> {
    val order: Int get() = Order.MEDIUM.orderValue

    suspend fun resolveTenant(tenantInput: TenantInput): String

    fun supports(tenantInput: TenantInput): Boolean

    override fun compareTo(other: TenantResolver): Int =
        when {
            this.order != other.order -> this.order compareTo other.order
            else -> 1 // We return 1 as the objects are not equal. Whichever we have seen first takes precedence
        }

    @SingleIn(AppScope::class)
    @ContributesTo(AppScope::class)
    interface Graph {
        // TODO: Probably wise to add these to the app graph and make them private
        val tenantResolvers: Set<TenantResolver>
    }
}

@OptIn(ExperimentalObjCName::class)
@ObjCName("PrincipalResolver", exact = true)
interface PrincipalResolver : Comparable<PrincipalResolver> {
    val priority: Int get() = Order.MEDIUM.orderValue

    fun resolvePrincipal(
        principalInput: PrincipalInput,
        tenant: TenantAware,
    ): String

    fun supports(principalInput: PrincipalInput): Boolean

    override fun compareTo(other: PrincipalResolver): Int =
        when {
            this.priority != other.priority -> this.priority compareTo other.priority
            else -> 1 // We return 1 as the objects are not equal. Whichever we have seen first takes precedence
        }

    @SingleIn(AppScope::class)
    @ContributesTo(AppScope::class)
    interface Graph {
        // TODO: Probably wise to add these to the app graph and make them private
        val principalResolvers: Set<PrincipalResolver>
    }
}
