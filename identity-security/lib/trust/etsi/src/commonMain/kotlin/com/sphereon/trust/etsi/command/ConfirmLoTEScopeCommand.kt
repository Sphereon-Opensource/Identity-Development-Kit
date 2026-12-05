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

package com.sphereon.trust.etsi.command

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.ActionType
import com.sphereon.core.api.service.ServiceCommand
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.trust.etsi.lote.model.LoTEProcessStatus
import com.sphereon.trust.etsi.lote.model.LoTEProcessSubStatus
import com.sphereon.trust.etsi.lote.model.LoTEProfileConstraints
import com.sphereon.trust.etsi.lote.model.LoTEScopeResult
import com.sphereon.trust.etsi.lote.serialization.LoTEJson
import com.sphereon.trust.etsi.ts119605.CertificateValidationData
import com.sphereon.trust.etsi.ts119605.LoTEScopeConfirmationInput
import com.sphereon.trust.etsi.ts119605.LoTEScopeConfirmationService
import com.sphereon.trust.etsi.ts119605.PoeSet
import com.sphereon.trust.etsi.ts119605.X509ValidationParams
import com.sphereon.trust.etsi.ts119605.decodeCertBase64OrPem
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.IntoMap
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Command for ETSI TS 119 605 V1.1.1 Clause 4.6 scope confirmation.
 */
interface ConfirmLoTEScopeCommand : ServiceCommand<ConfirmLoTEScopeArgs, ConfirmLoTEScopeResult, IdkError> {
    override val commandId: String get() = COMMAND_ID
    override val actionType: ActionType get() = ActionType.EXECUTE

    companion object {
        const val COMMAND_ID = "trust.etsi.confirm-lote-scope"
    }
}

@Serializable
data class ConfirmLoTEScopeArgs(
    /** Target X.509 certificate in Base64 DER or PEM format. */
    val certificateBase64OrPem: String,
    val targetSti: String? = null,
    val targetStatuses: List<String>? = null,
    val loTEConstraints: LoTEProfileConstraints,
    val loLoTEConstraints: LoTEProfileConstraints? = null,
    val dateTime: Instant? = null,
    val x509ValParams: X509ValidationParams = X509ValidationParams(),
    val poeSet: PoeSet? = null,
    val certVd: CertificateValidationData? = null,
    /** Optional pre-authenticated LoTE JSON document (`Authenticated-past-LoTE-Instance`). */
    val authenticatedPastLoTEJson: String? = null,
)

@Serializable
data class ConfirmLoTEScopeResult(
    val scopeResult: LoTEScopeResult,
    val status: LoTEProcessStatus,
    val subStatus: LoTEProcessSubStatus? = null,
    val teServiceStatuses: List<String> = emptyList(),
    val matchedEntityNames: List<String> = emptyList(),
    val matchedServiceTypes: List<String> = emptyList(),
    val details: String? = null,
)

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<ConfirmLoTEScopeCommand>())
class ConfirmLoTEScopeCommandImpl(
    execution: SessionExecution,
    private val scopeConfirmationService: LoTEScopeConfirmationService,
) : TypedServiceCommandAdapter<ConfirmLoTEScopeArgs, ConfirmLoTEScopeResult, IdkError>(
        commandId = ConfirmLoTEScopeCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<ConfirmLoTEScopeArgs>(),
        outputTypeToken = typeToken<ConfirmLoTEScopeResult>(),
    ),
    ConfirmLoTEScopeCommand {
    override val commandId: String get() = ConfirmLoTEScopeCommand.COMMAND_ID

    override suspend fun doExecute(
        args: ConfirmLoTEScopeArgs,
        applyDuring: (ConfirmLoTEScopeArgs) -> ConfirmLoTEScopeArgs,
    ): IdkResult<ConfirmLoTEScopeResult, IdkError> {
        val applied = applyDuring(args)
        val certDer =
            runCatching { decodeCertBase64OrPem(applied.certificateBase64OrPem) }.getOrElse { error ->
                return Ok(
                    ConfirmLoTEScopeResult(
                        scopeResult = LoTEScopeResult.INDETERMINATE,
                        status = LoTEProcessStatus.PROCESS_FAILED,
                        subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                        details = "Invalid certificate encoding: ${error.message}",
                    ),
                )
            }
        val pastLoTE =
            applied.authenticatedPastLoTEJson?.let { json ->
                runCatching { LoTEJson.parse(json) }.getOrElse { error ->
                    return Ok(
                        ConfirmLoTEScopeResult(
                            scopeResult = LoTEScopeResult.INDETERMINATE,
                            status = LoTEProcessStatus.PROCESS_FAILED,
                            subStatus = LoTEProcessSubStatus.FORMAT_FAILURE,
                            details = "Invalid authenticatedPastLoTEJson: ${error.message}",
                        ),
                    )
                }
            }

        val output =
            scopeConfirmationService.confirmScope(
                LoTEScopeConfirmationInput(
                    certDer = certDer,
                    targetSti = applied.targetSti,
                    targetStatuses = applied.targetStatuses,
                    loTEConstraints = applied.loTEConstraints,
                    loLoTEConstraints = applied.loLoTEConstraints,
                    dateTime = applied.dateTime,
                    x509ValParams = applied.x509ValParams,
                    poeSet = applied.poeSet,
                    certVd = applied.certVd,
                    authenticatedPastLoTE = pastLoTE,
                ),
            )

        return Ok(
            ConfirmLoTEScopeResult(
                scopeResult = output.scopeResult,
                status = output.status,
                subStatus = output.subStatus,
                teServiceStatuses = output.teServiceStatuses,
                matchedEntityNames = output.matchedEntries.mapNotNull { it.trustedEntity.trustedEntityInformation.name.firstOrNull()?.value }.distinct(),
                matchedServiceTypes = output.matchedEntries.mapNotNull { it.service.serviceInformation.serviceTypeIdentifier }.distinct(),
                details = output.details,
            ),
        )
    }
}

@ContributesTo(SessionScope::class)
interface ConfirmLoTEScopeCommandDescriptors {
    @Provides @IntoMap
    @StringKey(ConfirmLoTEScopeCommand.COMMAND_ID)
    fun confirmLoTEScope(command: ConfirmLoTEScopeCommand): ServiceCommand<*, *, *> = command
}
