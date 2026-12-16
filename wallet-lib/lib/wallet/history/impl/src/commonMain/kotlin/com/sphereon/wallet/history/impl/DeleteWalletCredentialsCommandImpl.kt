/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.history.impl

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.binary.typeToken
import com.sphereon.core.api.context.SessionExecution
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.service.TypedServiceCommandAdapter
import com.sphereon.di.session.SessionScope
import com.sphereon.wallet.history.DeleteWalletCredentialsArgs
import com.sphereon.wallet.history.DeleteWalletCredentialsCommand
import com.sphereon.wallet.history.DeleteWalletCredentialsResult
import com.sphereon.wallet.history.WalletRecordedCredentialDeletion
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn

@Inject
@SingleIn(SessionScope::class)
class DeleteWalletCredentialsCommandImpl(
    execution: SessionExecution,
    private val deletion: WalletRecordedCredentialDeletion,
) : TypedServiceCommandAdapter<DeleteWalletCredentialsArgs, DeleteWalletCredentialsResult, IdkError>(
        commandId = DeleteWalletCredentialsCommand.COMMAND_ID,
        execution = execution,
        inputTypeToken = typeToken<DeleteWalletCredentialsArgs>(),
        outputTypeToken = typeToken<DeleteWalletCredentialsResult>(),
    ),
    DeleteWalletCredentialsCommand {
    override val commandId: String get() = DeleteWalletCredentialsCommand.COMMAND_ID

    override suspend fun doExecute(
        args: DeleteWalletCredentialsArgs,
        applyDuring: (DeleteWalletCredentialsArgs) -> DeleteWalletCredentialsArgs,
    ): IdkResult<DeleteWalletCredentialsResult, IdkError> {
        val input = applyDuring(args)
        return deletion.deleteSelection(execution, input)
    }
}
