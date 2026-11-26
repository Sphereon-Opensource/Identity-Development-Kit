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
 */

package com.sphereon.openid.oid4vci.issuer.command

import com.sphereon.core.api.error.ErrorCategory
import com.sphereon.core.api.error.IdkError

/**
 * Error code with which the issuer refuses to issue from a credential design version that has to be reviewed first, or
 * from an issuance session that has no design selection of its own.
 */
const val ISSUANCE_DESIGN_REBIND_REQUIRED: String = "issuance_design_rebind_required"

/**
 * Refusal of a credential offer whose credential configuration pins a design version that still awaits review, such as
 * a design that predates an upgrade. The state is known and the caller resolves it, so it is a conflict.
 */
fun issuanceDesignReviewRequiredError(): IdkError =
    IdkError.fromString(
        code = ISSUANCE_DESIGN_REBIND_REQUIRED,
        message =
            "The credential design of this credential configuration was created before the upgrade and has to be " +
                "reviewed and recovered before credentials can be issued from it. See the upgrade guide.",
        category = ErrorCategory.CONFLICT,
    )
