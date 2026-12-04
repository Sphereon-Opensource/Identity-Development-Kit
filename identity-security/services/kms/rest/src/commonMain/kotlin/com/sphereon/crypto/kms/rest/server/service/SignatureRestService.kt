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

package com.sphereon.crypto.kms.rest.server.service

import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.kms.rest.server.adapter.CompositeGenerateKeyPairRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.CompositeGenerateKeyPairRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.CompositeSignRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.CompositeSignRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.CompositeVerifyRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.CompositeVerifyRestResponse
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@OptIn(ExperimentalObjCName::class)
@ObjCName("SignatureRestService", exact = true)
interface SignatureRestService {
    suspend fun createRawSignature(
        keyInfo: KeyInfoType<*>,
        input: ByteArray,
    ): ByteArray

    suspend fun isValidRawSignature(
        keyInfo: KeyInfoType<*>,
        input: ByteArray,
        signature: ByteArray,
    ): Boolean

    suspend fun generateCompositeKeyPair(request: CompositeGenerateKeyPairRestRequest): CompositeGenerateKeyPairRestResponse

    suspend fun createCompositeSignature(request: CompositeSignRestRequest): CompositeSignRestResponse

    suspend fun verifyCompositeSignature(request: CompositeVerifyRestRequest): CompositeVerifyRestResponse
}
