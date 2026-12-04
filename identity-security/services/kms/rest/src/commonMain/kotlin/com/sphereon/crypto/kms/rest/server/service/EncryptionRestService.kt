/*
 * Copyright (c) 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.sphereon.crypto.kms.rest.server.service

import com.sphereon.crypto.kms.rest.api.generated.models.DecryptRequest
import com.sphereon.crypto.kms.rest.api.generated.models.DecryptResponse
import com.sphereon.crypto.kms.rest.api.generated.models.EncryptRequest
import com.sphereon.crypto.kms.rest.api.generated.models.EncryptResponse
import com.sphereon.crypto.kms.rest.api.generated.models.KeyAgreementRequest
import com.sphereon.crypto.kms.rest.api.generated.models.KeyAgreementResponse
import com.sphereon.crypto.kms.rest.api.generated.models.UnwrapKeyRequest
import com.sphereon.crypto.kms.rest.api.generated.models.UnwrapKeyResponse
import com.sphereon.crypto.kms.rest.api.generated.models.WrapKeyRequest
import com.sphereon.crypto.kms.rest.api.generated.models.WrapKeyResponse
import com.sphereon.crypto.kms.rest.server.adapter.GenerateKemKeyRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.GenerateKemKeyRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.HpkeOpenRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.HpkeOpenRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.HpkeSealRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.HpkeSealRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.KemDecapsulateRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.KemDecapsulateRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.KemEncapsulateRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.KemEncapsulateRestResponse
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@OptIn(ExperimentalObjCName::class)
@ObjCName("EncryptionRestService", exact = true)
interface EncryptionRestService {
    suspend fun encrypt(request: EncryptRequest): EncryptResponse

    suspend fun decrypt(request: DecryptRequest): DecryptResponse

    suspend fun wrapKey(request: WrapKeyRequest): WrapKeyResponse

    suspend fun unwrapKey(request: UnwrapKeyRequest): UnwrapKeyResponse

    suspend fun performKeyAgreement(request: KeyAgreementRequest): KeyAgreementResponse

    suspend fun generateKemKey(request: GenerateKemKeyRestRequest): GenerateKemKeyRestResponse

    suspend fun kemEncapsulate(request: KemEncapsulateRestRequest): KemEncapsulateRestResponse

    suspend fun kemDecapsulate(request: KemDecapsulateRestRequest): KemDecapsulateRestResponse

    suspend fun hpkeSeal(request: HpkeSealRestRequest): HpkeSealRestResponse

    suspend fun hpkeOpen(request: HpkeOpenRestRequest): HpkeOpenRestResponse
}
