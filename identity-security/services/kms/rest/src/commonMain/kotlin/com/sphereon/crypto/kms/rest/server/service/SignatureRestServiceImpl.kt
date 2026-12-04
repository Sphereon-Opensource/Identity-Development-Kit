package com.sphereon.crypto.kms.rest.server.service

import com.sphereon.crypto.core.KeyInfoType
import com.sphereon.crypto.core.kms.CompositeSignatureAlgorithm
import com.sphereon.crypto.core.kms.KeyManagerService
import com.sphereon.crypto.core.kms.command.CreateCompositeSignatureArgs
import com.sphereon.crypto.core.kms.command.CreateCompositeSignatureCommand
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyArgs
import com.sphereon.crypto.core.kms.command.GenerateCompositeKeyCommand
import com.sphereon.crypto.core.kms.command.VerifyCompositeSignatureArgs
import com.sphereon.crypto.core.kms.command.VerifyCompositeSignatureCommand
import com.sphereon.crypto.kms.rest.api.generated.infrastructure.Base64ByteArray
import com.sphereon.crypto.kms.rest.server.adapter.CompositeGenerateKeyPairRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.CompositeGenerateKeyPairRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.CompositeSignRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.CompositeSignRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.CompositeVerifyRestRequest
import com.sphereon.crypto.kms.rest.server.adapter.CompositeVerifyRestResponse
import com.sphereon.crypto.kms.rest.server.adapter.KmsRestErrorException
import com.sphereon.crypto.kms.rest.server.adapter.httpStatusForIdkError
import com.sphereon.crypto.kms.rest.api.mapper.toSdk
import com.sphereon.di.session.SessionScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.binding
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

@Inject
@SingleIn(SessionScope::class)
@ContributesBinding(SessionScope::class, binding = binding<SignatureRestService>())
@OptIn(ExperimentalObjCName::class)
@ObjCName("SignatureRestServiceImpl", exact = true)
class SignatureRestServiceImpl(
    private val kms: KeyManagerService,
    private val generateCompositeKeyCommand: GenerateCompositeKeyCommand,
    private val createCompositeSignatureCommand: CreateCompositeSignatureCommand,
    private val verifyCompositeSignatureCommand: VerifyCompositeSignatureCommand,
) : SignatureRestService {
    override suspend fun createRawSignature(
        keyInfo: KeyInfoType<*>,
        input: ByteArray,
    ): ByteArray =
        kms.createRawSignature(
            keyInfo = keyInfo,
            input = input,
            requireX5Chain = true,
        )

    override suspend fun isValidRawSignature(
        keyInfo: KeyInfoType<*>,
        input: ByteArray,
        signature: ByteArray,
    ): Boolean =
        runCatching {
            kms.isValidRawSignature(
                keyInfo = keyInfo,
                input = input,
                signature = signature,
            )
        }.getOrElse { exception ->
            when (exception) {
                is IllegalStateException -> false
                else -> throw exception
            }
        }

    override suspend fun generateCompositeKeyPair(
        request: CompositeGenerateKeyPairRestRequest,
    ): CompositeGenerateKeyPairRestResponse {
        val algorithm = parseCompositeAlgorithm(request.algorithm)
        val result =
            generateCompositeKeyCommand.execute(
                GenerateCompositeKeyArgs(
                    algorithm = algorithm,
                    alias = request.alias,
                    providerId = request.providerId,
                ),
            )
        val generated =
            result.getOrElse {
                throw KmsRestErrorException(
                    statusCode = httpStatusForIdkError(it),
                    errorCode = it.code,
                    message = it.message.defaultMessage ?: "Composite key generation failed",
                )
            }
        return CompositeGenerateKeyPairRestResponse(
            alias = generated.alias,
            kid = generated.kid,
            providerId = generated.providerId,
            algorithm = generated.algorithm.identifier,
            publicKey = Base64ByteArray(generated.publicKeyBytes),
        )
    }

    override suspend fun createCompositeSignature(request: CompositeSignRestRequest): CompositeSignRestResponse {
        val algorithm = parseCompositeAlgorithm(request.algorithm)
        require(request.keyInfo.key == null) {
            "Composite signing requires a managed KMS key selector (alias or kid); inline key material is not accepted over HTTP"
        }
        val result =
            createCompositeSignatureCommand.execute(
                CreateCompositeSignatureArgs(
                    keyInfo = request.keyInfo.toSdk(),
                    algorithm = algorithm,
                    input = request.input.value,
                    providerId = request.providerId,
                ),
            )
        val signed =
            result.getOrElse {
                throw KmsRestErrorException(
                    statusCode = httpStatusForIdkError(it),
                    errorCode = it.code,
                    message = it.message.defaultMessage ?: "Composite signing failed",
                )
            }
        return CompositeSignRestResponse(
            algorithm = signed.algorithm.identifier,
            signature = Base64ByteArray(signed.signature),
        )
    }

    override suspend fun verifyCompositeSignature(request: CompositeVerifyRestRequest): CompositeVerifyRestResponse {
        val algorithm = parseCompositeAlgorithm(request.algorithm)
        require(request.publicKey != null || request.keyInfo != null) {
            "Composite verification requires either 'publicKey' or 'keyInfo'"
        }
        val result =
            verifyCompositeSignatureCommand.execute(
                VerifyCompositeSignatureArgs(
                    algorithm = algorithm,
                    publicKeyBytes = request.publicKey?.value,
                    keyInfo = request.keyInfo?.toSdk(),
                    input = request.input.value,
                    signature = request.signature.value,
                    providerId = request.providerId,
                ),
            )
        val verified =
            result.getOrElse {
                throw KmsRestErrorException(
                    statusCode = httpStatusForIdkError(it),
                    errorCode = it.code,
                    message = it.message.defaultMessage ?: "Composite verification failed",
                )
            }
        return CompositeVerifyRestResponse(isValid = verified.isValid)
    }

    private fun parseCompositeAlgorithm(raw: String): CompositeSignatureAlgorithm =
        CompositeSignatureAlgorithm.fromIdentifier(raw.trim())
            ?: throw IllegalArgumentException("Unsupported composite signature algorithm: '$raw'")

    @ContributesTo(SessionScope::class)
    interface Graph {
        val signatureRestService: SignatureRestService
    }
}
