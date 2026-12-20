/*
 * Copyright 2023-2026 Sphereon International B.V.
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

@file:OptIn(ExperimentalUuidApi::class)

package com.sphereon.data.store.credential.design.impl

import com.sphereon.core.api.Err
import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.data.store.blob.digest.DigestAlg
import com.sphereon.data.store.blob.BlobDescriptor
import com.sphereon.data.store.blob.BlobInfo
import com.sphereon.data.store.blob.BlobInfoType
import com.sphereon.data.store.blob.BlobService
import com.sphereon.data.store.blob.BlobStoreIdResolver
import com.sphereon.data.store.blob.ListOptions
import com.sphereon.data.store.blob.ListResult
import com.sphereon.data.store.blob.MetadataSearchQuery
import com.sphereon.data.store.blob.PutOptions
import com.sphereon.data.store.blob.ResolvedBlobInfo
import com.sphereon.data.store.blob.TempUrlOptions
import com.sphereon.data.store.blob.TempUrlResult
import com.sphereon.data.store.blob.cas.ContentAddress
import com.sphereon.data.store.blob.cas.ContentAddressDescriptor
import com.sphereon.data.store.credential.design.config.CredentialDesignConfigProvider
import com.sphereon.data.store.credential.design.impl.DesignExternalFetcher
import com.sphereon.data.store.credential.design.impl.DesignFetchResult
import com.sphereon.data.store.credential.design.model.CredentialDesignModuleConfig
import com.sphereon.data.store.credential.design.model.CredentialDesignRecord
import com.sphereon.data.store.credential.design.model.CredentialTypeDescriptor
import com.sphereon.data.store.credential.design.model.CredentialTypeFormat
import com.sphereon.data.store.credential.design.model.DesignEntityType
import com.sphereon.data.store.credential.design.model.DesignSourceType
import com.sphereon.data.store.credential.design.model.ImportExternalDesignInput
import com.sphereon.data.store.credential.design.model.DerivedRenderHintsRecord
import com.sphereon.data.store.credential.design.model.DesignAssetType
import com.sphereon.data.store.credential.design.model.GetDesignAssetInput
import com.sphereon.data.store.credential.design.model.DesignBinding
import com.sphereon.data.store.credential.design.model.DesignBindingKey
import com.sphereon.data.store.credential.design.model.DesignFilter
import com.sphereon.data.store.credential.design.model.IssuerDesignRecord
import com.sphereon.data.store.credential.design.model.RenderVariantRecord
import com.sphereon.data.store.credential.design.model.SourceSnapshotRecord
import com.sphereon.data.store.credential.design.model.UploadDesignAssetInput
import com.sphereon.data.store.credential.design.model.UploadTenantAssetInput
import com.sphereon.data.store.credential.design.model.VerifierDesignRecord
import com.sphereon.data.store.credential.design.persistence.CredentialDesignRepository
import com.sphereon.data.store.credential.design.persistence.DerivedRenderHintsRepository
import com.sphereon.data.store.credential.design.persistence.IssuerDesignRepository
import com.sphereon.data.store.credential.design.persistence.RenderVariantRepository
import com.sphereon.data.store.credential.design.persistence.SourceSnapshotRepository
import com.sphereon.data.store.credential.design.persistence.VerifierDesignRepository
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

/**
 * Unit tests for [DefaultCredentialDesignService.uploadDesignAsset] and [getDesignAssetByHash].
 *
 * Verifies the CONTENT-ADDRESSED hosting scheme:
 * - the returned [com.sphereon.data.store.asset.model.AssetReference.uri] ends with
 *   `/public/assets/design/<64-hex-sha256>` (absolute when an external base URL is configured,
 *   relative otherwise), and carries a matching `integrity = "sha256-<base64>"`.
 * - uploading the SAME bytes twice yields the SAME uri/hash (dedup) and does not re-write the blob.
 * - different bytes produce a different hash.
 * - [getDesignAssetByHash] round-trips the stored bytes and content-type.
 */
class UploadDesignAssetTest {
    private val designId = Uuid.parse("550e8400-e29b-41d4-a716-446655440000")
    private val tenantId = "tenant-test-001"
    private val locale = "en"
    private val assetType = DesignAssetType.LOGO
    private val pngBytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52)
    private val jpegBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10)
    private val svgBytes = """<?xml version="1.0"?><!-- logo --><svg xmlns="http://www.w3.org/2000/svg"/>""".encodeToByteArray()
    private val pdfBytes = "%PDF-1.7\n1 0 obj\n".encodeToByteArray()
    private val htmlBytes = "<html><body><script>alert(1)</script></body></html>".encodeToByteArray()
    private val zipBytes = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00)
    private val randomBytes = byteArrayOf(0x13, 0x37, 0x00, 0x7F, 0x42, 0x01, 0x02, 0x03)
    private val contentType = "image/png"

    // SHA-256 of pngBytes, lowercase hex + standard base64.
    private val expectedHash = "02a3e298f1533f62558c58e4c70edcab9af5a50d62d925fd5390942020fb0fb8"
    private val expectedIntegrity = "sha256-AqPimPFTP2JVjFjkxw7cq5r1pQ1i2SX9U5CUICD7D7g="
    private val expectedBlobPath = "vc-designs/$tenantId/assets/by-hash/$expectedHash"

    // ---------------------------------------------------------------------------
    // Fixture helpers
    // ---------------------------------------------------------------------------

    private fun makeService(
        externalBaseUrl: String?,
        blobService: StubBlobService = StubBlobService(),
        externalFetcher: DesignExternalFetcher = StubDesignExternalFetcher(),
        designs: StubCredentialDesignRepository = StubCredentialDesignRepository(),
        variants: StubRenderVariantRepository = StubRenderVariantRepository(),
        snapshots: StubSourceSnapshotRepository = StubSourceSnapshotRepository(),
    ): DefaultCredentialDesignService {
        val config = CredentialDesignModuleConfig(externalBaseUrl = externalBaseUrl)
        val configProvider =
            object : CredentialDesignConfigProvider {
                override fun getConfig(): CredentialDesignModuleConfig = config
            }
        return DefaultCredentialDesignService(
            credentialDesignRepository = designs,
            issuerDesignRepository = StubIssuerDesignRepository(),
            verifierDesignRepository = StubVerifierDesignRepository(),
            renderVariantRepository = variants,
            sourceSnapshotRepository = snapshots,
            derivedRenderHintsRepository = StubDerivedRenderHintsRepository(),
            blobService = blobService,
            externalFetcher = externalFetcher,
            configProvider = configProvider,
            storeIds = BlobStoreIdResolver { "memory" },
        )
    }

    private fun makeInput(): UploadDesignAssetInput =
        UploadDesignAssetInput(
            designId = designId,
            locale = locale,
            assetType = assetType,
            data = pngBytes,
            contentType = contentType,
        )

    // ---------------------------------------------------------------------------
    // Tests
    // ---------------------------------------------------------------------------

    @Test
    fun mismatchedVctMetadataDoesNotPersistASnapshotOrDesign() = runTest {
        val blobs = StubBlobService()
        val fetcher = object : DesignExternalFetcher {
            override suspend fun fetch(url: String, ifNoneMatch: String?, maxSizeBytes: Long): IdkResult<DesignFetchResult, IdkError> =
                Ok(DesignFetchResult("""{"vct":"urn:other"}""".encodeToByteArray(), "application/json", null))
        }
        val input = ImportExternalDesignInput(
            entityType = DesignEntityType.CREDENTIAL,
            bindings = listOf(DesignBinding(vct = "urn:requested")),
            sourceUrl = "https://example.test/vct", sourceType = DesignSourceType.SD_JWT_VCT_METADATA,
            credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:requested"),
        )
        val result = makeService(null, blobService = blobs, externalFetcher = fetcher).importExternalDesign(tenantId, input)
        assertTrue(result.isErr)
        assertEquals(0, blobs.storeCount)
    }

    @Test
    fun oid4vciImportReopensAppearanceAndRetainsExactSourceEnvelope() = runTest {
        val raw = """{"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential","credential_configurations_supported":{"source-award":{"format":"dc+sd-jwt","vct":"urn:award","display":[{"name":"Award","locale":"en","background_color":"#123456","text_color":"#ffffff","logo":{"uri":"https://issuer.example/logo.png","alt_text":"Issuer"}}]}}}"""
        val blobs = StubBlobService()
        val designs = StubCredentialDesignRepository()
        val variants = StubRenderVariantRepository()
        val snapshots = StubSourceSnapshotRepository()
        val fetcher = object : DesignExternalFetcher {
            override suspend fun fetch(url: String, ifNoneMatch: String?, maxSizeBytes: Long): IdkResult<DesignFetchResult, IdkError> =
                Ok(DesignFetchResult(raw.encodeToByteArray(), "application/json", "source-etag"))
        }
        val service = makeService(null, blobs, fetcher, designs, variants, snapshots)
        val result = service.importExternalDesign(tenantId, ImportExternalDesignInput(
            entityType = DesignEntityType.CREDENTIAL,
            bindings = listOf(DesignBinding(credentialConfigurationId = "destination-award")),
            credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:award"),
            sourceUrl = "https://issuer.example/.well-known/openid-credential-issuer",
            sourceType = DesignSourceType.OID4VCI_CREDENTIAL_CONFIGURATION,
            sourceConfigurationId = "source-award",
        ))
        assertTrue(result.isOk)
        val reopened = designs.findById(tenantId, result.value.id)!!
        assertEquals("Award", reopened.displays.single().name)
        val variant = variants.findById(tenantId, reopened.renderVariantIds.single())!!
        assertEquals("#123456", variant.backgroundColor)
        assertEquals("#ffffff", variant.textColor)
        assertEquals("https://issuer.example/logo.png", variant.logo?.uri)
        val snapshot = snapshots.findById(tenantId, reopened.sourceSnapshotIds.single())!!
        assertEquals(snapshot.id, variant.sourceSnapshotId)
        assertEquals("sha256-GSIXLJsHFURI4fKWU4rLAVbRwpIoIVmKGkPy+HhZuJ0=", snapshot.integrity)
        assertEquals(raw, blobs.getBlob(snapshot.contentBlob).value.data.decodeToString())
    }

    @Test
    fun oid4vciImportRejectsMissingOrMismatchedSourceBeforeSnapshot() = runTest {
        val raw = """{"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential","credential_configurations_supported":{"source-award":{"format":"dc+sd-jwt","vct":"urn:other"}}}"""
        val blobs = StubBlobService()
        val fetcher = object : DesignExternalFetcher {
            override suspend fun fetch(url: String, ifNoneMatch: String?, maxSizeBytes: Long): IdkResult<DesignFetchResult, IdkError> =
                Ok(DesignFetchResult(raw.encodeToByteArray(), "application/json", null))
        }
        val service = makeService(null, blobService = blobs, externalFetcher = fetcher)
        val input = ImportExternalDesignInput(
            entityType = DesignEntityType.CREDENTIAL,
            bindings = listOf(DesignBinding(credentialConfigurationId = "destination")),
            credentialType = CredentialTypeDescriptor(CredentialTypeFormat.SD_JWT_VC, vct = "urn:award"),
            sourceUrl = "https://issuer.example/metadata", sourceType = DesignSourceType.OID4VCI_CREDENTIAL_CONFIGURATION,
            sourceConfigurationId = "source-award",
        )
        assertTrue(service.importExternalDesign(tenantId, input).isErr)
        assertTrue(service.importExternalDesign(tenantId, input.copy(sourceConfigurationId = "missing")).isErr)
        assertEquals(0, blobs.storeCount)
    }

    @Test
    fun uploadDesignAsset_storesRelativeUriEvenWhenExternalBaseUrlConfigured() =
        runTest {
            // Upload ALWAYS stores the RELATIVE content-addressed URI now: the per-tenant absolute
            // host is applied at SERVE time (PublicDesignAssetPaths.toAbsolute), not pinned to a
            // single static config base — so multi-tenant gateway logos carry each tenant's host.
            val externalBaseUrl = "https://issuer.example.com"
            val service = makeService(externalBaseUrl)

            val result = service.uploadDesignAsset(tenantId, makeInput())

            assertTrue(result.isOk)
            val ref = result.value
            assertEquals("/public/assets/design/$expectedHash.png", ref.uri)
            assertEquals(expectedIntegrity, ref.integrity)
            // Extension is appended; hash is NOT extended — same 64-hex prefix
            assertTrue(ref.uri.endsWith("/$expectedHash.png"))
        }

    @Test
    fun uploadDesignAsset_withoutExternalBaseUrl_returnsRelativeContentAddressedUri() =
        runTest {
            val service = makeService(externalBaseUrl = null)

            val result = service.uploadDesignAsset(tenantId, makeInput())

            assertTrue(result.isOk)
            val ref = result.value
            assertEquals("/public/assets/design/$expectedHash.png", ref.uri)
            assertEquals(expectedIntegrity, ref.integrity)
        }

    @Test
    fun uploadDesignAsset_pngInput_uriEndsWith64HexDotPng() =
        runTest {
            val service = makeService(externalBaseUrl = null)

            val result = service.uploadDesignAsset(tenantId, makeInput())

            assertTrue(result.isOk)
            val uri = result.value.uri
            // URI leaf must be exactly <64-hex-hash>.png
            val leaf = uri.substringAfterLast('/')
            assertTrue(leaf.endsWith(".png"), "Expected leaf to end with .png but was: $leaf")
            val hashPart = leaf.substringBefore('.')
            assertEquals(64, hashPart.length, "Hash part must be 64 hex chars, got: $hashPart")
            assertEquals(expectedHash, hashPart)
        }

    @Test
    fun uploadDesignAsset_declaredTypeIgnored_storesAndServesDetectedType() =
        runTest {
            for (declared in listOf("application/octet-stream", "", "image/svg+xml", "text/html")) {
                val blob = StubBlobService()
                val service = makeService(externalBaseUrl = null, blobService = blob)

                val result = service.uploadDesignAsset(tenantId, makeInput().copy(contentType = declared))

                assertTrue(result.isOk, "Upload declared as '$declared' failed: ${if (result.isErr) result.error else ""}")
                assertEquals("image/png", result.value.contentType)
                assertEquals("/public/assets/design/$expectedHash.png", result.value.uri)
                assertEquals("image/png", blob.contentTypeAt(expectedBlobPath))
                assertEquals("image/png", service.getDesignAssetByHash(tenantId, expectedHash).value.contentType)
            }
        }

    @Test
    fun uploadDesignAsset_eachAllowedImageType_storedWithDetectedTypeAndExtension() =
        runTest {
            val cases = listOf(pngBytes to ("image/png" to "png"), jpegBytes to ("image/jpeg" to "jpg"), svgBytes to ("image/svg+xml" to "svg"))
            for (assetType in listOf(DesignAssetType.LOGO, DesignAssetType.BACKGROUND_IMAGE)) {
                for ((bytes, expected) in cases) {
                    val service = makeService(externalBaseUrl = null)
                    val result = service.uploadDesignAsset(tenantId, makeInput().copy(assetType = assetType, data = bytes, contentType = "application/octet-stream"))
                    assertTrue(result.isOk)
                    assertEquals(expected.first, result.value.contentType)
                    assertTrue(result.value.uri.endsWith(".${expected.second}"), result.value.uri)
                }
            }
        }

    @Test
    fun uploadDesignAsset_pdfTemplate_storedAsPdf() =
        runTest {
            val blob = StubBlobService()
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val result = service.uploadDesignAsset(tenantId, makeInput().copy(assetType = DesignAssetType.PDF_TEMPLATE, data = pdfBytes, contentType = "application/octet-stream"))

            assertTrue(result.isOk)
            assertEquals("application/pdf", result.value.contentType)
            assertTrue(result.value.uri.endsWith(".pdf"), result.value.uri)
            assertEquals("application/pdf", blob.contentTypeAt(result.value.localBlob!!.path!!))
        }

    @Test
    fun uploadDesignAsset_nonImageAsLogoOrBackground_refusedAndNothingStored() =
        runTest {
            for (assetType in listOf(DesignAssetType.LOGO, DesignAssetType.BACKGROUND_IMAGE)) {
                for (bytes in listOf(htmlBytes, zipBytes, randomBytes, pdfBytes)) {
                    val blob = StubBlobService()
                    val service = makeService(externalBaseUrl = null, blobService = blob)

                    val result = service.uploadDesignAsset(tenantId, makeInput().copy(assetType = assetType, data = bytes, contentType = "image/png"))

                    assertTrue(result.isErr)
                    assertEquals("ILLEGAL_ARGUMENT_ERROR", result.error.code)
                    val message = result.error.message.defaultMessage
                    listOf("image/png", "image/jpeg", "image/webp", "image/svg+xml").forEach { assertTrue(it in message, message) }
                    assertEquals(0, blob.storeCount)
                }
            }
        }

    @Test
    fun uploadDesignAsset_wrongTemplateContent_refusedAndNothingStored() =
        runTest {
            val blob = StubBlobService()
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val svgAsPdf = service.uploadDesignAsset(tenantId, makeInput().copy(assetType = DesignAssetType.PDF_TEMPLATE, data = svgBytes, contentType = "application/pdf"))
            val pngAsSvgTemplate = service.uploadDesignAsset(tenantId, makeInput().copy(assetType = DesignAssetType.SVG_TEMPLATE, data = pngBytes, contentType = "image/svg+xml"))

            assertTrue(svgAsPdf.isErr)
            assertTrue("application/pdf" in svgAsPdf.error.message.defaultMessage)
            assertTrue(pngAsSvgTemplate.isErr)
            assertTrue("image/svg+xml" in pngAsSvgTemplate.error.message.defaultMessage)
            assertEquals(0, blob.storeCount)
        }

    @Test
    fun uploadDesignAsset_bytesStoredUnderAnotherType_storedTypeReplaced() =
        runTest {
            val blob = StubBlobService()
            blob.seed(expectedBlobPath, pngBytes, "application/octet-stream")
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val result = service.uploadDesignAsset(tenantId, makeInput())

            assertTrue(result.isOk)
            assertEquals("/public/assets/design/$expectedHash.png", result.value.uri)
            assertEquals("image/png", blob.contentTypeAt(expectedBlobPath))
            assertEquals("image/png", service.getDesignAssetByHash(tenantId, expectedHash).value.contentType)
        }

    @Test
    fun uploadTenantAsset_detectsTypeRefusesAndReplacesStoredType() =
        runTest {
            val blob = StubBlobService()
            blob.seed(expectedBlobPath, pngBytes, "application/octet-stream")
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val uploaded = service.uploadTenantAsset(tenantId, UploadTenantAssetInput(DesignAssetType.LOGO, pngBytes, "application/octet-stream"))
            assertTrue(uploaded.isOk)
            assertEquals("image/png", uploaded.value.contentType)
            assertEquals("/public/assets/design/$expectedHash.png", uploaded.value.uri)
            assertEquals("image/png", service.getDesignAssetByHash(tenantId, expectedHash).value.contentType)
            assertEquals(1, blob.contentAddressedStoreCount)

            val again = service.uploadTenantAsset(tenantId, UploadTenantAssetInput(DesignAssetType.LOGO, pngBytes, "image/png"))
            assertTrue(again.isOk)
            assertEquals(1, blob.contentAddressedStoreCount)

            val pdf = service.uploadTenantAsset(tenantId, UploadTenantAssetInput(DesignAssetType.PDF_TEMPLATE, pdfBytes, ""))
            assertTrue(pdf.isOk)
            assertEquals("application/pdf", pdf.value.contentType)
            assertTrue(pdf.value.uri.endsWith(".pdf"))

            val storesBeforeRefusals = blob.storeCount
            for (bytes in listOf(htmlBytes, zipBytes, randomBytes)) {
                val refused = service.uploadTenantAsset(tenantId, UploadTenantAssetInput(DesignAssetType.BACKGROUND_IMAGE, bytes, "image/png"))
                assertTrue(refused.isErr)
                assertEquals("ILLEGAL_ARGUMENT_ERROR", refused.error.code)
            }
            assertTrue(service.uploadTenantAsset(tenantId, UploadTenantAssetInput(DesignAssetType.LOGO, pdfBytes, "image/png")).isErr)
            assertTrue(service.uploadTenantAsset(tenantId, UploadTenantAssetInput(DesignAssetType.PDF_TEMPLATE, svgBytes, "application/pdf")).isErr)
            assertEquals(storesBeforeRefusals, blob.storeCount)
        }

    @Test
    fun uploadDesignAsset_localBlobPath_isContentAddressedStorageKey_notPublicUri() =
        runTest {
            val service = makeService(externalBaseUrl = "https://issuer.example.com")

            val result = service.uploadDesignAsset(tenantId, makeInput())

            assertTrue(result.isOk)
            val ref = result.value
            // localBlob path is the internal content-addressed storage key (no extension — raw hash only)
            assertEquals(expectedBlobPath, ref.localBlob?.path)
            // The PUBLIC URI carries the extension and is RELATIVE (host applied at serve time);
            // the internal blob path does NOT carry the extension.
            assertEquals("/public/assets/design/$expectedHash.png", ref.uri)
            assertTrue(ref.uri.endsWith("$expectedHash.png"))
        }

    @Test
    fun uploadDesignAsset_contentType_isPreserved() =
        runTest {
            val service = makeService(externalBaseUrl = null)

            val result = service.uploadDesignAsset(tenantId, makeInput())

            assertTrue(result.isOk)
            assertEquals(contentType, result.value.contentType)
        }

    @Test
    fun uploadDesignAsset_sameBytesTwice_dedupsToSameUriAndWritesOnce() =
        runTest {
            val blob = StubBlobService()
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val first = service.uploadDesignAsset(tenantId, makeInput())
            val second = service.uploadDesignAsset(tenantId, makeInput())

            assertTrue(first.isOk)
            assertTrue(second.isOk)
            assertEquals(first.value.uri, second.value.uri)
            assertEquals(first.value.integrity, second.value.integrity)
            // Identical bytes must not be written a second time.
            assertEquals(1, blob.contentAddressedStoreCount)
            assertEquals(2, blob.slotPointerStoreCount)
        }

    @Test
    fun uploadDesignAsset_differentBytes_produceDifferentHash() =
        runTest {
            val service = makeService(externalBaseUrl = null)

            val first = service.uploadDesignAsset(tenantId, makeInput())
            val otherInput =
                UploadDesignAssetInput(
                    designId = designId,
                    locale = locale,
                    assetType = assetType,
                    data = jpegBytes,
                    contentType = contentType,
                )
            val second = service.uploadDesignAsset(tenantId, otherInput)

            assertTrue(first.isOk)
            assertTrue(second.isOk)
            assertTrue(first.value.uri != second.value.uri)
        }

    @Test
    fun getDesignAssetByHash_roundTripsBytesAndContentType() =
        runTest {
            val blob = StubBlobService()
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val uploaded = service.uploadDesignAsset(tenantId, makeInput())
            assertTrue(uploaded.isOk)

            val fetched = service.getDesignAssetByHash(tenantId, expectedHash)
            assertTrue(fetched.isOk)
            assertEquals(pngBytes.toList(), fetched.value.data.toList())
            assertEquals(contentType, fetched.value.contentType)
        }

    @Test
    fun getDesignAsset_afterUploadDesignAsset_returnsUploadedBytes() =
        runTest {
            val service = makeService(externalBaseUrl = null)
            val uploaded = service.uploadDesignAsset(tenantId, makeInput())
            assertTrue(uploaded.isOk)

            val fetched = service.getDesignAsset(tenantId, GetDesignAssetInput(designId, locale, assetType))

            assertTrue(fetched.isOk)
            assertEquals(pngBytes.toList(), fetched.value.data.toList())
            assertEquals(contentType, fetched.value.contentType)
            assertEquals(uploaded.value.uri, fetched.value.reference.uri)
            assertEquals(uploaded.value.integrity, fetched.value.reference.integrity)
        }

    @Test
    fun getDesignAsset_secondUploadToSameSlot_returnsLatestBytes() =
        runTest {
            val service = makeService(externalBaseUrl = null)
            service.uploadDesignAsset(tenantId, makeInput())
            val latestBytes = jpegBytes
            val latest = service.uploadDesignAsset(tenantId, makeInput().copy(data = latestBytes))
            assertTrue(latest.isOk)

            val fetched = service.getDesignAsset(tenantId, GetDesignAssetInput(designId, locale, assetType))

            assertTrue(fetched.isOk)
            assertEquals(latestBytes.toList(), fetched.value.data.toList())
            assertEquals(latest.value.uri, fetched.value.reference.uri)
            assertEquals(latest.value.integrity, fetched.value.reference.integrity)
        }

    @Test
    fun getDesignAsset_otherLocaleOrType_returnsNotFound() =
        runTest {
            val service = makeService(externalBaseUrl = null)
            service.uploadDesignAsset(tenantId, makeInput())

            val otherLocale = service.getDesignAsset(tenantId, GetDesignAssetInput(designId, "nl", assetType))
            val otherType = service.getDesignAsset(tenantId, GetDesignAssetInput(designId, locale, DesignAssetType.BACKGROUND_IMAGE))

            assertTrue(otherLocale.isErr)
            assertTrue(otherType.isErr)
            assertEquals(IdkError.NOT_FOUND_ERROR(message = "Design asset not found: LOGO for design $designId").code, otherLocale.error.code)
            assertEquals(IdkError.NOT_FOUND_ERROR(message = "Design asset not found: BACKGROUND_IMAGE for design $designId").code, otherType.error.code)
        }

    @Test
    fun uploadTenantAsset_doesNotFillADesignSlot() =
        runTest {
            val service = makeService(externalBaseUrl = null)
            val uploaded = service.uploadTenantAsset(tenantId, UploadTenantAssetInput(assetType, pngBytes, contentType))
            assertTrue(uploaded.isOk)

            val fetched = service.getDesignAsset(tenantId, GetDesignAssetInput(designId, locale, assetType))

            assertTrue(fetched.isErr)
            assertEquals(IdkError.NOT_FOUND_ERROR(message = "Design asset not found: LOGO for design $designId").code, fetched.error.code)
        }

    @Test
    fun getDesignAssetByHash_unknownHash_returnsNotFound() =
        runTest {
            val service = makeService(externalBaseUrl = null)

            val fetched = service.getDesignAssetByHash(tenantId, "deadbeef")
            assertTrue(fetched.isErr)
        }

    @Test
    fun getDesignAssetByHash_pathTraversalInput_returnsNotFoundWithoutCallingBlob() =
        runTest {
            val blob = StubBlobService()
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val fetched = service.getDesignAssetByHash(tenantId, "../../etc/passwd")

            assertTrue(fetched.isErr)
            assertEquals(
                IdkError.NOT_FOUND_ERROR(message = "Design asset not found").code,
                fetched.error.code,
            )
            // Blob store must NOT be called for invalid hashes
            assertEquals(0, blob.storeCount)
            assertEquals(0, blob.getCount)
        }

    @Test
    fun getDesignAssetByHash_shortHash_returnsNotFoundWithoutCallingBlob() =
        runTest {
            val blob = StubBlobService()
            val service = makeService(externalBaseUrl = null, blobService = blob)

            val fetched = service.getDesignAssetByHash(tenantId, "abc")

            assertTrue(fetched.isErr)
            assertEquals(
                IdkError.NOT_FOUND_ERROR(message = "Design asset not found").code,
                fetched.error.code,
            )
            assertEquals(0, blob.storeCount)
            assertEquals(0, blob.getCount)
        }

    @Test
    fun getDesignAssetByHash_validHash_doesNotRejectHashFormat() =
        runTest {
            val blob = StubBlobService()
            val service = makeService(externalBaseUrl = null, blobService = blob)

            // First upload so the blob exists
            service.uploadDesignAsset(tenantId, makeInput())

            // Valid 64-char lowercase hex hash passes format validation and reaches blob store
            val fetched = service.getDesignAssetByHash(tenantId, expectedHash)

            assertTrue(fetched.isOk)
            assertEquals(pngBytes.toList(), fetched.value.data.toList())
        }

    // ---------------------------------------------------------------------------
    // Minimal stubs
    // ---------------------------------------------------------------------------

    /** Minimal in-memory blob service: stores bytes + content-type by path, counts writes and reads. */
    private class StubBlobService : BlobService {
        private val store = mutableMapOf<String, Pair<ByteArray, String?>>()

        fun seed(path: String, data: ByteArray, contentType: String?) {
            store[path] = data to contentType
        }

        fun contentTypeAt(path: String): String? = store[path]?.second
        var storeCount: Int = 0
            private set
        var contentAddressedStoreCount: Int = 0
            private set
        var slotPointerStoreCount: Int = 0
            private set
        var getCount: Int = 0
            private set


        override suspend fun storeBlob(
            target: BlobInfo,
            data: ByteArray,
            options: PutOptions,
        ): IdkResult<BlobDescriptor, IdkError> {
            storeCount++
            val path = target.path ?: ""
            if (path.contains("/assets/by-hash/")) contentAddressedStoreCount++
            if (path.contains("/assets/slots/")) slotPointerStoreCount++
            store[path] = data to target.contentType
            return Ok(BlobDescriptor(path = path, storeId = "memory", sizeBytes = data.size.toLong(), contentType = target.contentType))
        }

        override suspend fun getBlob(info: BlobInfoType): IdkResult<ResolvedBlobInfo, IdkError> {
            getCount++
            val path = info.path ?: ""
            val entry = store[path] ?: return Err(IdkError.NOT_FOUND_ERROR(message = "blob not found: $path"))
            val descriptor = BlobDescriptor(path = path, storeId = "memory", sizeBytes = entry.first.size.toLong(), contentType = entry.second)
            return Ok(ResolvedBlobInfo.fromContent(info = info.toBlobInfo().copy(contentType = entry.second), data = entry.first, descriptor = descriptor))
        }

        override suspend fun getBlobInfo(info: BlobInfoType): IdkResult<BlobDescriptor, IdkError> {
            val path = info.path ?: ""
            val entry = store[path] ?: return Err(IdkError.NOT_FOUND_ERROR(message = "blob not found: $path"))
            return Ok(BlobDescriptor(path = path, storeId = "memory", sizeBytes = entry.first.size.toLong(), contentType = entry.second))
        }

        override suspend fun deleteBlob(info: BlobInfoType): IdkResult<Boolean, IdkError> = throw NotImplementedError()

        override suspend fun listBlobs(
            info: BlobInfo,
            options: ListOptions
        ): IdkResult<ListResult, IdkError> = throw NotImplementedError()

        override suspend fun copyBlob(
            source: BlobInfoType,
            destination: BlobInfo
        ): IdkResult<BlobDescriptor, IdkError> = throw NotImplementedError()

        override suspend fun moveBlob(
            source: BlobInfoType,
            destination: BlobInfo
        ): IdkResult<BlobDescriptor, IdkError> = throw NotImplementedError()

        override suspend fun casStore(
            info: BlobInfo,
            data: ByteArray,
            algorithm: DigestAlg
        ): IdkResult<ContentAddressDescriptor, IdkError> = throw NotImplementedError()

        override suspend fun casGet(
            info: BlobInfo,
            address: ContentAddress
        ): IdkResult<ResolvedBlobInfo, IdkError> = throw NotImplementedError()

        override suspend fun casVerify(
            info: BlobInfo,
            address: ContentAddress
        ): IdkResult<Boolean, IdkError> = throw NotImplementedError()

        override suspend fun findByMetadata(
            info: BlobInfo,
            query: MetadataSearchQuery
        ): IdkResult<List<BlobDescriptor>, IdkError> = throw NotImplementedError()

        override suspend fun createTempUrl(
            info: BlobInfoType,
            options: TempUrlOptions
        ): IdkResult<TempUrlResult, IdkError> = throw NotImplementedError()
    }

    private class StubDesignExternalFetcher : DesignExternalFetcher {
        override suspend fun fetch(
            url: String,
            ifNoneMatch: String?,
            maxSizeBytes: Long,
        ): IdkResult<DesignFetchResult, IdkError> = throw NotImplementedError()
    }

    private class StubCredentialDesignRepository : CredentialDesignRepository {
        private val records = mutableMapOf<Uuid, CredentialDesignRecord>()
        override suspend fun findById(
            tenantId: String,
            id: Uuid
        ): CredentialDesignRecord? = records[id]?.takeIf { it.tenantId == tenantId }

        override suspend fun findByBinding(
            tenantId: String,
            binding: DesignBinding
        ): List<CredentialDesignRecord> = emptyList()

        override suspend fun findByBindingKey(
            tenantId: String,
            bindingKey: DesignBindingKey,
            bindingValue: String
        ): List<CredentialDesignRecord> = emptyList()

        override suspend fun findAll(
            tenantId: String,
            filter: DesignFilter
        ): List<CredentialDesignRecord> = emptyList()

        override suspend fun create(record: CredentialDesignRecord): CredentialDesignRecord = record.also { records[it.id] = it }

        override suspend fun update(record: CredentialDesignRecord): CredentialDesignRecord = record

        override suspend fun delete(
            tenantId: String,
            id: Uuid
        ): Boolean = true
    }

    private class StubIssuerDesignRepository : IssuerDesignRepository {
        override suspend fun findById(
            tenantId: String,
            id: Uuid
        ): IssuerDesignRecord? = null

        override suspend fun findByBinding(
            tenantId: String,
            binding: DesignBinding
        ): List<IssuerDesignRecord> = emptyList()

        override suspend fun findByBindingKey(
            tenantId: String,
            bindingKey: DesignBindingKey,
            bindingValue: String
        ): List<IssuerDesignRecord> = emptyList()

        override suspend fun findAll(
            tenantId: String,
            filter: DesignFilter
        ): List<IssuerDesignRecord> = emptyList()

        override suspend fun create(record: IssuerDesignRecord): IssuerDesignRecord = record

        override suspend fun update(record: IssuerDesignRecord): IssuerDesignRecord = record

        override suspend fun delete(
            tenantId: String,
            id: Uuid
        ): Boolean = true
    }

    private class StubVerifierDesignRepository : VerifierDesignRepository {
        override suspend fun findById(
            tenantId: String,
            id: Uuid
        ): VerifierDesignRecord? = null

        override suspend fun findByBinding(
            tenantId: String,
            binding: DesignBinding
        ): List<VerifierDesignRecord> = emptyList()

        override suspend fun findByBindingKey(
            tenantId: String,
            bindingKey: DesignBindingKey,
            bindingValue: String
        ): List<VerifierDesignRecord> = emptyList()

        override suspend fun findAll(
            tenantId: String,
            filter: DesignFilter
        ): List<VerifierDesignRecord> = emptyList()

        override suspend fun create(record: VerifierDesignRecord): VerifierDesignRecord = record

        override suspend fun update(record: VerifierDesignRecord): VerifierDesignRecord = record

        override suspend fun delete(
            tenantId: String,
            id: Uuid
        ): Boolean = true
    }

    private class StubRenderVariantRepository : RenderVariantRepository {
        private val records = mutableMapOf<Uuid, RenderVariantRecord>()
        override suspend fun findById(
            tenantId: String,
            id: Uuid
        ): RenderVariantRecord? = records[id]?.takeIf { it.tenantId == tenantId }

        override suspend fun findAll(
            tenantId: String,
            filter: DesignFilter
        ): List<RenderVariantRecord> = emptyList()

        override suspend fun create(record: RenderVariantRecord): RenderVariantRecord = record.also { records[it.id] = it }

        override suspend fun update(record: RenderVariantRecord): RenderVariantRecord = record

        override suspend fun delete(
            tenantId: String,
            id: Uuid
        ): Boolean = true
    }

    private class StubSourceSnapshotRepository : SourceSnapshotRepository {
        private val records = mutableMapOf<Uuid, SourceSnapshotRecord>()
        override suspend fun findById(
            tenantId: String,
            id: Uuid
        ): SourceSnapshotRecord? = records[id]?.takeIf { it.tenantId == tenantId }

        override suspend fun findBySaid(
            tenantId: String,
            said: String
        ): SourceSnapshotRecord? = null

        override suspend fun create(record: SourceSnapshotRecord): SourceSnapshotRecord = record.also { records[it.id] = it }

        override suspend fun listByDesignId(
            tenantId: String,
            designId: Uuid
        ): List<SourceSnapshotRecord> = emptyList()
    }

    private class StubDerivedRenderHintsRepository : DerivedRenderHintsRepository {
        override suspend fun findById(
            tenantId: String,
            id: Uuid
        ): DerivedRenderHintsRecord? = null

        override suspend fun create(record: DerivedRenderHintsRecord): DerivedRenderHintsRecord = record

        override suspend fun delete(
            tenantId: String,
            id: Uuid
        ): Boolean = true
    }
}
