package com.sphereon.openid.oid4vp.verifier.federation

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

class VerifierFederationMetadataTest {
    @Test
    fun standingFormatsAreOnlyTheFormatsTheVerifierVerifies() {
        assertEquals(
            setOf("dc+sd-jwt", "mso_mdoc", "jwt_vc_json", "ldp_vc", "vc", "vc+jwt", "vc+cose"),
            VerifierFederationMetadata.VP_FORMATS_SUPPORTED.keys,
        )
        // VCDM 2.0 formats the verifier does not verify are never advertised.
        assertFalse("vc+sd-jwt" in VerifierFederationMetadata.VP_FORMATS_SUPPORTED)
    }

    @Test
    fun aVcCoseQueryAdvertisesTheJwsAlgorithmsOfItsPresentation() {
        val vcCose = VerifierFederationMetadata.vpFormatsFor(listOf("vc+cose"))
        assertEquals(setOf("vc+cose"), vcCose.keys)
        assertEquals(listOf("ES256"), vcCose.getValue("vc+cose").algValuesSupported)
    }

    @Test
    fun aVcQueryAdvertisesVcdm20DataIntegrityAndAVcJwtQueryAdvertisesJwsAlgorithms() {
        val vc = VerifierFederationMetadata.vpFormatsFor(listOf("vc"))
        assertEquals(setOf("vc"), vc.keys)
        assertEquals(listOf("DataIntegrityProof"), vc.getValue("vc").proofTypeValues)
        assertEquals(listOf("eddsa-rdfc-2022", "eddsa-jcs-2022", "ecdsa-rdfc-2019"), vc.getValue("vc").cryptosuiteValues)
        val vcJwt = VerifierFederationMetadata.vpFormatsFor(listOf("vc+jwt"))
        assertEquals(setOf("vc+jwt"), vcJwt.keys)
        assertEquals(listOf("ES256"), vcJwt.getValue("vc+jwt").algValuesSupported)
    }

    @Test
    fun anLdpVcQueryAdvertisesDataIntegrityProofsAndTheVerifiedCryptosuites() {
        val ldpVc = VerifierFederationMetadata.vpFormatsFor(listOf("ldp_vc"))
        assertEquals(setOf("ldp_vc"), ldpVc.keys)
        assertEquals(listOf("DataIntegrityProof"), ldpVc.getValue("ldp_vc").proofTypeValues)
        assertEquals(listOf("eddsa-rdfc-2022", "eddsa-jcs-2022", "ecdsa-rdfc-2019"), ldpVc.getValue("ldp_vc").cryptosuiteValues)
    }

    @Test
    fun requestAdvertisesOnlyTheFormatsItsQueryAsksFor() {
        assertEquals(setOf("dc+sd-jwt"), VerifierFederationMetadata.vpFormatsFor(listOf("dc+sd-jwt", "dc+sd-jwt")).keys)
        assertEquals(setOf("dc+sd-jwt", "mso_mdoc"), VerifierFederationMetadata.vpFormatsFor(listOf("dc+sd-jwt", "mso_mdoc")).keys)
        assertFalse("jwt_vc_json-ld" in VerifierFederationMetadata.vpFormatsFor(listOf("dc+sd-jwt")))
    }

    @Test
    fun formatsOutsideOpenId4vpAreNeverAdvertised() {
        assertFalse("jwt_vc_json-ld" in VerifierFederationMetadata.vpFormatsFor(listOf("jwt_vc_json-ld", "dc+sd-jwt")))
        assertEquals(VerifierFederationMetadata.VP_FORMATS_SUPPORTED, VerifierFederationMetadata.vpFormatsFor(listOf("jwt_vc_json-ld")))
    }

    @Test
    fun unknownFormatsFallBackToTheStandingFormats() {
        assertEquals(VerifierFederationMetadata.VP_FORMATS_SUPPORTED, VerifierFederationMetadata.vpFormatsFor(listOf("x-unknown")))
        assertEquals(VerifierFederationMetadata.VP_FORMATS_SUPPORTED, VerifierFederationMetadata.vpFormatsFor(emptyList()))
    }
}
