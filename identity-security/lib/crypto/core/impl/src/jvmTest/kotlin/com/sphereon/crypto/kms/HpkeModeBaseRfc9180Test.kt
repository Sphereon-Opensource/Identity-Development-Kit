/*
 * © 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.sphereon.crypto.kms

import com.sphereon.core.api.IdkResult
import com.sphereon.core.api.Ok
import com.sphereon.core.api.error.IdkError
import com.sphereon.core.api.session.asCoreApiServiceGraph
import com.sphereon.crypto.core.KeyInfo
import com.sphereon.crypto.core.agility.AlgorithmPolicy
import com.sphereon.crypto.core.agility.AlgorithmPolicyDecision
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluationRequest
import com.sphereon.crypto.core.agility.AlgorithmPolicyEvaluator
import com.sphereon.crypto.core.agility.AlgorithmPolicyRule
import com.sphereon.crypto.core.agility.AlgorithmPolicyService
import com.sphereon.crypto.core.agility.AlgorithmPolicyStatus
import com.sphereon.crypto.core.agility.AlgorithmPurposes
import com.sphereon.crypto.core.agility.LoggingAlgorithmPolicyAuditSink
import com.sphereon.crypto.core.agility.enforceDecision
import com.sphereon.crypto.core.generic.SignatureAlgorithm
import com.sphereon.crypto.core.jose.Jwk
import com.sphereon.crypto.core.kms.HpkeAead
import com.sphereon.crypto.core.kms.HpkeCipherSuite
import com.sphereon.crypto.core.kms.HpkeKdf
import com.sphereon.crypto.core.kms.HpkeKem
import com.sphereon.crypto.core.kms.HpkeMode
import com.sphereon.crypto.core.kms.KemAlgorithm
import com.sphereon.crypto.core.kms.asKeyManagerServiceGraph
import com.sphereon.crypto.core.kms.command.HpkeOpenArgs
import com.sphereon.crypto.core.kms.command.HpkeSealArgs
import com.sphereon.crypto.core.testutil.createCryptoTestAppGraph
import com.sphereon.crypto.kms.command.HpkeOpenCommandImpl
import com.sphereon.crypto.kms.command.HpkeSealCommandImpl
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderConfig
import com.sphereon.crypto.kms.provider.software.SoftwareKmsProviderFactoryImpl
import com.sphereon.di.context.PrincipalType
import dev.whyoleg.cryptography.CryptographyProvider
import kotlinx.coroutines.test.runTest
import java.security.GeneralSecurityException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class HpkeModeBaseRfc9180Test {
    @Test
    fun `suiteId encodes RFC 9180 10-byte identifier for DHKEM pure ML-KEM and hybrid KEMs`() {
        assertEquals(
            "48504b45001000010001",
            HpkeCipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM.suiteId().toHex(),
        )
        assertEquals(
            "48504b45004100010001",
            HpkeCipherSuite(KemAlgorithm.ML_KEM_768, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM).suiteId().toHex(),
        )
        assertEquals(
            "48504b45004200020002",
            HpkeCipherSuite(KemAlgorithm.ML_KEM_1024, HpkeKdf.HKDF_SHA384, HpkeAead.AES_256_GCM).suiteId().toHex(),
        )
        assertEquals(
            "48504b45005000010001",
            HpkeCipherSuite.MLKEM768_P256_HKDF_SHA256_AES_128_GCM.suiteId().toHex(),
        )
        assertEquals(
            "48504b45005100020002",
            HpkeCipherSuite.MLKEM1024_P384_HKDF_SHA384_AES_256_GCM.suiteId().toHex(),
        )
        assertEquals(
            "48504b45647a00010003",
            HpkeCipherSuite.MLKEM768_X25519_HKDF_SHA256_CHACHA20_POLY1305.suiteId().toHex(),
        )
        assertEquals(
            "48504b4500200001ffff",
            HpkeCipherSuite(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.EXPORT_ONLY).suiteId().toHex(),
        )
    }

    @Test
    fun `official RFC 9180 Appendix A DHKEM KATs pass across X25519 and P-256 for Base PSK Auth and AuthPSK`() {
        data class KatCase(
            val name: String,
            val suite: HpkeCipherSuite,
            val mode: HpkeMode,
            val infoHex: String,
            val encPrivHex: String,
            val encPubHex: String,
            val recvPrivHex: String,
            val recvPubHex: String,
            val pskHex: String? = null,
            val pskIdHex: String? = null,
            val authPrivHex: String? = null,
            val authPubHex: String? = null,
            val ct0Hex: String,
            val ct1Hex: String,
            val expEmptyHex: String,
            val expTestCtxHex: String,
        )

        val ptHex = "4265617574792069732074727574682c20747275746820626561757479"
        val aad0Hex = "436f756e742d30"
        val aad1Hex = "436f756e742d31"
        val infoHex = "4f6465206f6e2061204772656369616e2055726e"
        val pskHex = "0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82"
        val pskIdHex = "456e6e796e20447572696e206172616e204d6f726961"

        val cases =
            listOf(
                // RFC 9180 Appendix A.1.1 (X25519 Base)
                KatCase(
                    name = "A.1.1 X25519 Base",
                    suite = HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.BASE,
                    infoHex = infoHex,
                    encPrivHex = "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
                    encPubHex = "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
                    recvPrivHex = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
                    recvPubHex = "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
                    ct0Hex = "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
                    ct1Hex = "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
                    expEmptyHex = "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee",
                    expTestCtxHex = "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931",
                ),
                // RFC 9180 Appendix A.1.2 (X25519 PSK)
                KatCase(
                    name = "A.1.2 X25519 PSK",
                    suite = HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.PSK,
                    infoHex = infoHex,
                    encPrivHex = "463426a9ffb42bb17dbe6044b9abd1d4e4d95f9041cef0e99d7824eef2b6f588",
                    encPubHex = "0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b",
                    recvPrivHex = "c5eb01eb457fe6c6f57577c5413b931550a162c71a03ac8d196babbd4e5ce0fd",
                    recvPubHex = "9fed7e8c17387560e92cc6462a68049657246a09bfa8ade7aefe589672016366",
                    pskHex = pskHex,
                    pskIdHex = pskIdHex,
                    ct0Hex = "e52c6fed7f758d0cf7145689f21bc1be6ec9ea097fef4e959440012f4feb73fb611b946199e681f4cfc34db8ea",
                    ct1Hex = "49f3b19b28a9ea9f43e8c71204c00d4a490ee7f61387b6719db765e948123b45b61633ef059ba22cd62437c8ba",
                    expEmptyHex = "dff17af354c8b41673567db6259fd6029967b4e1aad13023c2ae5df8f4f43bf6",
                    expTestCtxHex = "8aff52b45a1be3a734bc7a41e20b4e055ad4c4d22104b0c20285a7c4302401cd",
                ),
                // RFC 9180 Appendix A.1.3 (X25519 Auth)
                KatCase(
                    name = "A.1.3 X25519 Auth",
                    suite = HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.AUTH,
                    infoHex = infoHex,
                    encPrivHex = "ff4442ef24fbc3c1ff86375b0be1e77e88a0de1e79b30896d73411c5ff4c3518",
                    encPubHex = "23fb952571a14a25e3d678140cd0e5eb47a0961bb18afcf85896e5453c312e76",
                    recvPrivHex = "fdea67cf831f1ca98d8e27b1f6abeb5b7745e9d35348b80fa407ff6958f9137e",
                    recvPubHex = "1632d5c2f71c2b38d0a8fcc359355200caa8b1ffdf28618080466c909cb69b2e",
                    authPrivHex = "dc4a146313cce60a278a5323d321f051c5707e9c45ba21a3479fecdf76fc69dd",
                    authPubHex = "8b0c70873dc5aecb7f9ee4e62406a397b350e57012be45cf53b7105ae731790b",
                    ct0Hex = "5fd92cc9d46dbf8943e72a07e42f363ed5f721212cd90bcfd072bfd9f44e06b80fd17824947496e21b680c141b",
                    ct1Hex = "d3736bb256c19bfa93d79e8f80b7971262cb7c887e35c26370cfed62254369a1b52e3d505b79dd699f002bc8ed",
                    expEmptyHex = "28c70088017d70c896a8420f04702c5a321d9cbf0279fba899b59e51bac72c85",
                    expTestCtxHex = "5a0131813abc9a522cad678eb6bafaabc43389934adb8097d23c5ff68059eb64",
                ),
                // RFC 9180 Appendix A.1.4 (X25519 AuthPSK)
                KatCase(
                    name = "A.1.4 X25519 AuthPSK",
                    suite = HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.AUTH_PSK,
                    infoHex = infoHex,
                    encPrivHex = "14de82a5897b613616a00c39b87429df35bc2b426bcfd73febcb45e903490768",
                    encPubHex = "820818d3c23993492cc5623ab437a48a0a7ca3e9639c140fe1e33811eb844b7c",
                    recvPrivHex = "cb29a95649dc5656c2d054c1aa0d3df0493155e9d5da6d7e344ed8b6a64a9423",
                    recvPubHex = "1d11a3cd247ae48e901939659bd4d79b6b959e1f3e7d66663fbc9412dd4e0976",
                    pskHex = pskHex,
                    pskIdHex = pskIdHex,
                    authPrivHex = "fc1c87d2f3832adb178b431fce2ac77c7ca2fd680f3406c77b5ecdf818b119f4",
                    authPubHex = "2bfb2eb18fcad1af0e4f99142a1c474ae74e21b9425fc5c589382c69b50cc57e",
                    ct0Hex = "a84c64df1e11d8fd11450039d4fe64ff0c8a99fca0bd72c2d4c3e0400bc14a40f27e45e141a24001697737533e",
                    ct1Hex = "4d19303b848f424fc3c3beca249b2c6de0a34083b8e909b6aa4c3688505c05ffe0c8f57a0a4c5ab9da127435d9",
                    expEmptyHex = "08f7e20644bb9b8af54ad66d2067457c5f9fcb2a23d9f6cb4445c0797b330067",
                    expTestCtxHex = "a30c20370c026bbea4dca51cb63761695132d342bae33a6a11527d3e7679436d",
                ),
                // RFC 9180 Appendix A.3.1 (P-256 Base — ISO/IEC TS 18013-7 Annex C mandatory suite)
                KatCase(
                    name = "A.3.1 P-256 Base (ISO 18013-7 Annex C)",
                    suite = HpkeCipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.BASE,
                    infoHex = infoHex,
                    encPrivHex = "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb",
                    encPubHex = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
                    recvPrivHex = "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
                    recvPubHex = "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
                    ct0Hex = "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
                    ct1Hex = "fa6f037b47fc21826b610172ca9637e82d6e5801eb31cbd3748271affd4ecb06646e0329cbdf3c3cd655b28e82",
                    expEmptyHex = "5e9bc3d236e1911d95e65b576a8a86d478fb827e8bdfe77b741b289890490d4d",
                    expTestCtxHex = "d8f1ea7942adbba7412c6d431c62d01371ea476b823eb697e1f6e6cae1dab85a",
                ),
                // RFC 9180 Appendix A.3.2 (P-256 PSK)
                KatCase(
                    name = "A.3.2 P-256 PSK",
                    suite = HpkeCipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.PSK,
                    infoHex = infoHex,
                    encPrivHex = "57427244f6cc016cddf1c19c8973b4060aa13579b4c067fd5d93a5d74e32a90f",
                    encPubHex = "04305d35563527bce037773d79a13deabed0e8e7cde61eecee403496959e89e4d0ca701726696d1485137ccb5341b3c1c7aaee90a4a02449725e744b1193b53b5f",
                    recvPrivHex = "438d8bcef33b89e0e9ae5eb0957c353c25a94584b0dd59c991372a75b43cb661",
                    recvPubHex = "040d97419ae99f13007a93996648b2674e5260a8ebd2b822e84899cd52d87446ea394ca76223b76639eccdf00e1967db10ade37db4e7db476261fcc8df97c5ffd1",
                    pskHex = pskHex,
                    pskIdHex = pskIdHex,
                    ct0Hex = "90c4deb5b75318530194e4bb62f890b019b1397bbf9d0d6eb918890e1fb2be1ac2603193b60a49c2126b75d0eb",
                    ct1Hex = "9e223384a3620f4a75b5a52f546b7262d8826dea18db5a365feb8b997180b22d72dc1287f7089a1073a7102c27",
                    expEmptyHex = "a115a59bf4dd8dc49332d6a0093af8efca1bcbfd3627d850173f5c4a55d0c185",
                    expTestCtxHex = "164e02144d44b607a7722e58b0f4156e67c0c2874d74cf71da6ca48a4cbdc5e0",
                ),
                // RFC 9180 Appendix A.3.3 (P-256 Auth)
                KatCase(
                    name = "A.3.3 P-256 Auth",
                    suite = HpkeCipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.AUTH,
                    infoHex = infoHex,
                    encPrivHex = "6b8de0873aed0c1b2d09b8c7ed54cbf24fdf1dfc7a47fa501f918810642d7b91",
                    encPubHex = "042224f3ea800f7ec55c03f29fc9865f6ee27004f818fcbdc6dc68932c1e52e15b79e264a98f2c535ef06745f3d308624414153b22c7332bc1e691cb4af4d53454",
                    recvPrivHex = "d929ab4be2e59f6954d6bedd93e638f02d4046cef21115b00cdda2acb2a4440e",
                    recvPubHex = "04423e363e1cd54ce7b7573110ac121399acbc9ed815fae03b72ffbd4c18b01836835c5a09513f28fc971b7266cfde2e96afe84bb0f266920e82c4f53b36e1a78d",
                    authPrivHex = "1120ac99fb1fccc1e8230502d245719d1b217fe20505c7648795139d177f0de9",
                    authPubHex = "04a817a0902bf28e036d66add5d544cc3a0457eab150f104285df1e293b5c10eef8651213e43d9cd9086c80b309df22cf37609f58c1127f7607e85f210b2804f73",
                    ct0Hex = "82ffc8c44760db691a07c5627e5fc2c08e7a86979ee79b494a17cc3405446ac2bdb8f265db4a099ed3289ffe19",
                    ct1Hex = "b0a705a54532c7b4f5907de51c13dffe1e08d55ee9ba59686114b05945494d96725b239468f1229e3966aa1250",
                    expEmptyHex = "837e49c3ff629250c8d80d3c3fb957725ed481e59e2feb57afd9fe9a8c7c4497",
                    expTestCtxHex = "14fe634f95ca0d86e15247cca7de7ba9b73c9b9deb6437e1c832daf7291b79d5",
                ),
                // RFC 9180 Appendix A.3.4 (P-256 AuthPSK)
                KatCase(
                    name = "A.3.4 P-256 AuthPSK",
                    suite = HpkeCipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    mode = HpkeMode.AUTH_PSK,
                    infoHex = infoHex,
                    encPrivHex = "36f771e411cf9cf72f0701ef2b991ce9743645b472e835fe234fb4d6eb2ff5a0",
                    encPubHex = "046a1de3fc26a3d43f4e4ba97dbe24f7e99181136129c48fbe872d4743e2b131357ed4f29a7b317dc22509c7b00991ae990bf65f8b236700c82ab7c11a84511401",
                    recvPrivHex = "bdf4e2e587afdf0930644a0c45053889ebcadeca662d7c755a353d5b4e2a8394",
                    recvPubHex = "04d824d7e897897c172ac8a9e862e4bd820133b8d090a9b188b8233a64dfbc5f725aa0aa52c8462ab7c9188f1c4872f0c99087a867e8a773a13df48a627058e1b3",
                    pskHex = pskHex,
                    pskIdHex = pskIdHex,
                    authPrivHex = "b0ed8721db6185435898650f7a677affce925aba7975a582653c4cb13c72d240",
                    authPubHex = "049f158c750e55d8d5ad13ede66cf6e79801634b7acadcad72044eac2ae1d0480069133d6488bf73863fa988c4ba8bde1c2e948b761274802b4d8012af4f13af9e",
                    ct0Hex = "b9f36d58d9eb101629a3e5a7b63d2ee4af42b3644209ab37e0a272d44365407db8e655c72e4fa46f4ff81b9246",
                    ct1Hex = "51788c4e5d56276771032749d015d3eea651af0c7bb8e3da669effffed299ea1f641df621af65579c10fc09736",
                    expEmptyHex = "595ce0eff405d4b3bb1d08308d70a4e77226ce11766e0a94c4fdb5d90025c978",
                    expTestCtxHex = "18ee4d001a9d83a4c67e76f88dd747766576cac438723bad0700a910a4d717e6",
                ),
            )

        for (c in cases) {
            val (enc, senderSecret) =
                HpkeModeBase.dhKemEncapDerand(
                    kem = c.suite.hpkeKem,
                    recipientPublicKeyBytes = c.recvPubHex.fromHex(),
                    ephemeralPrivateKeyBytes = c.encPrivHex.fromHex(),
                    senderAuthPrivateKeyBytes = c.authPrivHex?.fromHex(),
                )
            assertContentEquals(c.encPubHex.fromHex(), enc, "${c.name} enc mismatch")

            val recipientSecret =
                HpkeModeBase.dhKemDecap(
                    kem = c.suite.hpkeKem,
                    recipientPrivateKeyBytes = c.recvPrivHex.fromHex(),
                    encapsulatedKey = enc,
                    senderAuthPublicKeyBytes = c.authPubHex?.fromHex(),
                )
            assertContentEquals(senderSecret, recipientSecret, "${c.name} sharedSecret mismatch")

            val sender =
                HpkeModeBase.createSenderContext(
                    suite = c.suite,
                    mode = c.mode,
                    sharedSecret = senderSecret,
                    info = c.infoHex.fromHex(),
                    psk = c.pskHex?.fromHex(),
                    pskId = c.pskIdHex?.fromHex(),
                )
            val recipient =
                HpkeModeBase.createRecipientContext(
                    suite = c.suite,
                    mode = c.mode,
                    sharedSecret = recipientSecret,
                    info = c.infoHex.fromHex(),
                    psk = c.pskHex?.fromHex(),
                    pskId = c.pskIdHex?.fromHex(),
                )
            assertEquals(c.mode, sender.mode)
            assertEquals(c.mode, recipient.mode)

            val ct0 = sender.seal(aad0Hex.fromHex(), ptHex.fromHex())
            assertContentEquals(c.ct0Hex.fromHex(), ct0, "${c.name} seq=0 ct mismatch")
            assertContentEquals(ptHex.fromHex(), recipient.open(aad0Hex.fromHex(), ct0), "${c.name} seq=0 open mismatch")

            val ct1 = sender.seal(aad1Hex.fromHex(), ptHex.fromHex())
            assertContentEquals(c.ct1Hex.fromHex(), ct1, "${c.name} seq=1 ct mismatch")
            assertContentEquals(ptHex.fromHex(), recipient.open(aad1Hex.fromHex(), ct1), "${c.name} seq=1 open mismatch")

            assertContentEquals(c.expEmptyHex.fromHex(), sender.export(ByteArray(0), 32), "${c.name} export '' mismatch")
            assertContentEquals(
                c.expTestCtxHex.fromHex(),
                recipient.export("54657374436f6e74657874".fromHex(), 32),
                "${c.name} export 'TestContext' mismatch",
            )
        }
    }

    @Test
    fun `all 5 DHKEMs support live Base PSK Auth AuthPSK and EXPORT_ONLY while PQ KEMs reject Auth mode`() {
        val dhkems =
            listOf(
                HpkeKem.DHKEM_P256_HKDF_SHA256 to HpkeKdf.HKDF_SHA256,
                HpkeKem.DHKEM_P384_HKDF_SHA384 to HpkeKdf.HKDF_SHA384,
                HpkeKem.DHKEM_P521_HKDF_SHA512 to HpkeKdf.HKDF_SHA512,
                HpkeKem.DHKEM_X25519_HKDF_SHA256 to HpkeKdf.HKDF_SHA256,
                HpkeKem.DHKEM_X448_HKDF_SHA512 to HpkeKdf.HKDF_SHA512,
            )
        val psk = ByteArray(32) { (it + 11).toByte() }
        val pskId = "wallet-psk".encodeToByteArray()

        for ((kem, kdf) in dhkems) {
            val recipient = HpkeModeBase.generateDhKemKeyPair(kem)
            val senderAuth = HpkeModeBase.generateDhKemKeyPair(kem)
            assertEquals(kem.nPk, recipient.publicKeyBytes.size)
            assertEquals(kem.nSk, recipient.privateKeyBytes.size)

            val suite = HpkeCipherSuite(kem, kdf, HpkeAead.AES_256_GCM)
            val sealed =
                HpkeModeBase.sealDhKem(
                    suite = suite,
                    recipientPublicKeyBytes = recipient.publicKeyBytes,
                    info = "auth-psk-info".encodeToByteArray(),
                    aad = "auth-psk-aad".encodeToByteArray(),
                    plaintext = "hello-${kem.identifier}".encodeToByteArray(),
                    psk = psk,
                    pskId = pskId,
                    senderAuthPrivateKeyBytes = senderAuth.privateKeyBytes,
                )
            val opened =
                HpkeModeBase.openDhKem(
                    suite = suite,
                    recipientPrivateKeyBytes = recipient.privateKeyBytes,
                    encapsulatedKey = sealed.encapsulatedKey,
                    info = "auth-psk-info".encodeToByteArray(),
                    aad = "auth-psk-aad".encodeToByteArray(),
                    ciphertext = sealed.ciphertext,
                    psk = psk,
                    pskId = pskId,
                    senderAuthPublicKeyBytes = senderAuth.publicKeyBytes,
                )
            assertContentEquals("hello-${kem.identifier}".encodeToByteArray(), opened)

            // EXPORT_ONLY (0xFFFF) allows export() but rejects seal() and open()
            val exportSuite = HpkeCipherSuite(kem, kdf, HpkeAead.EXPORT_ONLY)
            val setupS = HpkeModeBase.setupDhKemSender(exportSuite, recipient.publicKeyBytes, "exp-info".encodeToByteArray())
            val ctxR = HpkeModeBase.setupDhKemRecipient(exportSuite, recipient.privateKeyBytes, setupS.encapsulatedKey, "exp-info".encodeToByteArray())
            assertContentEquals(
                setupS.context.export("key-material".encodeToByteArray(), 64),
                ctxR.export("key-material".encodeToByteArray(), 64),
            )
            assertFailsWith<IllegalStateException> { setupS.context.seal(ByteArray(0), byteArrayOf(1)) }
            assertFailsWith<IllegalStateException> { ctxR.open(ByteArray(0), ByteArray(16)) }
        }

        // Pure PQ and Hybrid KEMs do not support Auth / AuthPSK per draft-ietf-hpke-pq
        for (pqKem in listOf(HpkeKem.ML_KEM_768, HpkeKem.MLKEM768_P256, HpkeKem.MLKEM768_X25519)) {
            assertFailsWith<IllegalArgumentException> {
                HpkeModeBase.deriveKeySchedule(
                    suite = HpkeCipherSuite(pqKem, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM),
                    mode = HpkeMode.AUTH,
                    sharedSecret = ByteArray(32),
                    info = ByteArray(0),
                )
            }
        }
    }

    @Test
    fun `multi-message ChaCha20Poly1305 and HKDF-SHA512 context increments sequence only on valid open and exports identical secrets`() {
        val suite = HpkeCipherSuite(KemAlgorithm.ML_KEM_768, HpkeKdf.HKDF_SHA512, HpkeAead.CHACHA20_POLY1305)
        val sharedSecret = ByteArray(32) { (it + 1).toByte() }
        val info = "sphereon-hpke-info".encodeToByteArray()

        val sender = HpkeModeBase.createBaseSenderContext(suite, sharedSecret, info)
        val recipient = HpkeModeBase.createBaseRecipientContext(suite, sharedSecret, info)

        val ct0 = sender.seal("aad-0".encodeToByteArray(), "hello-0".encodeToByteArray())
        val ct1 = sender.seal("aad-1".encodeToByteArray(), "hello-1".encodeToByteArray())
        assertEquals(2L, sender.sequenceNumber)

        // Wrong AAD must fail authentication and NOT increment recipient sequence number
        assertFailsWith<GeneralSecurityException> {
            recipient.open("wrong-aad".encodeToByteArray(), ct0)
        }
        assertEquals(0L, recipient.sequenceNumber)

        assertContentEquals("hello-0".encodeToByteArray(), recipient.open("aad-0".encodeToByteArray(), ct0))
        assertContentEquals("hello-1".encodeToByteArray(), recipient.open("aad-1".encodeToByteArray(), ct1))
        assertEquals(2L, recipient.sequenceNumber)

        val expCtx = "session-exporter".encodeToByteArray()
        assertContentEquals(sender.export(expCtx, 48), recipient.export(expCtx, 48))
    }

    @Test
    fun `HpkeSealCommand enforces policy and round-trips ML-KEM hybrid KEM and classical DHKEM P-256`() =
        runTest {
            val app = createCryptoTestAppGraph(this)
            val session =
                app.userContextManager
                    .getAnonymous()
                    .sessionContextManager
                    .createOrGetFromId("hpke-policy-session", principalType = PrincipalType.USER)
            val execution = session.asCoreApiServiceGraph().serviceExecution
            val config =
                SoftwareKmsProviderConfig(
                    id = "hpke-policy-provider",
                    cryptographyProvider = CryptographyProvider.Default.name,
                    persistKeysDuringGeneration = true,
                    autoCreateCertificate = false,
                )
            app as SoftwareKmsProviderFactoryImpl.Graph
            val provider = app.softwareKmsProvider.create(config, execution)
            val kms = session.graph.asKeyManagerServiceGraph().keyManagerService
            kms.registerProvider(provider, makeDefaultKms = true)

            val tenantId = execution.sessionContext.context.tenant.tenantId
            val policy =
                AlgorithmPolicy(
                    tenantId = tenantId,
                    rules =
                        listOf(
                            AlgorithmPolicyRule(
                                purpose = AlgorithmPurposes.KEY_AGREEMENT,
                                algorithmId = "ML-KEM-512",
                                status = AlgorithmPolicyStatus.FORBIDDEN,
                            ),
                            AlgorithmPolicyRule(
                                purpose = AlgorithmPurposes.ENCRYPT,
                                algorithmId = "A128GCM",
                                status = AlgorithmPolicyStatus.FORBIDDEN,
                            ),
                        ),
                )
            val policyService =
                object : AlgorithmPolicyService {
                    override suspend fun getPolicy(tenantId: String): IdkResult<AlgorithmPolicy, IdkError> = Ok(policy)

                    override suspend fun evaluate(
                        request: AlgorithmPolicyEvaluationRequest,
                    ): IdkResult<AlgorithmPolicyDecision, IdkError> = Ok(AlgorithmPolicyEvaluator.evaluate(policy, request))

                    override suspend fun enforce(
                        request: AlgorithmPolicyEvaluationRequest,
                    ): IdkResult<AlgorithmPolicyDecision, IdkError> =
                        enforceDecision(request, AlgorithmPolicyEvaluator.evaluate(policy, request), LoggingAlgorithmPolicyAuditSink())
                }

            val sealCmd = HpkeSealCommandImpl(execution, kms, policyService)
            val openCmd = HpkeOpenCommandImpl(execution, kms)

            val generated = provider.generateKemKey(KemAlgorithm.ML_KEM_768, alias = "hpke-policy-key")
            val pubKeyInfo =
                KeyInfo(
                    providerId = provider.id,
                    alias = "hpke-policy-key",
                    kid = generated.kid,
                    key = generated.jose.publicJwk,
                )

            // 1. Forbidden KEM (ML-KEM-512) -> refused
            val forbiddenKem =
                sealCmd.execute(
                    HpkeSealArgs(
                        recipientKeyInfo = pubKeyInfo,
                        plaintext = "secret".encodeToByteArray(),
                        suite = HpkeCipherSuite(KemAlgorithm.ML_KEM_512, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM),
                    ),
                )
            assertTrue(forbiddenKem.isErr, "ML-KEM-512 must be refused by policy")

            // 2. Forbidden AEAD (AES-128-GCM / A128GCM) -> refused
            val forbiddenAead =
                sealCmd.execute(
                    HpkeSealArgs(
                        recipientKeyInfo = pubKeyInfo,
                        plaintext = "secret".encodeToByteArray(),
                        suite = HpkeCipherSuite(KemAlgorithm.ML_KEM_768, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM),
                    ),
                )
            assertTrue(forbiddenAead.isErr, "AES-128-GCM must be refused by policy")

            // 3. EXPORT_ONLY rejected on single-shot seal command
            val exportOnlyErr =
                sealCmd.execute(
                    HpkeSealArgs(
                        recipientKeyInfo = pubKeyInfo,
                        plaintext = "secret".encodeToByteArray(),
                        suite = HpkeCipherSuite(KemAlgorithm.ML_KEM_768, HpkeKdf.HKDF_SHA256, HpkeAead.EXPORT_ONLY),
                    ),
                )
            assertTrue(exportOnlyErr.isErr, "EXPORT_ONLY must be rejected by HpkeSealCommand")

            // 4. Allowed ML-KEM-768 + AES-256-GCM -> seals and opens cleanly
            val allowedSuite = HpkeCipherSuite.ML_KEM_768_HKDF_SHA256_AES_256_GCM
            val sealed =
                sealCmd.execute(
                    HpkeSealArgs(
                        recipientKeyInfo = pubKeyInfo,
                        plaintext = "post-quantum payload".encodeToByteArray(),
                        suite = allowedSuite,
                        info = "ctx".encodeToByteArray(),
                        aad = "hdr".encodeToByteArray(),
                    ),
                )
            assertTrue(sealed.isOk, "Allowed ML-KEM-768 + AES-256-GCM should succeed: $sealed")
            val opened =
                openCmd.execute(
                    HpkeOpenArgs(
                        recipientKeyInfo = KeyInfo<Jwk>(providerId = provider.id, alias = "hpke-policy-key"),
                        encapsulatedKey = sealed.value.encapsulatedKey,
                        ciphertext = sealed.value.ciphertext,
                        suite = allowedSuite,
                        info = "ctx".encodeToByteArray(),
                        aad = "hdr".encodeToByteArray(),
                    ),
                )
            assertTrue(opened.isOk, "HPKE open should succeed: $opened")
            assertContentEquals("post-quantum payload".encodeToByteArray(), opened.value.plaintext)

            // 5. Allowed PQ/T Hybrid MLKEM768-P256 + AES-256-GCM -> seals and opens cleanly through KMS
            val hybridKey = provider.generateKemKey(KemAlgorithm.MLKEM768_P256, alias = "hpke-hybrid-key")
            val hybridSuite = HpkeCipherSuite.MLKEM768_P256_HKDF_SHA256_AES_256_GCM
            val hybridSealed =
                sealCmd.execute(
                    HpkeSealArgs(
                        recipientKeyInfo = KeyInfo(providerId = provider.id, alias = "hpke-hybrid-key", kid = hybridKey.kid, key = hybridKey.jose.publicJwk),
                        plaintext = "hybrid wallet payload".encodeToByteArray(),
                        suite = hybridSuite,
                    ),
                )
            assertTrue(hybridSealed.isOk, "Hybrid MLKEM768-P256 seal should succeed: $hybridSealed")
            val hybridOpened =
                openCmd.execute(
                    HpkeOpenArgs(
                        recipientKeyInfo = KeyInfo<Jwk>(providerId = provider.id, alias = "hpke-hybrid-key"),
                        encapsulatedKey = hybridSealed.value.encapsulatedKey,
                        ciphertext = hybridSealed.value.ciphertext,
                        suite = hybridSuite,
                    ),
                )
            assertTrue(hybridOpened.isOk, "Hybrid MLKEM768-P256 open should succeed: $hybridOpened")
            assertContentEquals("hybrid wallet payload".encodeToByteArray(), hybridOpened.value.plaintext)

            // 6. Classical DHKEM P-256 + AES-256-GCM -> rejects signing-only keys and round-trips enc/deriveKey keys
            val dhSuite = HpkeCipherSuite(HpkeKem.DHKEM_P256_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_256_GCM)
            val sigOnlyEcKey = provider.generateKeyAsync(alias = "hpke-p256-sig-only", alg = SignatureAlgorithm.ECDSA_SHA256)
            val sigKeyRejected =
                sealCmd.execute(
                    HpkeSealArgs(
                        recipientKeyInfo = KeyInfo(providerId = provider.id, alias = "hpke-p256-sig-only", kid = sigOnlyEcKey.kid, key = sigOnlyEcKey.jose.publicJwk),
                        plaintext = "must be rejected".encodeToByteArray(),
                        suite = dhSuite,
                    ),
                )
            assertTrue(sigKeyRejected.isErr, "Signing-only (use=sig) EC key must be refused for DHKEM")

            val ecKey =
                provider.generateKeyAsync(
                    alias = "hpke-p256-key",
                    alg = SignatureAlgorithm.ECDSA_SHA256,
                    use = com.sphereon.crypto.core.jose.JwkUse.enc,
                    keyOperations = arrayOf(com.sphereon.crypto.core.generic.KeyOperations.DERIVE_KEY, com.sphereon.crypto.core.generic.KeyOperations.DERIVE_BITS),
                )
            val dhSealed =
                sealCmd.execute(
                    HpkeSealArgs(
                        recipientKeyInfo = KeyInfo(providerId = provider.id, alias = "hpke-p256-key", kid = ecKey.kid, key = ecKey.jose.publicJwk),
                        plaintext = "classical p256 payload".encodeToByteArray(),
                        suite = dhSuite,
                    ),
                )
            assertTrue(dhSealed.isOk, "Classical DHKEM P-256 seal should succeed: $dhSealed")
            val dhOpened =
                openCmd.execute(
                    HpkeOpenArgs(
                        recipientKeyInfo = KeyInfo<Jwk>(providerId = provider.id, alias = "hpke-p256-key"),
                        encapsulatedKey = dhSealed.value.encapsulatedKey,
                        ciphertext = dhSealed.value.ciphertext,
                        suite = dhSuite,
                    ),
                )
            assertTrue(dhOpened.isOk, "Classical DHKEM P-256 open should succeed: $dhOpened")
            assertContentEquals("classical p256 payload".encodeToByteArray(), dhOpened.value.plaintext)
        }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun String.fromHex(): ByteArray {
        check(length % 2 == 0) { "Odd hex length: $length" }
        return ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}
