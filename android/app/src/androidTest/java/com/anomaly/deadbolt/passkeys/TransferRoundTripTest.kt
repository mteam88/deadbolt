package com.anomaly.deadbolt.passkeys

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.anomaly.deadbolt.transfer.*
import com.google.protobuf.ByteString
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import java.net.URLEncoder
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID
import kotlin.io.path.createTempDirectory
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_viewer.ViewerHandle

/** RFC 6238 test vector and a disposable EC key. Never open the app's actual vault. */
@RunWith(AndroidJUnit4::class)
class TransferRoundTripTest {
    private fun inVault(test: (MobileSession, String) -> Unit) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = createTempDirectory(context.cacheDir.toPath(), "transfer-").toFile()
        try {
            MobileSession.setup(dir.path, UUID.randomUUID().toString(), "local test").use { s ->
                test(s, s.createVault("test").vault.id)
            }
        } finally { dir.deleteRecursively() }
    }

    private fun fixture(): String {
        val item = Authenticator.Page.Account.newBuilder().setIssuer("Example").setLabel("Example:alice")
            .setKey(ByteString.copyFromUtf8("12345678901234567890")).setAlgorithm(1).setDigits(2).setType(2)
        val page = Authenticator.Page.newBuilder().setVersion(1).setCount(1).setBatch(-10).addAccounts(item).build()
        val url = "otpauth-migration://offline?data=" + URLEncoder.encode(Base64.getEncoder().encodeToString(page.toByteArray()), "UTF-8")
        return roundTripQr(url)
    }

    private fun roundTripQr(url: String): String {
        val qr = QRCodeWriter().encode(url, BarcodeFormat.QR_CODE, 512, 512)
        val pixels = IntArray(qr.width * qr.height) { if (qr[it % qr.width, it / qr.width]) 0xff000000.toInt() else -1 }
        return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(qr.width, qr.height, pixels)))).text
    }

    @Test fun threeQrExportReviewsInOrderAndSavesOnlyAfterConfirmation() = inVault { s, vault ->
        fun qr(index: Int): String {
            val item = Authenticator.Page.Account.newBuilder().setIssuer("Example").setLabel("Example:test$index")
                .setKey(ByteString.copyFromUtf8("12345678901234567890")).setDigits(2)
            val page = Authenticator.Page.newBuilder().setVersion(2).setCount(3).setBatch(-42).setIndex(index)
                .addAccounts(item).build()
            val data = Base64.getUrlEncoder().withoutPadding().encodeToString(page.toByteArray())
            return roundTripQr("otpauth-migration://offline/?v=2&data=$data")
        }
        fun items() = s.listItems(vault, emptyList(), "login", emptyList(), false, false)
        val scan = AuthenticatorScan()
        assertNull(scan.accept(qr(0)))
        assertEquals("1 of 3 scanned. Scan QR 2.", scan.progress)
        assertThrows(ScanFailure::class.java) { scan.accept(qr(0)) }
        assertNull(scan.accept(qr(2)))
        assertEquals("2 of 3 scanned. Scan QR 2.", scan.progress)
        val transfer = scan.accept(qr(1))!!
        val review = Review.load(s, vault, "test", transfer)
        assertEquals(listOf("test0", "test1", "test2"), review.rows.map { it.entry.account })
        assertTrue(items().isEmpty())
        review.rows.forEach { it.write(s, vault) }
        assertEquals(3, items().size)
        for (item in items()) assertEquals("94287082", s.itemTotp(vault, item.id, 59000u).code)
    }

    @Test fun qrReviewDoesNotWriteAndCannotReplaceAnExistingCode() = inVault { s, vault ->
        val login = s.createItem(vault, "login", "Example", listOf(MobileFieldInput("username", "alice")), false, emptyList())
        val transfer = AuthenticatorScan().accept(fixture())!!
        val row = Review.load(s, vault, "test", transfer).rows.single()
        assertEquals(login.id, row.login?.id)
        assertFalse(s.getItem(vault, login.id, false).hasTotp)
        row.write(s, vault)
        assertEquals("94287082", s.itemTotp(vault, login.id, 59000u).code)
        assertTrue(runCatching { row.write(s, vault) }.isFailure)
        assertNotNull(Review.load(s, vault, "test", transfer).rows.single().skip)
    }

    @Test fun providerCodesWithNoMatchStaySeparate() = inVault { s, vault ->
        val json = """{"version":{"major":1,"minor":0},"accounts":[{"items":[{"title":"Example","credentials":[
            {"type":"totp","username":"alice","secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","period":30,"digits":8,"algorithm":"sha1"}]}]}]}"""
        val transfer = providerTransfer("test", json, "totp")
        val row = Review.load(s, vault, "test", transfer).rows.single()
        assertNull(row.login)
        row.write(s, vault)
        val item = s.listItems(vault, emptyList(), "login", emptyList(), false, false).single()
        assertEquals("94287082", s.itemTotp(vault, item.id, 59000u).code)
        assertNotNull(Review.load(s, vault, "test", transfer).rows.single().skip)
    }

    @Test fun androidJsonDistinguishesInactiveDefaultsFromRequiredExtensions() {
        fun record(ext: String) = """{"type":"passkey","rpId":"example.org","username":"alice","userHandle":"AQ","credentialId":"+/8=","key":"Aw","fido2Extensions":$ext}"""
        val records = List(25) { record("""{"hmacCredentials":{},"payments":false,"credBlob":"Ag","largeBlob":{"data":"AQ"}}""") } +
            record("""{"hmacCredentials":null,"payments":false}""") + record("null")
        val json = """{"version":{"major":1},"accounts":[{"items":[{"credentials":[${records.joinToString()}]}]}]}"""
        val transfer = providerTransfer("test", json, "passkey")
        assertEquals(27, transfer.offered)
        assertEquals(2, transfer.entries.size)
        assertEquals(25, transfer.unsupported)
        assertEquals(mapOf(Rejection.PRF_ALGORITHM to 25, Rejection.PRF_UV to 25, Rejection.PRF_NON_UV to 25,
            Rejection.CRED_BLOB to 25, Rejection.LARGE_BLOB to 25), transfer.reasons)
        transfer.discard()
    }

    @Test fun importedPasskeySignsWithOriginalKeyAndReimportIsSkipped() =
        checkImportedPasskey("example.org", "https://example.org")

    @Test fun localDevelopmentPasskeyKeepsExactRpThroughImportAndSigning() =
        checkImportedPasskey("localhost", "http://localhost:8000")

    private fun checkImportedPasskey(rp: String, origin: String) = inVault { s, vault ->
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val key = """{"type":"passkey","rpId":"$rp","username":"alice","userHandle":"AQID","credentialId":"${ByteArray(32){it.toByte()}.b64()}","key":"${Base64.getEncoder().encodeToString(pair.private.encoded)}","fido2Extensions":{"payments":false,"credBlob":null}}"""
        val json = """{"version":{"major":1,"minor":0},"accounts":[{"items":[{"credentials":[$key]}]}]}"""
        val transfer = providerTransfer("test", json, "passkey")
        Review.load(s, vault, "test", transfer).rows.single().write(s, vault)
        assertNotNull(Review.load(s, vault, "test", transfer).rows.single().skip)
        transfer.discard()
        val now = System.currentTimeMillis().toULong() / 1000u
        val pack = s.repackForAutofill(vault, now)
        ViewerHandle.open(pack.vaultDir, pack.bundle, now).use { viewer ->
            pack.bundle.fill(0)
            assertTrue(viewer.lookupRp(if (rp == "localhost") "example.org" else "localhost").isEmpty())
            val request = Ceremony.parse("""{"challenge":"${ByteArray(32){1}.b64()}","rpId":"$rp"}""", false)
            val web = browserClient(origin, ByteArray(32) { 2 }, rp)
            val reply = JSONObject(request.answer(viewer, web, viewer.lookupRp(rp).single())).getJSONObject("response")
            fun field(name: String) = Base64.getUrlDecoder().decode(reply.getString(name))
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(pair.public)
                update(field("authenticatorData"))
                update(web.hash)
                assertTrue(verify(field("signature")))
            }
        }
    }

    @Test fun importedPrfMatchesIndependentAndroidHmacAfterRepacking() = inVault { s, vault ->
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val id = ByteArray(16) { (255 - it).toByte() }.b64()
        val uv = ByteArray(32) { it.toByte() }
        val other = ByteArray(32) { (63 - it).toByte() }
        val key = """{"type":"passkey","rpId":"example.org","username":"alice","userHandle":"AQID","credentialId":"$id",
            "key":"${pair.private.encoded.b64()}","fido2Extensions":{"payments":false,"hmacCredentials":{
            "algorithm":"hmac-sha256","credWithUV":"${uv.b64()}","credWithoutUV":"${other.b64()}"}}}"""
        val json = """{"version":{"major":1},"accounts":[{"items":[{"credentials":[$key]}]}]}"""
        val transfer = providerTransfer("test", json, "passkey")
        Review.load(s, vault, "test", transfer).rows.single().write(s, vault)
        assertNotNull(Review.load(s, vault, "test", transfer).rows.single().skip)
        transfer.discard()
        val now = System.currentTimeMillis().toULong() / 1000u
        val pack = s.repackForAutofill(vault, now)
        ViewerHandle.open(pack.vaultDir, pack.bundle, now).use { viewer ->
            pack.bundle.fill(0)
            val rp = "example.org"
            val hit = viewer.lookupRp(rp).single()
            val web = browserClient("https://$rp", ByteArray(32) { 2 }, rp)
            val plain = """{"challenge":"${ByteArray(32){1}.b64()}","rpId":"$rp"}"""
            val bare = JSONObject(Ceremony.parse(plain, false).answer(viewer, web, hit))
            assertFalse(bare.getJSONObject("clientExtensionResults").has("prf"))
            val one = "example encryption input".toByteArray()
            val two = ByteArray(32) { 5 }
            val request = Ceremony.parse(plain.dropLast(1) + """, "allowCredentials":[{"type":"public-key","id":"$id"}],
                "extensions":{"prf":{"eval":{"first":"AQ"},"evalByCredential":{"$id":{"first":"${one.b64()}","second":"${two.b64()}"}}}}}""", false)
            val reply = JSONObject(request.answer(viewer, web, hit))
            val results = reply.getJSONObject("clientExtensionResults").getJSONObject("prf").getJSONObject("results")
            fun independent(input: ByteArray) = javax.crypto.Mac.getInstance("HmacSHA256").run {
                init(javax.crypto.spec.SecretKeySpec(uv, "HmacSHA256"))
                doFinal(("WebAuthn PRF\u0000".toByteArray() + input).sha256()).b64()
            }
            assertEquals(independent(one), results.getString("first"))
            assertEquals(independent(two), results.getString("second"))
            val response = reply.getJSONObject("response")
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(pair.public)
                update(Base64.getUrlDecoder().decode(response.getString("authenticatorData")))
                update(web.hash)
                assertTrue(verify(Base64.getUrlDecoder().decode(response.getString("signature"))))
            }
            assertTrue(runCatching { viewer.signPasskeyWithPrf(hit.itemId, rp, web.hash, false, 0uL, listOf(one)) }.isFailure)
            assertTrue(runCatching { viewer.signPasskeyWithPrf(hit.itemId, "other.org", web.hash, true, 0uL, listOf(one)) }.isFailure)
        }
    }

    @Test fun mixedBatchImportsOnceAndRetainsPrfPerCredential() = inVault { s, vault ->
        val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val records = List(25) { i ->
            val key = generator.generateKeyPair().private.encoded.b64()
            val ext = if (i < 19) """{"credBlob":"","largeBlob":{"data":"","uncompressedSize":0},
                "payments":false,"hmacCredentials":{"algorithm":"hmac-sha256",
                "credWithUV":"${ByteArray(32){i.toByte()}.b64()}","credWithoutUV":"${ByteArray(32){99}.b64()}"}}""" else "null"
            """{"type":"passkey","rpId":"example.org","username":"test$i","userHandle":"AQID",
                "credentialId":"${byteArrayOf(i.toByte()).b64()}","key":"$key","fido2Extensions":$ext}"""
        }
        val json = """{"version":{"major":1},"accounts":[{"items":[{"credentials":[${records.joinToString()}]}]}]}"""
        val transfer = providerTransfer("test", json, "passkey")
        val rows = Review.load(s, vault, "test", transfer).rows
        assertEquals(25, rows.size)
        rows.forEach { it.write(s, vault) }
        assertEquals(25, Review.load(s, vault, "test", transfer).rows.count { it.skip != null })
        transfer.discard()
        val now = System.currentTimeMillis().toULong() / 1000u
        val pack = s.repackForAutofill(vault, now)
        ViewerHandle.open(pack.vaultDir, pack.bundle, now).use { viewer ->
            pack.bundle.fill(0)
            val hits = viewer.lookupRp("example.org")
            assertEquals(25, hits.size)
            val request = Ceremony.parse("""{"challenge":"AQID","rpId":"example.org","extensions":{"prf":{"eval":{"first":""}}}}""", false)
            val web = browserClient("https://example.org", ByteArray(32) { 3 }, "example.org")
            for (hit in hits) {
                val i = requireNotNull(hit.passkeyCredentialId).single().toInt()
                val reply = JSONObject(request.answer(viewer, web, hit))
                val prf = reply.getJSONObject("clientExtensionResults").getJSONObject("prf")
                if (i >= 19) assertFalse(prf.has("results")) else {
                    val expected = javax.crypto.Mac.getInstance("HmacSHA256").run {
                        init(javax.crypto.spec.SecretKeySpec(ByteArray(32){i.toByte()}, "HmacSHA256"))
                        doFinal("WebAuthn PRF\u0000".toByteArray().sha256()).b64()
                    }
                    assertEquals(expected, prf.getJSONObject("results").getString("first"))
                }
            }
        }
    }
}
