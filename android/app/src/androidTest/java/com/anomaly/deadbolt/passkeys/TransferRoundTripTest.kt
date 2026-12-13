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
        val qr = QRCodeWriter().encode(url, BarcodeFormat.QR_CODE, 512, 512)
        val pixels = IntArray(qr.width * qr.height) { if (qr[it % qr.width, it / qr.width]) 0xff000000.toInt() else -1 }
        return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(qr.width, qr.height, pixels)))).text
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
        val records = List(25) { record("""{"hmacCredentials":{},"payments":false}""") } +
            record("""{"hmacCredentials":null,"payments":false}""") + record("null")
        val json = """{"version":{"major":1},"accounts":[{"items":[{"credentials":[${records.joinToString()}]}]}]}"""
        val transfer = providerTransfer("test", json, "passkey")
        assertEquals(27, transfer.offered)
        assertEquals(2, transfer.entries.size)
        assertEquals(mapOf(Rejection.PRF to 25), transfer.reasons)
        transfer.discard()
    }

    @Test fun importedPasskeySignsWithOriginalKeyAndReimportIsSkipped() = inVault { s, vault ->
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val key = """{"type":"passkey","rpId":"example.org","username":"alice","userHandle":"AQID","credentialId":"${ByteArray(32){it.toByte()}.b64()}","key":"${Base64.getEncoder().encodeToString(pair.private.encoded)}","fido2Extensions":{"payments":false,"credBlob":null}}"""
        val json = """{"version":{"major":1,"minor":0},"accounts":[{"items":[{"credentials":[$key]}]}]}"""
        val transfer = providerTransfer("test", json, "passkey")
        Review.load(s, vault, "test", transfer).rows.single().write(s, vault)
        assertNotNull(Review.load(s, vault, "test", transfer).rows.single().skip)
        transfer.discard()
        val now = System.currentTimeMillis().toULong() / 1000u
        val pack = s.repackForAutofill(vault, now)
        ViewerHandle.open(pack.vaultDir, pack.bundle, now).use { viewer ->
            pack.bundle.fill(0)
            val rp = "example.org"
            val request = Ceremony.parse("""{"challenge":"${ByteArray(32){1}.b64()}","rpId":"$rp"}""", false)
            val web = browserClient("https://$rp", ByteArray(32) { 2 })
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
}
