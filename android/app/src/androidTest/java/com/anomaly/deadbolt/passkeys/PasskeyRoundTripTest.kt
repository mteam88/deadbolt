package com.anomaly.deadbolt.passkeys

import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import com.upokecenter.cbor.CBORObject
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import java.util.UUID
import kotlin.io.path.createTempDirectory
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_viewer.ViewerHandle

/** Disposable vault, no provider or account changes. Optional live DAL check with -e passkeyTestRp. */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 34)
class PasskeyRoundTripTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val testHost = InstrumentationRegistry.getArguments().getString("passkeyTestRp")
    private val rp = testHost ?: "example.org"
    private val signer = context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        .signingInfo!!
    private val origin = "android:apk-key-hash:${signer.apkContentsSigners.single().toByteArray().sha256().b64()}"

    private fun Ceremony.client(): ClientData = if (testHost == null) nativeClient(origin)
        else authorize(context, CallingAppInfo(context.packageName, signer), null)

    private val user = ByteArray(32) { it.toByte() }
    private val challenge = ByteArray(32) { (it + 65).toByte() }.b64()
    private val create = """{"challenge":"$challenge","rp":{"id":"$rp","name":"Test"},
        "user":{"id":"${user.b64()}","name":"Sample","displayName":"Example"},
        "pubKeyCredParams":[{"type":"public-key","alg":-7}],"extensions":{"credProps":true}}"""

    @Test fun systemCanDiscoverOnlyTheService() {
        val manager = context.packageManager
        val query = Intent("android.service.credentials.CredentialProviderService").setPackage(context.packageName)
        val info = manager.queryIntentServices(query, PackageManager.GET_META_DATA).single().serviceInfo
        assertEquals(PasskeyService::class.java.name, info.name)
        assertTrue(info.exported)
        assertEquals("android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE", info.permission)
        val xml = info.loadXmlMetaData(manager, "android.credentials.provider")!!
        xml.use {
            val types = mutableListOf<String>()
            while (it.next() != org.xmlpull.v1.XmlPullParser.END_DOCUMENT) {
                if (it.eventType == org.xmlpull.v1.XmlPullParser.START_TAG && it.name == "capability") {
                    types += it.getAttributeValue(null, "name")
                }
            }
            assertEquals(listOf(PublicKeyCredential.TYPE_PUBLIC_KEY_CREDENTIAL), types)
        }
        val activity = manager.getActivityInfo(ComponentName(context, PasskeyActivity::class.java), 0)
        assertFalse(activity.exported)
    }

    @Test fun nativeAppCannotClaimBrowserOriginOrSupplyItsOwnHash() {
        val request = Ceremony.parse(create, true)
        val claimed = CallingAppInfo("com.android.chrome", signer, "https://example.org")
        assertThrows(IllegalStateException::class.java) { request.authorize(context, claimed, ByteArray(32)) }
        val native = CallingAppInfo(context.packageName, signer)
        assertThrows(IllegalArgumentException::class.java) { request.authorize(context, native, ByteArray(32)) }
    }

    @Test fun registerReopenSignAndVerifyIndependently() {
        val dir = createTempDirectory(context.cacheDir.toPath(), "rp-test-").toFile()
        val password = UUID.randomUUID().toString()
        try {
            val registration = MobileSession.setup(dir.path, password, "Instrumented test").use { mobile ->
                val vault = mobile.createVault("test").vault
                val now = System.currentTimeMillis().toULong() / 1000u
                val pack = mobile.repackForAutofill(vault.id, now)
                val request = Ceremony.parse(create, true)
                val json = ViewerHandle.open(pack.vaultDir, pack.bundle, now).use { viewer ->
                    request.answer(viewer, request.client(), null)
                }
                pack.bundle.fill(0)
                val result = Intent()
                PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(json))
                assertTrue(result.hasExtra(android.service.credentials.CredentialProviderService.EXTRA_CREATE_CREDENTIAL_RESPONSE))
                mobile.lock()
                JSONObject(json)
            }
            val id = registration.getString("rawId")
            assertEquals(id, registration.getString("id"))
            val createResponse = registration.getJSONObject("response")
            checkClient(createResponse, "webauthn.create", challenge)
            val transports = createResponse.getJSONArray("transports")
            assertEquals(listOf("internal", "hybrid"), List(transports.length()) { transports.getString(it) })
            val attestation = CBORObject.DecodeFromBytes(createResponse.bytes("attestationObject"))
            assertEquals("none", attestation["fmt"].AsString())
            val data = ByteBuffer.wrap(attestation["authData"].GetByteString())
            checkAuthData(data.array(), true)
            assertArrayEquals(data.array(), createResponse.bytes("authenticatorData"))
            assertEquals(-7, createResponse.getInt("publicKeyAlgorithm"))
            assertTrue(registration.getJSONObject("clientExtensionResults").getJSONObject("credProps").getBoolean("rk"))
            data.position(53) // RP hash, flags, counter and AAGUID
            val embeddedId = ByteArray(data.short.toInt()).also { data.get(it) }
            assertEquals(id, embeddedId.b64())
            val key = CBORObject.DecodeFromBytes(ByteArray(data.remaining()).also { data.get(it) })
            fun field(index: Int) = key[CBORObject.FromObject(index)]
            assertEquals(-7, field(3).AsInt32())
            val point = ECPoint(BigInteger(1, field(-2).GetByteString()), BigInteger(1, field(-3).GetByteString()))
            val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            val publicKey = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, params.getParameterSpec(ECParameterSpec::class.java)))
            assertArrayEquals(publicKey.encoded, createResponse.bytes("publicKey"))
            val fresh = ByteArray(32) { (it + 42).toByte() }.b64()
            val descriptor = """[{"type":"public-key","id":"$id"}]"""
            val get = """{"challenge":"$fresh","rpId":"$rp","allowCredentials":$descriptor}"""
            MobileSession.unlockPassphrase(dir.path, password).use { mobile ->
                val now = System.currentTimeMillis().toULong() / 1000u
                val pack = mobile.repackForAutofill(mobile.listVaults().single().id, now)
                ViewerHandle.open(pack.vaultDir, pack.bundle, now).use { viewer ->
                    pack.bundle.fill(0)
                    val request = Ceremony.parse(get, false)
                    val hit = viewer.lookupRp(rp).single()
                    assertTrue(request.matches(hit))
                    assertTrue(Ceremony.parse("""{"challenge":"$fresh","rpId":"$rp"}""", false).matches(hit))
                    assertTrue(viewer.lookupRp("other.example.org").isEmpty())
                    assertFalse(Ceremony.parse(get.replace(id, "AQID"), false).matches(hit))
                    val duplicate = Ceremony.parse(create.dropLast(1) + ",\"excludeCredentials\":$descriptor}", true)
                    assertTrue(duplicate.excludes(hit))
                    assertTrue(runCatching { duplicate.answer(viewer, duplicate.nativeClient(origin), null) }.isFailure)
                    val json = request.answer(viewer, request.client(), hit)
                    val result = Intent()
                    PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(json)))
                    assertTrue(result.hasExtra(android.service.credentials.CredentialProviderService.EXTRA_GET_CREDENTIAL_RESPONSE))
                    val assertion = JSONObject(json)
                    assertEquals(id, assertion.getString("id"))
                    val response = assertion.getJSONObject("response")
                    checkClient(response, "webauthn.get", fresh)
                    assertArrayEquals(user, response.bytes("userHandle"))
                    val auth = response.bytes("authenticatorData")
                    checkAuthData(auth, false)
                    fun verifyNative(hash: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
                        initVerify(publicKey)
                        update(auth)
                        update(hash)
                        verify(response.bytes("signature"))
                    }
                    assertTrue(verifyNative(response.bytes("clientDataJSON").sha256()))
                    assertFalse(verifyNative(createResponse.bytes("clientDataJSON").sha256()))
                    val web = browserClient("https://$rp", ByteArray(32) { 6 }, rp)
                    val signed = JSONObject(request.answer(viewer, web, hit)).getJSONObject("response")
                    Signature.getInstance("SHA256withECDSA").run {
                        initVerify(publicKey)
                        update(signed.bytes("authenticatorData"))
                        update(web.hash)
                        assertTrue(verify(signed.bytes("signature")))
                    }
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun JSONObject.bytes(name: String) = Base64.getUrlDecoder().decode(getString(name))

    private fun checkClient(response: JSONObject, type: String, expected: String) {
        val client = JSONObject(String(response.bytes("clientDataJSON")))
        assertEquals(type, client.getString("type"))
        assertEquals(expected, client.getString("challenge"))
        assertEquals(origin, client.getString("origin"))
    }

    private fun checkAuthData(bytes: ByteArray, attested: Boolean) {
        assertArrayEquals(rp.toByteArray().sha256(), bytes.copyOf(32))
        assertEquals(if (attested) 0x45 else 0x05, bytes[32].toInt() and 0x45)
    }
}
