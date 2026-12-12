package com.anomaly.deadbolt.passkeys

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.UUID
import kotlin.io.path.createTempDirectory
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_viewer.ViewerHandle

@RunWith(AndroidJUnit4::class)
class RegistrationTest {
    @Test fun oneSavePublishesTheRightCredentialAndPreservesSiblingVaults() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = createTempDirectory(context.cacheDir.toPath(), "provider-").toFile()
        val passphrase = UUID.randomUUID().toString()
        try {
            MobileSession.setup(dir.path, passphrase, "Test").use { session ->
                session.createVault("first")
                session.createVault("second")
                session.lock()
            }
            MobileSession.unlockPassphrase(dir.path, passphrase).use { temporary ->
                val viewers = mutableListOf<ViewerHandle>()
                try {
                    val choices = temporary.registrationViewers(viewers)
                    assertEquals(2, choices.size)
                    val target = choices.first()
                    val rp = "example.org"
                    val req = Ceremony.parse("""{"challenge":"AQID","rp":{"id":"$rp"},
                        "user":{"id":"BAUG","name":"Sample"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}""", true)
                    val reply = req.answer(target.viewer, req.nativeClient("android:apk-key-hash:test"), null)
                    val id = JSONObject(reply).getString("id")
                    val captured = mutableListOf<ByteArray>()
                    assertTrue(temporary.publishRegistration(target.vaultId, rp, id) { inputs ->
                        assertEquals(choices.map { it.vaultId }.toSet(), inputs.map { it.vaultId }.toSet())
                        for (input in inputs) {
                            captured += input.bundle
                            ViewerHandle.open(input.vaultDir, input.bundle, System.currentTimeMillis().toULong() / 1000u).use {
                                val hits = it.lookupRp(rp)
                                if (input.vaultId == target.vaultId) assertEquals(id, hits.single().passkeyCredentialId!!.b64())
                                else assertTrue(hits.isEmpty())
                            }
                        }
                        true
                    })
                    assertTrue(captured.all { bytes -> bytes.all { it == 0.toByte() } })
                    assertFalse(temporary.publishRegistration(target.vaultId, rp, "wrong") { error("unrelated credential") })
                    assertFalse(temporary.publishRegistration(target.vaultId, rp, id) { false })
                } finally {
                    viewers.forEach { it.close() }
                    temporary.lock()
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
