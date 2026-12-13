package com.anomaly.deadbolt.passkeys

import com.anomaly.deadbolt.transfer.*
import org.junit.Assert.*
import org.junit.Test
import uniffi.deadbolt_mobile.MobileItemSummary

class TransferTest {
    private fun login(id: String, service: String = "Example", otp: Boolean = false) = MobileItemSummary(
        id, id, "vault", "login", service, "alice", false, emptyList(), null, otp, false, false)
    private val code = Incoming.Code("Example", "alice", "synthetic-only")

    @Test fun onlyUniqueExactAccountsAreLinked() {
        fun match(vararg items: MobileItemSummary) = choices(listOf(code), items.toList(), emptyList()).single()
        assertEquals("1", match(login("1")).login?.id)
        assertNull(match(login("1", "Other"), login("2", "Example.net")).login)
        assertNull(match(login("1"), login("2")).login)
        assertNotNull(match(login("1", otp = true)).skip)
        assertFalse(code.toString().contains("synthetic-only"))
    }

    @Test fun noTwoCodesWriteTheSameLogin() {
        val rows = choices(listOf(code, code, Incoming.Code("Example", "alice", "other")), listOf(login("1")), emptyList())
        assertNotNull(rows[0].login)
        assertNotNull(rows[1].skip)
        assertNull(rows[2].login)
        assertNull(rows[2].skip)
    }

    private fun page(index: Int, batch: Int) = "otpauth-migration://offline?data=" + java.util.Base64.getEncoder().encodeToString(
        Authenticator.Page.newBuilder().setVersion(1).setCount(2).setIndex(index).setBatch(batch)
            .addAccounts(Authenticator.Page.Account.newBuilder().setType(1)).build().toByteArray())

    @Test fun pagesCannotMixRepeatOrFinishEarly() {
        val scan = AuthenticatorScan()
        assertNull(scan.accept(page(1, 10)))
        assertThrows(IllegalArgumentException::class.java) { scan.accept(page(1, 10)) }
        assertThrows(IllegalArgumentException::class.java) { scan.accept(page(0, 20)) }
        assertThrows(IllegalArgumentException::class.java) { scan.accept(page(2, 10)) }
        assertTrue(scan.progress.startsWith("1 of 2"))
        val result = scan.accept(page(0, 10))!!
        assertEquals(2, result.unsupported) // HOTP is never silently changed to TOTP.
        assertTrue(result.entries.isEmpty())
        assertEquals("", scan.progress)
    }

    @Test fun wrongQrAndCorruptInputFailClosed() {
        val scan = AuthenticatorScan()
        for (bad in listOf("FIDO:/123", "dbjoin1:example", "otpauth://totp/", "otpauth-migration://offline?data=%",
            "otpauth-migration://offline?data=" + "A".repeat(5000))) {
            assertTrue(runCatching { scan.accept(bad) }.isFailure)
        }
        assertTrue(scan.progress.isEmpty())
    }

    @Test fun onlyRequestedTypeAndNoUnsupportedExtensions() {
        val key = """{"type":"passkey","rpId":"example.org","username":"alice","userHandle":"AQ","credentialId":"Ag","key":"Aw"}"""
        val other = key.replace("example.org", "https://example.org")
        val prf = key.dropLast(1) + ""","fido2Extensions":{"prf":{}}}"""
        val json = """{"version":{"major":1,"minor":0},"accounts":[{"items":[{"credentials":[$key,$other,$prf,$key,{"type":"basic-auth"}]}]}]}"""
        val result = providerTransfer("source", json, "passkey")
        assertEquals(2, result.entries.size)
        assertEquals(2, result.unsupported)
        val rows = choices(result.entries, emptyList(), emptyList())
        assertNull(rows[0].skip)
        assertNotNull(rows[1].skip)
        val material = (result.entries.first() as Incoming.Passkey).value.privateKeyPkcs8
        result.discard()
        assertTrue(result.entries.isEmpty())
        assertTrue(material.all { it == 0.toByte() })
        assertThrows(IllegalArgumentException::class.java) { providerTransfer("source", json.replace("major\":1", "major\":2"), "passkey") }
    }
}
