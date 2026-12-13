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

    private val base = """{"type":"passkey","rpId":"example.org","username":"alice","userHandle":"AQ","credentialId":"Ag","key":"Aw"}"""
    private fun extended(ext: String) = base.dropLast(1) + """, "fido2Extensions":$ext}"""
    private fun read(vararg items: String) = providerTransfer("test",
        """{"version":{"major":1},"accounts":[{"items":[{"credentials":[${items.joinToString()}]}]}]}""", "passkey")

    @Test fun defaultsAreNotActiveExtensions() {
        val result = read(extended("null"), extended("{}"), extended("""{"payments":false,"hmacCredentials":null,"largeBlob":null}"""))
        assertEquals(3, result.entries.size)
        assertEquals(0, result.unsupported)
        assertEquals(0, read("""{"type":"basic-auth"}""").offered)
    }

    @Test fun allRejectedShowsOfferedCountAndOnlyFixedReasons() {
        val prf = extended("""{"payments":false,"hmacCredentials":{"credWithUV":"sensitive"}}""")
        val result = read(*Array(25) { prf })
        assertEquals(25, result.offered)
        assertEquals(25, result.unsupported)
        assertTrue(result.entries.isEmpty())
        assertEquals(mapOf(Rejection.PRF_ALGORITHM to 25, Rejection.PRF_UV to 25, Rejection.PRF_NON_UV to 25), result.reasons)
        assertTrue(result.explanation.contains("multiple issues"))
        assertFalse(result.explanation.contains("sensitive"))
    }

    @Test fun activeAndUnknownExtensionsAreNotLost() {
        val result = read(base, extended("""{"payments":true}"""), extended("""{"credBlob":"AQ"}"""),
            extended("""{"largeBlob":{"data":"AQ","uncompressedSize":1}}"""), extended("""{"hmacSecret":{}}"""), extended("""{"sensitive":false}"""),
            extended("[]"), extended("""{"payments":"false"}"""))
        assertEquals(1, result.entries.size)
        assertEquals(mapOf(Rejection.PAYMENT to 2, Rejection.CRED_BLOB to 1, Rejection.LARGE_BLOB to 1, Rejection.PRF to 1, Rejection.EXTENSION to 2), result.reasons)
        assertFalse(result.explanation.contains("sensitive"))
    }

    @Test fun humanLabelsAndCanonicalBinaryVariantsPreserveIdentity() {
        val standard = base.replace("username", "userName").replace("Ag", "+/8=")
        val alt = standard.replace("+/8=", "-_8").replace("\"userName\":\"alice\"", "\"username\":null,\"userDisplayName\":\"Alice\"")
        val result = read(standard, alt)
        val rows = choices(result.entries, emptyList(), emptyList())
        assertEquals("alice", rows.first().entry.account)
        assertEquals("Alice", rows.last().entry.account)
        assertNotNull(rows.last().skip)
        assertArrayEquals(byteArrayOf(-5, -1), (rows.first().entry as Incoming.Passkey).value.credentialId)
    }

    @Test fun badFieldsHaveDistinctReasonsAndNoValues() {
        val result = read(base.replace("example.org", "https://example.org"), base.replace("alice", ""),
            base.replace("AQ", "A!"), base.replace("Ag", "Ah"), base.replace("Ag", "+_8="),
            base.replace("Aw", "bad!"), base.replace("key\":\"Aw", "absent\":\"Aw"),
            base.replace("\"AQ\"", "null"), base.replace("\"alice\"", "\"alice\",\"userDisplayName\":{}"))
        assertEquals(mapOf(Rejection.RP_URL to 1, Rejection.USER to 1, Rejection.HANDLE to 2, Rejection.ID to 2,
            Rejection.KEY to 1, Rejection.MISSING_KEY to 1, Rejection.DISPLAY to 1), result.reasons)
        assertTrue(result.entries.isEmpty())
        assertFalse(result.explanation.contains("bad!"))
    }

    @Test fun prfNeedsBothCompleteInputsAndNeverLosesOtherExtensions() {
        val good = """{"hmacCredentials":{"algorithm":"hmac-sha256","credWithUV":"${ByteArray(32){1}.b64()}","credWithoutUV":"${ByteArray(32){2}.b64()}"}}"""
        val transfer = read(extended(good), extended(good.replace("hmac-sha256", "unknown")),
            extended(good.replace(ByteArray(32){1}.b64(), "AQ")), extended(good.replace(ByteArray(32){2}.b64(), "Ag")),
            extended(good.dropLast(1) + """, "payments":true}"""), extended(good.dropLast(1) + """, "largeBlob":{"data":"AQ"}}"""))
        assertEquals(mapOf(Rejection.PRF_ALGORITHM to 1, Rejection.PRF_UV to 1, Rejection.PRF_NON_UV to 1,
            Rejection.PAYMENT to 1, Rejection.LARGE_BLOB to 1), transfer.reasons)
        val entry = transfer.entries.single() as Incoming.Passkey
        val prf = requireNotNull(entry.prf)
        assertArrayEquals(ByteArray(32){1}, prf.withUv)
        assertArrayEquals(ByteArray(32){2}, prf.withoutUv)
        transfer.discard()
        assertTrue((prf.withUv + prf.withoutUv + entry.value.privateKeyPkcs8).all { it == 0.toByte() })
    }

    @Test fun mixedTransferKeepsAllNineteenPrfsAndSixPlainPasskeys() {
        val good = extended("""{"hmacCredentials":{"algorithm":"hmac-sha256","credWithUV":"${ByteArray(32){1}.b64()}","credWithoutUV":"${ByteArray(32){2}.b64()}"},"payments":false}""")
        val transfer = read(*Array(25) { i -> (if (i < 19) good else base).replace("\"Ag\"", "\"${byteArrayOf(i.toByte()).b64()}\"") })
        assertEquals(25, transfer.entries.size)
        assertEquals(19, transfer.entries.filterIsInstance<Incoming.Passkey>().count { it.prf != null })
        assertTrue(choices(transfer.entries, emptyList(), emptyList()).all { it.skip == null })
        transfer.discard()
    }

    @Test fun onlyUnambiguousEmptyBlobDefaultsAreIgnored() {
        val empty = listOf("null", "\"\"", "{}", """{"data":""}""", """{"uncompressedSize":0}""",
            """{"data":"","uncompressedSize":0}""", """{"data":null,"uncompressedSize":"0"}""")
        val transfer = read(*empty.map { extended("""{"credBlob":"","largeBlob":$it,"payments":false}""") }.toTypedArray())
        assertEquals(empty.size, transfer.entries.size)
        assertEquals(0, transfer.unsupported)
        val invalid = read(extended("""{"largeBlob":{"data":"","uncompressedSize":42}}"""),
            extended("""{"largeBlob":{"data":"","uncompressedSize":-1}}"""), extended("""{"largeBlob":{"other":""}}"""),
            extended("""{"largeBlob":{"data":false}}"""), extended("""{"largeBlob":{"data":"AQ","uncompressedSize":0}}"""),
            extended("""{"credBlob":false}"""), extended("""{"credBlob":" "}"""))
        assertEquals(7, invalid.unsupported)
        assertEquals(mapOf(Rejection.LARGE_FORMAT to 4, Rejection.LARGE_BLOB to 1,
            Rejection.CRED_FORMAT to 1, Rejection.CRED_BLOB to 1), invalid.reasons)
    }

    @Test fun allProblemsCountOncePerPasskeyRegardlessOfFieldOrder() {
        val first = extended("""{"credBlob":"AQ","largeBlob":{"data":"Ag"},"payments":true,"foo":1,"bar":2}""")
        val second = extended("""{"payments":true,"largeBlob":{"data":"Ag"},"credBlob":"AQ"}""").replace("Ag\",\"key", "!!\",\"key")
        val result = read(first, second, base)
        assertEquals(3, result.offered)
        assertEquals(2, result.unsupported)
        assertEquals(1, result.entries.size)
        assertEquals(mapOf(Rejection.CRED_BLOB to 2, Rejection.LARGE_BLOB to 2, Rejection.PAYMENT to 2,
            Rejection.EXTENSION to 1, Rejection.ID to 1), result.reasons)
    }

    @Test fun siteIdsAreNeverGuessedOrEchoedInTheError() {
        val sites = listOf("localhost", "", "https://example.org", "example.org:8443", "127.0.0.1", "[::1]",
            "github.io", "co.uk", "intranet", "bücher.example", "example.org.", "invalid_name.example")
        val result = read(*sites.map { base.replace("example.org", it) }.toTypedArray())
        assertEquals("localhost", result.entries.single().service)
        assertEquals(mapOf(Rejection.RP_MISSING to 1, Rejection.RP_URL to 2, Rejection.RP_IP to 2,
            Rejection.RP_SUFFIX to 2, Rejection.RP_SINGLE to 1, Rejection.RP_UNICODE to 1, Rejection.RP to 2), result.reasons)
        assertFalse(result.explanation.contains("example.org"))
        result.discard()
    }
}
