package com.anomaly.deadbolt.passkeys

import java.net.InetAddress
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class CeremonyTest {
    private val create = """{"rp":{"id":"Login.Example.org"},"challenge":"AQID",
        "user":{"name":"Test","id":"BAUG"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
    private val get = """{"rpId":"example.org","challenge":"AQID"}"""

    private fun reject(block: () -> Unit) {
        assertThrows(Exception::class.java) { block() }
    }

    @Test fun registrationNormalizesDomainAndBindsChallengeToCaller() {
        val request = Ceremony.parse(create, true)
        assertEquals("login.example.org", request.rp)
        assertArrayEquals(byteArrayOf(4, 5, 6), request.registration!!.handle)
        val one = request.nativeClient("android:apk-key-hash:one")
        val two = request.nativeClient("android:apk-key-hash:two")
        val bytes = Base64.getUrlDecoder().decode(one.encoded)
        assertArrayEquals(bytes.sha256(), one.hash)
        assertFalse(one.hash.contentEquals(two.hash))
        assertEquals("AQID", JSONObject(String(bytes)).getString("challenge"))
    }

    @Test fun rejectsMalformedOrUnsupportedRequests() {
        for (bad in listOf(
            "", " ".repeat(131073), "{}", create.replace("-7", "-257"), create.replace("-7", "\"-7\""),
            create.replace("public-key", "password"), create.replace("BAUG", ByteArray(65).b64()),
            create.replace("BAUG", ""), create.replace("Test", " "), create.replace("AQID", "AA=="),
            create.replace("AQID", "AB"), create.replace("AQID", "AA+/"), create.replace("AQID", "x"),
            create.replace("AQID", ByteArray(4097).b64()),
        )) reject { Ceremony.parse(bad, true) }
    }

    @Test fun unsupportedRequirementsNeverDowngradeToAnOrdinaryPasskey() {
        for (field in listOf(
            "\"attestation\":\"enterprise\"",
            """"authenticatorSelection":{"authenticatorAttachment":"cross-platform"}""",
            """"extensions":{"enforceCredentialProtectionPolicy":true}""",
            """"extensions":{"largeBlob":{"support":"required"}}""",
        )) reject { Ceremony.parse(create.dropLast(1) + "," + field + "}", true) }
    }

    @Test fun malformedListsNeverBecomeDiscoverableRequests() {
        assertTrue(Ceremony.parse(get, false).allowed.isEmpty())
        val descriptor = """{"type":"public-key","id":"AQID"}"""
        fun withList(value: String) = get.dropLast(1) + ",\"allowCredentials\":$value}"
        assertArrayEquals(byteArrayOf(1, 2, 3), Ceremony.parse(withList("[$descriptor]"), false).allowed.single())
        for (bad in listOf(
            "null", "true", "{}", "[{}]", "[$descriptor,null]", "[${descriptor.replace("AQID", "")}]",
            "[${descriptor.replace("public-key", "password")}]", "[${descriptor.replace("AQID", ByteArray(1024).b64())}]",
            List(257) { descriptor }.joinToString(",", "[", "]"),
        )) {
            reject { Ceremony.parse(withList(bad), false) }
            reject { Ceremony.parse(create.dropLast(1) + ",\"excludeCredentials\":$bad}", true) }
        }
    }

    @Test fun rpMustBeARegistrableDomainNotAUrlOrAnAddress() {
        for (host in listOf(
            "", "intranet", "github.io", "co.uk", "com", "192.168.0.1", "[::1]", "example.org:443",
            "example.org@elsewhere.net", "https://example.org", "example.org/path", "x..org", "-a.org",
            "a-.org", "example.org.", "a".repeat(64) + ".org",
        )) reject { validRp(host) }
        assertEquals("example.github.io", validRp("example.github.io"))
    }

    @Test fun browserNeedsAnHttpsOriginAndExactlyTheBrowserHash() {
        val supplied = ByteArray(32) { 9 }
        assertArrayEquals(supplied, browserClient("https://login.example.org:8443", supplied, "example.org").hash)
        for (bad in listOf("http://example.org", "https://x@example.org", "https://example.org/x",
            "https://example.org?x", "https://example.org#x", "https://example.org//", "android:apk-key-hash:a")) {
            reject { browserClient(bad, supplied, "example.org") }
        }
        for (bad in listOf(null, ByteArray(31), ByteArray(33))) reject { browserClient("https://example.org", bad, "example.org") }
    }

    @Test fun nativeDelegationRequiresOneCompleteStatement() {
        val relation = "delegate_permission/common.get_login_creds"
        val good = """{"relation":["$relation"],"target":{"namespace":"android_app",
            "package_name":"org.example","sha256_cert_fingerprints":["22:33","aa:bb"]}}"""
        fun accepts(vararg statements: String) = delegates(statements.joinToString(",", "[", "]"), "org.example", setOf("AA:BB"))
        assertTrue(accepts(good))
        assertFalse(accepts())
        assertFalse(accepts(good.replace("android_app", "web")))
        assertFalse(accepts(good.replace(relation, "delegate_permission/common.handle_all_urls")))
        assertFalse(accepts(good.replace("org.example", "org.other"), good.replace("aa:bb", "bb:aa")))
    }

    @Test fun linksDoNotResolveToPrivateHosts() {
        for (address in listOf("0.0.0.0", "127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.0.1",
            "100.64.0.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1")) {
            assertFalse(address, publicAddress(InetAddress.getByName(address)))
        }
        assertTrue(publicAddress(InetAddress.getByName("1.1.1.1")))
    }

    @Test fun prfPerCredentialRequiresAnAllowedCanonicalIdAndOverridesTheFallback() {
        val allowed = """[{"type":"public-key","id":"AQ"},{"type":"public-key","id":"Ag"}]"""
        val values = """{"eval":{"first":"Aw"},"evalByCredential":{"AQ":{"first":"","second":"BA"}}}"""
        fun request(input: String, ids: String = allowed) = Ceremony.parse(
            get.dropLast(1) + """, "allowCredentials":$ids,"extensions":{"prf":$input}}""", false)
        val prf = requireNotNull(request(values).prf)
        val pair = prf.inputsFor(byteArrayOf(1))
        assertEquals(2, pair.size)
        assertTrue(pair.first().isEmpty())
        assertArrayEquals(byteArrayOf(4), pair.last())
        assertArrayEquals(byteArrayOf(3), prf.inputsFor(byteArrayOf(2)).single())
        reject { request(values, "[]") }
        reject { request(values.replace("AQ", "AA")) }
        reject { request(values.replace("AQ", "AQ==")) }
        reject { request(values.replace("BA", "invalid!")) }
        reject { request("""{"eval":{"second":"BA"}}""") }
        reject { Ceremony.parse(create.dropLast(1) + """, "extensions":{"prf":$values}}""", true) }
    }

    @Test fun localhostIsAnExactBrowserOriginExceptionOnly() {
        val hash = ByteArray(32) { 1 }
        val local = Ceremony.parse(get.replace("example.org", "localhost"), false)
        assertEquals("localhost", local.rp)
        for (origin in listOf("http://localhost:8000", "https://localhost")) {
            assertArrayEquals(hash, browserClient(origin, hash, local.rp).hash)
            reject { browserClient(origin, hash, "example.org") }
        }
        for (origin in listOf("https://example.org", "http://localhost.example.org", "https://app.localhost",
            "http://127.0.0.1", "http://localhost.", "http://localhost@evil.example", "http://localhost/path")) {
            reject { browserClient(origin, hash, local.rp) }
        }
    }
}
