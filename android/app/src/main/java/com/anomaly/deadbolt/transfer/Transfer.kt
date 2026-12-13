package com.anomaly.deadbolt.transfer

import com.anomaly.deadbolt.passkeys.b64
import com.anomaly.deadbolt.passkeys.validRp
import com.google.common.io.BaseEncoding
import org.json.JSONObject
import uniffi.deadbolt_mobile.MobileImportPasskey
import uniffi.deadbolt_mobile.mobileParseOtpUri
import java.net.URLEncoder
import java.util.Base64

/** Ephemeral inputs from an explicit import. No data classes: never stringify key material. */
internal sealed class Incoming(val service: String, val account: String) {
    class Code(issuer: String, username: String, val uri: String) : Incoming(issuer, username)
    class Passkey(val value: MobileImportPasskey) : Incoming(value.rpId, value.userName)
    fun clear() { if (this is Passkey) value.privateKeyPkcs8.fill(0) }
}

internal class Transfer(val source: String) {
    val entries = mutableListOf<Incoming>()
    var unsupported = 0
    fun discard() {
        entries.forEach { it.clear() }
        entries.clear()
    }

    // Keep unsupported records visible in the count. Never silently turn a bad
    // verification code into a note or a plain text field.
    fun add(make: () -> Incoming) {
        try { entries.add(make()) } catch (_: Exception) { unsupported++ }
    }
}

private fun String.encoded() = URLEncoder.encode(this, "UTF-8").replace("+", "%20")
private fun String.label(): String = trim().also { text ->
    require(text.length <= 512 && text.none { it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' })
}

private fun code(issuer: String, user: String, key: String, algorithm: String, digits: Int, period: Int): Incoming.Code {
    val service = issuer.label().ifBlank { "Verification code" }
    val account = user.label()
    require(algorithm in setOf("SHA1", "SHA256", "SHA512") && digits in 6..8 && period in 1..3600)
    require(key.length in 1..1024 && key.matches(Regex("[A-Za-z2-7]+=*")))
    val uri = "otpauth://totp/${service.encoded()}:${account.encoded()}?issuer=${service.encoded()}" +
        "&algorithm=$algorithm&digits=$digits&period=$period&secret=${key.encoded()}"
    return Incoming.Code(service, account, mobileParseOtpUri(uri).uri)
}

/** Only accept pages presented in the in-app scanner. Never register an
 * otpauth-migration intent handler or persist a partial transfer. */
internal class AuthenticatorScan {
    private val pages = sortedMapOf<Int, Authenticator.Page>()
    val progress: String get() = if (pages.isEmpty()) "" else
        "${pages.size} of ${pages.getValue(pages.firstKey()).count} QR codes scanned. Scan the next one."

    fun clear() = pages.clear()

    fun accept(scan: String): Transfer? {
        val prefix = "otpauth-migration://offline?data="
        require(scan.length <= 4096 && scan.startsWith(prefix))
        val data = scan.removePrefix(prefix).replace("+", "%2B")
        val bytes = Base64.getDecoder().decode(java.net.URLDecoder.decode(data, "UTF-8"))
        val page = try { Authenticator.Page.parseFrom(bytes) } finally { bytes.fill(0) }
        require(page.version == 1 && page.count in 1..100 && page.index in 0 until page.count)
        require(page.accountsCount in 1..50)
        pages.values.firstOrNull()?.let { require(it.batch == page.batch && it.count == page.count) }
        require(page.index !in pages)
        pages[page.index] = page
        if (pages.size != page.count) return null
        val result = Transfer("Google Authenticator")
        for (part in pages.values) for (entry in part.accountsList) result.add {
            require(entry.type == 2 && entry.key.size() in 1..512) // TOTP only; never reinterpret HOTP.
            val digits = when (entry.digits) { 1 -> 6; 2 -> 8; else -> error("digits") }
            val hash = when (entry.algorithm) { 1 -> "SHA1"; 2 -> "SHA256"; 3 -> "SHA512"; else -> error("hash") }
            val name = entry.label.trim()
            val issuer = entry.issuer.trim().ifBlank { name.substringBefore(':', "") }
            val user = if (name.substringBefore(':').equals(issuer, true)) name.substringAfter(':') else name
            val key = entry.key.toByteArray()
            try { code(issuer, user, BaseEncoding.base32().omitPadding().encode(key), hash, digits, 30) }
            finally { key.fill(0) }
        }
        clear()
        return result
    }
}

/** FIDO CXF 1.0, received from Android's provider picker, never from a file or deep link. */
internal fun providerTransfer(source: String, json: String, requested: String): Transfer {
    require(json.length in 1..16_777_216 && requested in setOf("passkey", "totp"))
    val root = JSONObject(json)
    require(root.getJSONObject("version").getInt("major") == 1)
    val result = Transfer(source)
    try {
        root.each("accounts") { account -> account.each("items") { item -> item.each("credentials") { c ->
            if (c.optString("type") == requested) {
                require(result.entries.size + result.unsupported < 5000)
                result.add {
                    when (requested) {
                        "passkey" -> c.passkey()
                        else -> code(c.optString("issuer").ifBlank { item.optString("title") }, c.optString("username"),
                            c.getString("secret"), c.getString("algorithm").uppercase(), c.getInt("digits"), c.getInt("period"))
                    }
                }
            }
        } } }
        return result
    } catch (e: Exception) {
        result.discard()
        throw e
    }
}

private inline fun JSONObject.each(name: String, visit: (JSONObject) -> Unit) {
    val array = getJSONArray(name)
    for (i in 0 until array.length()) visit(array.getJSONObject(i))
}

private fun JSONObject.binary(name: String, max: Int): ByteArray {
    val text = getString(name)
    require(text.length in 1..(max * 2))
    return Base64.getUrlDecoder().decode(text).also { require(it.size in 1..max && it.b64() == text.trimEnd('=')) }
}

private fun JSONObject.passkey(): Incoming.Passkey {
    // PRF and linked data cannot be recreated from a bare signing key.
    require(!has("fido2Extensions") || optJSONObject("fido2Extensions")?.length() == 0)
    val rp = validRp(getString("rpId"))
    val username = getString("username").label().also { require(it.isNotEmpty()) }
    val display = optString("userDisplayName").label().ifBlank { null }
    return Incoming.Passkey(MobileImportPasskey(rp, username, binary("userHandle", 64),
        binary("credentialId", 1023), binary("key", 4096), display, rp))
}
