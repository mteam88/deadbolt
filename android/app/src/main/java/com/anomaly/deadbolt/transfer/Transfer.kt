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
    class Passkey(val value: MobileImportPasskey, val prf: PrfKeys?) : Incoming(value.rpId, value.userName)
    fun clear() {
        if (this is Passkey) {
            value.privateKeyPkcs8.fill(0)
            prf?.clear()
        }
    }
}

internal class PrfKeys(val withUv: ByteArray, val withoutUv: ByteArray) {
    fun clear() { withUv.fill(0); withoutUv.fill(0) }
}

// Only fixed labels and totals reach the UI. Parser exceptions can contain input values.
internal enum class Rejection(val label: String) {
    PRF("Unrecognized PRF format"), PRF_ALGORITHM("Unsupported PRF algorithm"),
    PRF_UV("Invalid verified PRF key"), PRF_NON_UV("Invalid secondary PRF key"),
    BLOB("Passkey with attached data"),
    PAYMENT("Payment confirmation"), EXTENSION("Unrecognized passkey extension"),
    RP("Invalid site ID"), USER("Missing or invalid account name"), DISPLAY("Invalid display name"),
    HANDLE("Invalid user handle"), ID("Invalid credential ID"), KEY("Invalid signing key encoding"),
    MISSING_KEY("Missing signing key"), CODE("Unsupported verification code"), OTHER("Invalid entry"),
}

private class Rejected(val reason: Rejection) : IllegalArgumentException()

private inline fun <T> checked(reason: Rejection, read: () -> T): T = try {
    read()
} catch (_: IllegalArgumentException) {
    throw Rejected(reason)
}

internal class Transfer(val source: String) {
    val entries = mutableListOf<Incoming>()
    private val failures = mutableMapOf<Rejection, Int>()
    val unsupported get() = failures.values.sum()
    val offered get() = entries.size + unsupported
    val reasons: Map<Rejection, Int> get() = failures
    val explanation get() = reasons.entries.joinToString("\n") { (reason, count) -> "${reason.label}: $count" }
    fun discard() {
        entries.forEach { it.clear() }
        entries.clear()
    }

    // Keep unsupported records visible in the count. Never silently turn a bad
    // verification code into a note or a plain text field.
    fun add(fallback: Rejection, make: () -> Incoming) {
        try {
            entries.add(make())
        } catch (e: Exception) {
            val reason = (e as? Rejected)?.reason ?: fallback
            failures[reason] = failures.getOrDefault(reason, 0) + 1
        }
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
        for (part in pages.values) for (entry in part.accountsList) result.add(Rejection.CODE) {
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
                require(result.offered < 5000)
                result.add(if (requested == "totp") Rejection.CODE else Rejection.OTHER) {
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
    val text = opt(name) as? String ?: throw IllegalArgumentException()
    require(text.length in 1..(max + 2) / 3 * 4)
    // Accept either canonical alphabet, padded or unpadded, but never mixed alphabets
    // or encodings with nonzero trailing bits that alias another credential ID.
    val standard = '+' in text || '/' in text
    val bytes = (if (standard) Base64.getDecoder() else Base64.getUrlDecoder()).decode(text)
    val canonical = if (standard) Base64.getEncoder().withoutPadding().encodeToString(bytes) else bytes.b64()
    if (bytes.size !in 1..max || canonical != text.trimEnd('=')) {
        bytes.fill(0)
        throw IllegalArgumentException()
    }
    return bytes
}

private fun JSONObject.checkExtensions(): JSONObject? {
    if (isNull("fido2Extensions")) return null
    val ext = optJSONObject("fido2Extensions") ?: throw Rejected(Rejection.EXTENSION)
    for (name in ext.keys()) {
        if (ext.isNull(name)) continue
        // A false payment flag is not an extension to preserve. Never downgrade a
        // credential with actual encryption, payment or blob data to signing-only.
        when (name) {
            "payments" -> if (ext.opt(name) != false) throw Rejected(Rejection.PAYMENT)
            "hmacCredentials" -> if (ext.optJSONObject(name) == null) throw Rejected(Rejection.PRF)
            "hmacSecret", "prf", "hmac-secret" -> throw Rejected(Rejection.PRF)
            "credBlob", "largeBlob" -> throw Rejected(Rejection.BLOB)
            else -> throw Rejected(Rejection.EXTENSION)
        }
    }
    return ext.optJSONObject("hmacCredentials")
}

private fun JSONObject.prfKeys(): PrfKeys {
    if (keys().asSequence().any { it !in setOf("algorithm", "credWithUV", "credWithoutUV") })
        throw Rejected(Rejection.PRF)
    if (opt("algorithm") != "hmac-sha256") throw Rejected(Rejection.PRF_ALGORITHM)
    fun read(name: String, reason: Rejection) = checked(reason) {
        val bytes = binary(name, 32)
        if (bytes.size != 32) { bytes.fill(0); throw IllegalArgumentException() }
        bytes
    }
    val verified = read("credWithUV", Rejection.PRF_UV)
    return try { PrfKeys(verified, read("credWithoutUV", Rejection.PRF_NON_UV)) }
    catch (e: Exception) { verified.fill(0); throw e }
}

private fun JSONObject.optionalLabel(name: String): String? {
    if (isNull(name)) return null
    return (opt(name) as? String ?: throw IllegalArgumentException()).label().ifBlank { null }
}

private fun JSONObject.passkey(): Incoming.Passkey {
    val hmac = checkExtensions()
    val rp = checked(Rejection.RP) { validRp(opt("rpId") as? String ?: throw IllegalArgumentException()) }
    val display = checked(Rejection.DISPLAY) { optionalLabel("userDisplayName") }
    val username = checked(Rejection.USER) {
        val name = optionalLabel("username")
        val alias = optionalLabel("userName")
        require(name == null || alias == null || name == alias)
        requireNotNull(name ?: alias ?: display)
    }
    val handle = checked(Rejection.HANDLE) { binary("userHandle", 64) }
    val id = checked(Rejection.ID) { binary("credentialId", 1023) }
    if (isNull("key")) throw Rejected(Rejection.MISSING_KEY)
    val key = checked(Rejection.KEY) { binary("key", 4096) }
    return try {
        Incoming.Passkey(MobileImportPasskey(rp, username, handle, id, key, display, rp), hmac?.prfKeys())
    } catch (e: Exception) { key.fill(0); throw e }
}
