package com.anomaly.deadbolt.transfer

import com.anomaly.deadbolt.passkeys.InvalidRp
import com.anomaly.deadbolt.passkeys.RpProblem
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
    CRED_BLOB("Credential data present (credBlob)"), LARGE_BLOB("Stored file present (largeBlob)"),
    CRED_FORMAT("Invalid credBlob format"), LARGE_FORMAT("Invalid largeBlob format"),
    PAYMENT("Payment confirmation"), EXTENSION("Unrecognized passkey extension"),
    RP("Malformed site ID"), RP_MISSING("Missing site ID"), RP_URL("Site ID contains a URL or port"),
    RP_IP("IP address instead of a site ID"), RP_SUFFIX("Public suffix instead of a site"),
    RP_SINGLE("Single-label site other than localhost"), RP_UNICODE("Non-ASCII site ID"),
    USER("Missing or invalid account name"), DISPLAY("Invalid display name"),
    HANDLE("Invalid user handle"), ID("Invalid credential ID"), KEY("Invalid signing key encoding"),
    MISSING_KEY("Missing signing key"), CODE("Unsupported verification code"), OTHER("Invalid entry"),
}

private class Rejected(val reasons: Set<Rejection>) : IllegalArgumentException()

// Collect all independent validation problems before returning the review. Never
// attach the provider's input, field values or parser exceptions to a diagnostic.
private inline fun <T> MutableSet<Rejection>.checkField(reason: Rejection, read: () -> T): T? = try {
    read()
} catch (_: IllegalArgumentException) {
    add(reason)
    null
}

internal class Transfer(val source: String) {
    val entries = mutableListOf<Incoming>()
    private val failures = mutableMapOf<Rejection, Int>()
    var unsupported = 0
        private set
    val offered get() = entries.size + unsupported
    val reasons: Map<Rejection, Int> get() = failures
    val explanation get() = buildList {
        if (reasons.values.sum() > unsupported) add("Some entries have multiple issues.")
        for ((reason, count) in reasons) add("${reason.label}: $count")
    }.joinToString("\n")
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
            unsupported++
            for (reason in (e as? Rejected)?.reasons ?: setOf(fallback)) {
                failures[reason] = failures.getOrDefault(reason, 0) + 1
            }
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

// Never show a decoder exception: it can contain part of the original QR.
internal class ScanFailure(val explanation: String) : IllegalArgumentException()

internal fun scanText(text: String?, bytes: ByteArray?): String = try {
    text?.takeIf { it.isNotBlank() } ?: bytes?.takeIf { it.size in 1..4096 && it.all { b -> b >= 0 } }
        ?.toString(Charsets.US_ASCII).orEmpty()
} finally {
    bytes?.fill(0)
}

private fun readPage(scan: String): Authenticator.Page {
    if (scan.isBlank()) throw ScanFailure("The scanner returned no text. Center one QR and scan again.")
    if (scan.length > 4096) throw ScanFailure("This QR is too large. Export fewer accounts at once.")
    val uri = scan.trim()
    val origin = uri.substringBefore('?').removeSuffix("/")
    if (!origin.equals("otpauth-migration://offline", ignoreCase = true) || '#' in uri)
        throw ScanFailure("Not a Google Authenticator export. Choose Transfer accounts → Export accounts.")
    val field = uri.substringAfter('?', "").split('&').singleOrNull { it.substringBefore('=') == "data" }
    val data = field?.substringAfter('=', "")
    if (data.isNullOrEmpty()) throw ScanFailure("Expected one data field in the export QR.")
    val bytes = try {
        // This is a URI query, not form data: literal '+' is a Base64 character.
        val text = java.net.URLDecoder.decode(data.replace("+", "%2B"), "UTF-8")
            .replace("\r", "").replace("\n", "")
        val decoder = if ('-' in text || '_' in text) Base64.getUrlDecoder() else Base64.getDecoder()
        decoder.decode(text)
    } catch (_: IllegalArgumentException) {
        throw ScanFailure("Couldn't decode the export QR's text. Scan this QR again.")
    }
    val page = try {
        Authenticator.Page.parseFrom(bytes)
    } catch (_: com.google.protobuf.InvalidProtocolBufferException) {
        throw ScanFailure("Incomplete or unrecognized Authenticator data. Scan this QR again.")
    } finally { bytes.fill(0) }
    if (page.accountsCount !in 1..50) throw ScanFailure("Expected 1–50 accounts per QR. Found ${page.accountsCount}.")
    // Some standalone exports omit the batch fields altogether. Never treat a
    // page with a batch identifier or a later index as a complete transfer.
    if (page.count == 0 && page.index == 0 && page.batch == 0) return page.toBuilder().setCount(1).build()
    if (page.count !in 1..100 || page.index !in 0 until page.count)
        throw ScanFailure("Invalid QR numbering (index ${page.index}, total ${page.count}).")
    return page
}

/** Only accept pages presented in the in-app scanner. Never register an
 * otpauth-migration intent handler or persist a partial transfer. */
internal class AuthenticatorScan {
    private val pages = sortedMapOf<Int, Authenticator.Page>()
    val progress: String get() {
        val total = pages.values.firstOrNull()?.count ?: return ""
        val next = (0 until total).first { it !in pages }
        return "${pages.size} of $total scanned. Scan QR ${next + 1}."
    }

    fun clear() = pages.clear()

    fun accept(scan: String): Transfer? {
        val page = readPage(scan)
        // The envelope version is metadata, not an OTP algorithm. Require it
        // to agree across pages and validate each account's actual fields below.
        pages.values.firstOrNull()?.let {
            if (it.batch != page.batch || it.count != page.count || it.version != page.version)
                throw ScanFailure("Different transfer. Return to the original export or tap Start over.")
        }
        if (page.index in pages) throw ScanFailure("QR ${page.index + 1} was already scanned.")
        pages[page.index] = page
        if (pages.size != page.count) return null
        val result = Transfer("Google Authenticator")
        for (part in pages.values) for (entry in part.accountsList) result.add(Rejection.CODE) {
            // Proto defaults denote standard TOTP. Never convert a counter-based code.
            require((entry.type == 2 || entry.type == 0) && entry.counter == 0L && entry.key.size() in 1..512)
            val digits = when (entry.digits) { 0, 1 -> 6; 2 -> 8; else -> error("digits") }
            val hash = when (entry.algorithm) { 0, 1 -> "SHA1"; 2 -> "SHA256"; 3 -> "SHA512"; else -> error("hash") }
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

// Some providers serialize absent fields as zero-length values. Only normalize
// an empty attachment when there are no unknown fields or nonzero size claims.
// Don't inflate untrusted data, or assume a zero size makes actual bytes safe to drop.
private fun largeBlobProblem(value: Any?): Rejection? {
    if (value == "") return null
    val blob = value as? JSONObject ?: return Rejection.LARGE_FORMAT
    if (blob.keys().asSequence().any { it != "data" && it != "uncompressedSize" }) return Rejection.LARGE_FORMAT
    if (!blob.isNull("data")) {
        val data = blob.opt("data") as? String ?: return Rejection.LARGE_FORMAT
        if (data.isNotEmpty()) return Rejection.LARGE_BLOB
    }
    if (!blob.isNull("uncompressedSize")) {
        when (blob.opt("uncompressedSize")) {
            0, 0L, "0" -> Unit
            else -> return Rejection.LARGE_FORMAT
        }
    }
    return null
}

private fun JSONObject.extensions(issues: MutableSet<Rejection>): PrfKeys? {
    if (isNull("fido2Extensions")) return null
    val ext = optJSONObject("fido2Extensions")
    if (ext == null) {
        issues.add(Rejection.EXTENSION)
        return null
    }
    for (name in ext.keys()) {
        if (ext.isNull(name)) continue
        when (name) {
            "payments" -> if (ext.opt(name) != false) issues.add(Rejection.PAYMENT)
            "hmacCredentials" -> if (ext.optJSONObject(name) == null) issues.add(Rejection.PRF)
            "hmacSecret", "prf", "hmac-secret" -> issues.add(Rejection.PRF)
            "credBlob" -> when (val data = ext.opt(name)) {
                is String -> if (data.isNotEmpty()) issues.add(Rejection.CRED_BLOB)
                else -> issues.add(Rejection.CRED_FORMAT)
            }
            "largeBlob" -> largeBlobProblem(ext.opt(name))?.let { issues.add(it) }
            else -> issues.add(Rejection.EXTENSION)
        }
    }
    return ext.optJSONObject("hmacCredentials")?.prfKeys(issues)
}

private fun JSONObject.prfKeys(issues: MutableSet<Rejection>): PrfKeys? {
    if (keys().asSequence().any { it !in setOf("algorithm", "credWithUV", "credWithoutUV") })
        issues.add(Rejection.PRF)
    if (opt("algorithm") != "hmac-sha256") issues.add(Rejection.PRF_ALGORITHM)
    fun read(name: String, reason: Rejection) = issues.checkField(reason) {
        val bytes = binary(name, 32)
        if (bytes.size != 32) { bytes.fill(0); throw IllegalArgumentException() }
        bytes
    }
    val verified = read("credWithUV", Rejection.PRF_UV)
    val secondary = read("credWithoutUV", Rejection.PRF_NON_UV)
    if (verified != null && secondary != null) return PrfKeys(verified, secondary)
    verified?.fill(0)
    secondary?.fill(0)
    return null
}

private fun JSONObject.optionalLabel(name: String): String? {
    if (isNull(name)) return null
    return (opt(name) as? String ?: throw IllegalArgumentException()).label().ifBlank { null }
}

private fun JSONObject.importRp(issues: MutableSet<Rejection>): String? = try {
    validRp((opt("rpId") as? String).orEmpty())
} catch (e: InvalidRp) {
    issues.add(when (e.problem) {
        RpProblem.MISSING -> Rejection.RP_MISSING
        RpProblem.MALFORMED -> Rejection.RP
        RpProblem.NON_ASCII -> Rejection.RP_UNICODE
        RpProblem.URL -> Rejection.RP_URL
        RpProblem.IP -> Rejection.RP_IP
        RpProblem.SINGLE_LABEL -> Rejection.RP_SINGLE
        RpProblem.PUBLIC_SUFFIX -> Rejection.RP_SUFFIX
    })
    null
}

private fun JSONObject.passkey(): Incoming.Passkey {
    val issues = linkedSetOf<Rejection>()
    val rp = importRp(issues)
    val display = issues.checkField(Rejection.DISPLAY) { optionalLabel("userDisplayName") }
    val username = issues.checkField(Rejection.USER) {
        val name = optionalLabel("username")
        val alias = optionalLabel("userName")
        require(name == null || alias == null || name == alias)
        requireNotNull(name ?: alias ?: display)
    }
    val handle = issues.checkField(Rejection.HANDLE) { binary("userHandle", 64) }
    val id = issues.checkField(Rejection.ID) { binary("credentialId", 1023) }
    val key = issues.checkField(if (isNull("key")) Rejection.MISSING_KEY else Rejection.KEY) { binary("key", 4096) }
    val prf = extensions(issues)
    if (issues.isNotEmpty() || rp == null || username == null || handle == null || id == null || key == null) {
        key?.fill(0)
        prf?.clear()
        throw Rejected(issues)
    }
    return Incoming.Passkey(MobileImportPasskey(rp, username, handle, id, key, display, rp), prf)
}
