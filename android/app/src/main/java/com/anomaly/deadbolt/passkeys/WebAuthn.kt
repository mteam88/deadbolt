package com.anomaly.deadbolt.passkeys

import java.security.MessageDigest
import java.util.Base64
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.json.JSONArray
import org.json.JSONObject
import uniffi.deadbolt_viewer.OutboxPasskeyRequest
import uniffi.deadbolt_viewer.ViewerHandle
import uniffi.deadbolt_viewer.ViewerHit

internal fun ByteArray.b64(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(this)
internal fun ByteArray.sha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(this)

private fun String.decode(maxBytes: Int): ByteArray {
    require(length in 1..(maxBytes * 4 + 2) / 3)
    return Base64.getUrlDecoder().decode(this).also { require(it.size <= maxBytes && it.b64() == this) }
}

private fun JSONObject.text(key: String) = (get(key) as String).also { require(it.isNotBlank()) }
private fun JSONArray.objects() = List(length()) { getJSONObject(it) }

/** Never treat a malformed allow list as a discoverable-credential request. */
private fun JSONObject.descriptors(name: String): List<ByteArray> {
    if (!has(name)) return emptyList()
    val ids = getJSONArray(name)
    require(ids.length() <= 256)
    return ids.objects().map {
        require(it.text("type") == "public-key")
        it.text("id").decode(1023)
    }
}

private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

internal enum class RpProblem { MISSING, MALFORMED, NON_ASCII, URL, IP, SINGLE_LABEL, PUBLIC_SUFFIX }
internal class InvalidRp(val problem: RpProblem) : IllegalArgumentException()

/** Import and live ceremonies must agree. Never repair the RP by stripping
 * a port, trailing dot or URL scheme: the signature is bound to the RP. */
internal fun validRp(domain: String): String {
    if (domain.isBlank()) throw InvalidRp(RpProblem.MISSING)
    if (domain.length > 253) throw InvalidRp(RpProblem.MALFORMED)
    if (domain.any { it.code > 127 }) throw InvalidRp(RpProblem.NON_ASCII)
    val host = domain.lowercase()
    // The vault's site::valid_rp_id also permits this exact development RP.
    if (host == "localhost") return host
    if (host.count { it == ':' } >= 2 && host.none { it in "/?#@" }) throw InvalidRp(RpProblem.IP)
    if (host.any { it in ":/?#@" }) throw InvalidRp(RpProblem.URL)
    val labels = host.split('.')
    if (!labels.all { label.matches(it) }) throw InvalidRp(RpProblem.MALFORMED)
    if (labels.size == 1) throw InvalidRp(RpProblem.SINGLE_LABEL)
    if (host.all { it.isDigit() || it == '.' }) throw InvalidRp(RpProblem.IP)
    val url = "https://$host/".toHttpUrlOrNull() ?: throw InvalidRp(RpProblem.MALFORMED)
    if (url.host != host) throw InvalidRp(RpProblem.MALFORMED)
    if (url.topPrivateDomain() == null) throw InvalidRp(RpProblem.PUBLIC_SUFFIX)
    return host
}

internal class Registration(
    val user: String,
    val display: String?,
    val handle: ByteArray,
    val excluded: List<ByteArray>,
    val reportResidentKey: Boolean,
)

internal class Ceremony(
    val rp: String,
    val challenge: String,
    val registration: Registration?,
    val allowed: List<ByteArray>,
    val prf: Prf?,
) {
    companion object {
        fun parse(json: String, create: Boolean): Ceremony {
            require(json.length in 1..131072)
            val body = JSONObject(json)
            val challenge = body.text("challenge").decode(4096).b64()
            val ext = body.optJSONObject("extensions")
            if (!create) {
                val allowed = body.descriptors("allowCredentials")
                return Ceremony(validRp(body.text("rpId")), challenge, null, allowed, Prf.parse(ext, allowed, false))
            }
            val rp = validRp(body.getJSONObject("rp").text("id"))
            val user = body.getJSONObject("user")
            require(body.getJSONArray("pubKeyCredParams").objects().any {
                it.opt("type") == "public-key" && it.opt("alg") == -7
            })
            val selection = body.optJSONObject("authenticatorSelection")
            require(selection?.optString("authenticatorAttachment") != "cross-platform")
            require(body.optString("attestation") != "enterprise")
            require(ext?.optBoolean("enforceCredentialProtectionPolicy") != true)
            require(ext?.optJSONObject("largeBlob")?.optString("support") != "required")
            val registration = Registration(
                user.text("name"), user.optString("displayName").takeIf { it.isNotBlank() },
                user.text("id").decode(64), body.descriptors("excludeCredentials"), ext?.optBoolean("credProps") == true,
            )
            return Ceremony(rp, challenge, registration, emptyList(), Prf.parse(ext, emptyList(), true))
        }
    }

    fun matches(hit: ViewerHit): Boolean {
        val id = hit.passkeyCredentialId ?: return false
        return hit.passkeyRpId == rp && (allowed.isEmpty() || allowed.any { it.contentEquals(id) })
    }

    fun excludes(hit: ViewerHit): Boolean = hit.passkeyRpId == rp &&
        registration?.excluded?.any { it.contentEquals(hit.passkeyCredentialId) } == true

    fun nativeClient(origin: String): ClientData {
        val data = JSONObject().put("type", if (registration == null) "webauthn.get" else "webauthn.create")
            .put("challenge", challenge).put("origin", origin).put("crossOrigin", false).toString().toByteArray()
        return ClientData(data.b64(), data.sha256())
    }

    /** Only called with a viewer unlocked for this operation, after biometric verification and resolving any choices. */
    fun answer(viewer: ViewerHandle, client: ClientData, hit: ViewerHit?): String {
        val response = JSONObject().put("clientDataJSON", client.encoded)
        val extensions = JSONObject()
        val time = System.currentTimeMillis().toULong()
        val id = if (registration != null) {
            check(hit == null)
            val request = OutboxPasskeyRequest(
                rpId = rp, username = registration.user, userHandle = registration.handle,
                clientDataHash = client.hash, displayName = registration.display,
                title = rp, excludeCredentials = registration.excluded,
            )
            val created = viewer.createPasskey(request, true, time)
            response.put("attestationObject", created.attestationObject.b64())
                .put("authenticatorData", created.authenticatorData.b64()).put("publicKey", created.publicKey.b64())
                // Match AndroidX: a site may reuse these hints to filter its next sign-in.
                // Android, not the vault scanner, handles the nearby-phone (hybrid) flow.
                .put("transports", JSONArray(listOf("internal", "hybrid"))).put("publicKeyAlgorithm", -7)
            if (registration.reportResidentKey) extensions.put("credProps", JSONObject().put("rk", true))
            // New registrations don't have imported PRF keys. Never claim support for them.
            if (prf != null) extensions.put("prf", JSONObject().put("enabled", false))
            created.credentialId
        } else {
            require(hit != null && matches(hit))
            val expected = requireNotNull(hit.passkeyCredentialId)
            val inputs = prf?.inputsFor(expected).orEmpty()
            val reply = viewer.signPasskeyWithPrf(hit.itemId, rp, client.hash, true, time, inputs)
            val signed = reply.assertion
            try {
                check(signed.credentialId.contentEquals(expected))
                if (prf != null) {
                    val output = JSONObject()
                    if (reply.results.isNotEmpty()) {
                        check(reply.results.size == inputs.size && reply.results.all { it.size == 32 })
                        val results = JSONObject().put("first", reply.results[0].b64())
                        if (reply.results.size == 2) results.put("second", reply.results[1].b64())
                        output.put("results", results)
                    }
                    extensions.put("prf", output)
                }
            } finally { reply.results.forEach { it.fill(0) } }
            response.put("authenticatorData", signed.authenticatorData.b64()).put("signature", signed.signature.b64())
            if (signed.userHandle.isNotEmpty()) response.put("userHandle", signed.userHandle.b64())
            signed.credentialId
        }.b64()
        return JSONObject().put("id", id).put("rawId", id).put("type", "public-key")
            .put("authenticatorAttachment", "platform").put("response", response)
            .put("clientExtensionResults", extensions).toString()
    }
}

internal class ClientData(val encoded: String, val hash: ByteArray)
