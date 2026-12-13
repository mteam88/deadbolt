package com.anomaly.deadbolt.passkeys

import android.content.Context
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import com.anomaly.deadbolt.R
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.json.JSONArray

/** Chrome and other signed browsers supply a client-data hash, not the page's JSON. */
internal fun browserClient(origin: String, hash: ByteArray?, rp: String): ClientData {
    val url = origin.toHttpUrl()
    // Local development is browser-only. Neither subdomains nor other origins
    // can use the localhost exception, even through Related Origin Requests.
    val local = rp == "localhost"
    require((url.host == "localhost") == local)
    require(url.isHttps || (local && url.scheme == "http"))
    require(url.encodedPath == "/" && url.query == null && url.fragment == null)
    require(origin.removeSuffix("/") == url.toString().dropLast(1))
    require(url.username.isEmpty() && url.password.isEmpty() && hash?.size == 32)
    // The browser validates RP IDs (including Related Origin Requests) and replaces the placeholder.
    return ClientData("{}".toByteArray().b64(), requireNotNull(hash))
}

/** One statement must authorize both this app and its signing key to get login credentials. */
internal fun delegates(json: String, name: String, fingerprints: Set<String>): Boolean {
    val entries = JSONArray(json)
    for (i in 0 until entries.length()) {
        val entry = entries.optJSONObject(i) ?: continue
        val target = entry.optJSONObject("target") ?: continue
        if (target.opt("namespace") != "android_app" || target.opt("package_name") != name) continue
        val relations = entry.optJSONArray("relation") ?: continue
        if ((0 until relations.length()).none { relations.opt(it) == "delegate_permission/common.get_login_creds" }) continue
        val certs = target.optJSONArray("sha256_cert_fingerprints") ?: continue
        if ((0 until certs.length()).any { certs.optString(it).uppercase() in fingerprints }) return true
    }
    return false
}

private const val DAL_LIMIT = 1024L * 1024L
private val links by lazy {
    OkHttpClient.Builder().proxy(Proxy.NO_PROXY).followRedirects(false).followSslRedirects(false)
        .callTimeout(8, TimeUnit.SECONDS).dns(object : Dns {
            override fun lookup(hostname: String): List<InetAddress> = Dns.SYSTEM.lookup(hostname)
                .filter(::publicAddress).ifEmpty { throw UnknownHostException() }
        }).build()
}

internal fun publicAddress(ip: InetAddress): Boolean {
    if (ip.isSiteLocalAddress || ip.isAnyLocalAddress || ip.isLinkLocalAddress || ip.isLoopbackAddress || ip.isMulticastAddress) return false
    val bytes = ip.address.map { it.toInt() and 255 }
    if (bytes.size == 16) return bytes[0] in 0x20..0x3f
    return bytes[0] in 1..223 && !(bytes[0] == 100 && bytes[1] in 64..127) &&
        !(bytes[0] == 198 && bytes[1] in 18..19)
}

private fun assetLinks(rp: String): String {
    val request = Request.Builder().url("https://$rp/.well-known/assetlinks.json").build()
    return links.newCall(request).execute().use {
        val body = requireNotNull(it.body)
        val type = body.contentType()
        require(it.code == 200 && type?.type == "application" && type.subtype == "json")
        require(!body.source().request(DAL_LIMIT + 1))
        body.string()
    }
}

/** Validate only the system-supplied final request, off the main thread and before any biometric UI. */
@RequiresApi(34)
internal fun Ceremony.authorize(context: Context, caller: CallingAppInfo, hash: ByteArray?): ClientData {
    val allowlist = context.resources.openRawResource(R.raw.passkey_browsers).bufferedReader().use { it.readText() }
    val origin = caller.getOrigin(allowlist)
    if (origin != null) return browserClient(origin, hash, rp)
    require(rp != "localhost" && hash == null)
    val info = caller.signingInfoCompat
    require(!info.hasMultipleSigners)
    val signer = info.apkContentsSigners.single().toByteArray().sha256()
    val certs = (info.signingCertificateHistory + info.apkContentsSigners).mapTo(mutableSetOf()) { sig ->
        sig.toByteArray().sha256().joinToString(":") { "%02X".format(it) }
    }
    require(delegates(assetLinks(rp), caller.packageName, certs))
    return nativeClient("android:apk-key-hash:${signer.b64()}")
}
