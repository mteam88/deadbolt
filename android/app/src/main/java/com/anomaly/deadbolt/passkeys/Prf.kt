package com.anomaly.deadbolt.passkeys

import org.json.JSONObject
import java.util.Base64

/** WebAuthn L3 PRF inputs, not CTAP salts. Only the selected credential's
 * inputs are sent to the viewer, after the ordinary RP and biometric checks. */
internal class Prf private constructor(
    private val fallback: List<ByteArray>,
    private val byCredential: Map<String, List<ByteArray>>,
) {
    fun inputsFor(id: ByteArray): List<ByteArray> = byCredential[id.b64()] ?: fallback

    companion object {
        fun parse(extensions: JSONObject?, allowed: List<ByteArray>, create: Boolean): Prf? {
            if (extensions == null || !extensions.has("prf")) return null
            val prf = extensions.getJSONObject("prf")
            val eval = if (prf.has("eval")) values(prf.getJSONObject("eval")) else emptyList()
            val byId = mutableMapOf<String, List<ByteArray>>()
            if (prf.has("evalByCredential")) {
                require(!create)
                val entries = prf.getJSONObject("evalByCredential")
                val ids = allowed.mapTo(hashSetOf()) { it.b64() }
                for (id in entries.keys()) {
                    require(id in ids)
                    byId[id] = values(entries.getJSONObject(id))
                }
            }
            return Prf(eval, byId)
        }

        private fun values(obj: JSONObject): List<ByteArray> {
            fun input(name: String): ByteArray {
                val text = obj.get(name) as String
                // An empty byte string is a valid PRF input, unlike a credential ID.
                return Base64.getUrlDecoder().decode(text).also { require(it.b64() == text) }
            }
            return buildList {
                add(input("first"))
                if (obj.has("second")) add(input("second"))
            }
        }
    }
}
