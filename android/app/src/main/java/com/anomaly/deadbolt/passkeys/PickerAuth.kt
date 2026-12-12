package com.anomaly.deadbolt.passkeys

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.LruCache
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.credentials.provider.BiometricPromptData
import com.anomaly.deadbolt.autofill.AutofillKeyStore
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import javax.crypto.Cipher

/** The picker authorizes a specific Keystore operation, not an app-wide unlock. */
internal class PickerAuth(val cipher: Cipher, val member: BiometricKeyStore.WrappedKey? = null) {
    companion object {
        // The framework carries the operation handle, not the Cipher. Keep only pending
        // operations, never plaintext, and tolerate process death by prompting normally.
        private val pending = LruCache<String, PickerAuth>(4)
        private val expiry = Handler(Looper.getMainLooper())

        @RequiresApi(35)
        fun prepare(context: Context, id: String, create: Boolean): BiometricPromptData? {
            val operation = try {
                if (create) {
                    val keys = BiometricKeyStore(context)
                    val wrapped = keys.readWrappedKey() ?: return null
                    PickerAuth(keys.newDecryptCipher(wrapped.iv), wrapped)
                } else {
                    PickerAuth(AutofillKeyStore(context).prepareDecryptCipher() ?: return null)
                }
            } catch (_: Exception) {
                return null
            }
            val data = BiometricPromptData(BiometricPrompt.CryptoObject(operation.cipher), BIOMETRIC_STRONG)
            pending.put(id, operation)
            expiry.postDelayed({ pending.remove(id) }, 120_000)
            return data
        }

        fun take(id: String?): PickerAuth? = id?.let { pending.remove(it) }
    }
}
