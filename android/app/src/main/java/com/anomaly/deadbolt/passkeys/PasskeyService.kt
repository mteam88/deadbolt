package com.anomaly.deadbolt.passkeys

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.anomaly.deadbolt.autofill.AutofillKeyStore
import java.util.UUID

/** The query phase never opens a vault, contacts an RP or discloses account names. */
@RequiresApi(34)
class PasskeyService : CredentialProviderService() {
    private fun ready() = AutofillKeyStore(this).hasUsableVaults(System.currentTimeMillis() / 1000)

    // Android adds the final provider request, so this intent must be mutable. A unique
    // identifier prevents concurrent selections from sharing the same PendingIntent.
    private fun selection(action: String, id: String): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, PasskeyActivity::class.java).setAction(action).setIdentifier(id),
        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT,
    )

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) return
        val entries = if (request is BeginCreatePublicKeyCredentialRequest && ready()) {
            val id = UUID.randomUUID().toString()
            val intent = selection(CREATE, id)
            val entry = if (Build.VERSION.SDK_INT >= 35) {
                CreateEntry("Deadbolt", intent, biometricPromptData = PickerAuth.prepare(this, id, true))
            } else CreateEntry("Deadbolt", intent)
            listOf(entry)
        } else emptyList()
        callback.onResult(BeginCreateCredentialResponse(entries))
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        if (cancellationSignal.isCanceled) return
        val entries = if (ready()) request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()
            .map { option ->
                val id = UUID.randomUUID().toString()
                val intent = selection(GET, id)
                if (Build.VERSION.SDK_INT >= 35) {
                    PublicKeyCredentialEntry(this, "Deadbolt", intent, option,
                        biometricPromptData = PickerAuth.prepare(this, id, false))
                } else PublicKeyCredentialEntry(this, "Deadbolt", intent, option)
            }
        else emptyList()
        callback.onResult(BeginGetCredentialResponse(entries))
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // No retained sign-in state: every selection needs a fresh biometric.
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }

    internal companion object {
        const val CREATE = "com.anomaly.deadbolt.passkeys.CREATE"
        const val GET = "com.anomaly.deadbolt.passkeys.GET"
    }
}
