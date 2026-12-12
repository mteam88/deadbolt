package com.anomaly.deadbolt.passkeys

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.anomaly.deadbolt.DeadboltApplication
import com.anomaly.deadbolt.autofill.AutofillKeyStore
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.ui.DeadboltMark
import com.anomaly.deadbolt.ui.SecondaryButton
import com.anomaly.deadbolt.ui.theme.DeadboltTheme
import com.anomaly.deadbolt.ui.theme.Obsidian
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import javax.crypto.Cipher
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers.IO
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.deadbolt_viewer.ViewerHandle
import uniffi.deadbolt_viewer.ViewerHit

@RequiresApi(34)
class PasskeyActivity : FragmentActivity() {
    private class Choice(val label: String, val vaultId: String, val viewer: ViewerHandle, val hit: ViewerHit?)
    private val selected = CompletableDeferred<Int>()
    private val creating get() = intent.action == PasskeyService.CREATE
    private var title by mutableStateOf("Checking request…")
    private var subtitle by mutableStateOf("")
    private var rows by mutableStateOf<List<String>>(emptyList())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        if (savedInstanceState != null || intent.action !in setOf(PasskeyService.CREATE, PasskeyService.GET)) {
            finish()
            return
        }
        setContent {
            DeadboltTheme {
                Column(
                    Modifier.fillMaxSize().background(Obsidian).safeDrawingPadding().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    DeadboltMark(size = 40.dp)
                    Text(title, fontSize = 20.sp, color = TextPrimary)
                    Text(subtitle, color = TextMuted)
                    if (rows.isEmpty()) CircularProgressIndicator()
                    LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        itemsIndexed(rows) { index, label ->
                            SecondaryButton(label, Modifier.fillMaxWidth()) { selected.complete(index) }
                        }
                    }
                    SecondaryButton("Cancel", Modifier.fillMaxWidth()) { finish() }
                }
            }
        }
        lifecycleScope.launch {
            try {
                withTimeoutOrNull(90_000) { runRequest() }
            } catch (_: BiometricKeyStore.Cancelled) {
                // RESULT_CANCELED lets Android offer a different provider.
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                fail(NotAllowedError(), "Could not complete the passkey request.")
            } finally {
                finish()
            }
        }
    }

    override fun onStop() {
        super.onStop()
        if (!isFinishing) finish()
    }

    private suspend fun runRequest() {
        val (request, caller, hash) = try {
            if (creating) {
                val provider = requireNotNull(PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent))
                val key = provider.callingRequest as CreatePublicKeyCredentialRequest
                Triple(Ceremony.parse(key.requestJson, true), provider.callingAppInfo, key.clientDataHash)
            } else {
                val provider = requireNotNull(PendingIntentHandler.retrieveProviderGetCredentialRequest(intent))
                val key = provider.credentialOptions.single() as GetPublicKeyCredentialOption
                Triple(Ceremony.parse(key.requestJson, false), provider.callingAppInfo, key.clientDataHash)
            }
        } catch (_: Exception) {
            return fail(NotSupportedError(), "Unsupported passkey request.")
        }
        val client = try {
            withContext(IO) { request.authorize(this@PasskeyActivity, caller, hash) }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            return fail(SecurityError(), "Could not verify the app or website.")
        }
        val store = AutofillKeyStore(this)
        val cipher = withContext(IO) { store.prepareDecryptCipher() }
            ?: return fail(NotAllowedError(), "Open Deadbolt and unlock it first.")
        title = if (creating) "Create a passkey" else "Sign in with a passkey"
        subtitle = request.rp
        val authenticated = BiometricKeyStore(this).authenticateCrypto(this, cipher, title, request.rp)
        val viewers = mutableListOf<ViewerHandle>()
        try {
            val choices = withContext(IO) { choices(request, store, authenticated, viewers) }
            if (choices.isEmpty()) {
                if (creating) return fail(NotAllowedError(), "Unlock Deadbolt to refresh your vaults.")
                val result = Intent()
                PendingIntentHandler.setGetCredentialException(result, NoCredentialException("No matching passkeys."))
                return setResult(RESULT_OK, result)
            }
            if (creating && withContext(IO) { viewers.any { it.lookupRp(request.rp).any(request::excludes) } }) {
                return fail(InvalidStateError(), "A passkey for this account already exists.")
            }
            request.registration?.let { subtitle = "${request.rp}\n${it.user}" }
            rows = choices.map { it.label }
            val choice = choices[selected.await()]
            rows = emptyList()
            title = if (creating) "Saving passkey…" else "Signing in…"
            val answer = withContext(IO) { request.answer(choice.viewer, client, choice.hit) }
            val result = Intent()
            if (creating) {
                PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(answer))
                val controller = (application as DeadboltApplication).controller
                // The sealed save is durable even when the app session locks during repacking.
                val published = try {
                    controller.publishPasskey(choice.vaultId)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    false
                }
                if (!published) {
                    Toast.makeText(this, "Open and unlock Deadbolt before using this new passkey.", Toast.LENGTH_LONG).show()
                }
            } else {
                PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(answer)))
            }
            setResult(RESULT_OK, result)
        } finally {
            viewers.forEach { it.close() }
        }
    }

    private fun choices(
        request: Ceremony, store: AutofillKeyStore, cipher: Cipher, viewers: MutableList<ViewerHandle>,
    ): List<Choice> {
        val now = System.currentTimeMillis() / 1000
        val bundles = try { store.unwrapAllBundles(cipher) } finally { store.forgetMasterKey() }
        try {
            return store.listManifests().filter { it.expiresUnix > now }.flatMap { entry ->
                val bytes = bundles[entry.vaultId] ?: return@flatMap emptyList()
                val viewer = runCatching { ViewerHandle.open(entry.vaultDir, bytes, now.toULong()) }
                    .getOrNull() ?: return@flatMap emptyList()
                viewers += viewer
                if (creating) listOf(Choice("Save in ${entry.vaultName}", entry.vaultId, viewer, null))
                else viewer.lookupRp(request.rp).filter(request::matches).map {
                    Choice("${it.username ?: it.title} · ${entry.vaultName}", entry.vaultId, viewer, it)
                }
            }
        } finally {
            bundles.values.forEach { it.fill(0) }
        }
    }

    private fun fail(error: DomError, message: String) {
        val result = Intent()
        if (creating) PendingIntentHandler.setCreateCredentialException(result, CreatePublicKeyCredentialDomException(error, message))
        else PendingIntentHandler.setGetCredentialException(result, GetPublicKeyCredentialDomException(error, message))
        setResult(RESULT_OK, result)
    }
}
