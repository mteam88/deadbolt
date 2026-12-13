package com.anomaly.deadbolt.ui

import android.app.Activity
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.TextButton
import androidx.compose.ui.unit.dp
import uniffi.deadbolt_mobile.MobileItemSummary
import androidx.credentials.providerevents.exception.ImportCredentialsProviderConfigurationException
import androidx.credentials.providerevents.exception.ImportCredentialsUnknownCallerException
import androidx.credentials.providerevents.exception.ImportCredentialsInvalidJsonException
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.sp
import androidx.credentials.providerevents.ProviderEventsManager
import androidx.credentials.providerevents.exception.ImportCredentialsCancellationException
import androidx.credentials.providerevents.exception.ImportCredentialsNoExportOptionException
import androidx.credentials.providerevents.transfer.CredentialTypes.CREDENTIAL_TYPE_PUBLIC_KEY
import androidx.credentials.providerevents.transfer.CredentialTypes.CREDENTIAL_TYPE_TOTP
import androidx.credentials.providerevents.transfer.ImportCredentialsRequest
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.transfer.*
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn
import com.google.android.gms.common.api.ApiException
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import kotlinx.coroutines.*
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

private suspend fun Activity.scanPage(): String? = suspendCancellableCoroutine { continuation ->
    val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
    GmsBarcodeScanning.getClient(this, options).startScan()
        .addOnSuccessListener { continuation.resume(scanText(it.rawValue, it.rawBytes)) }
        .addOnCanceledListener { continuation.resume(null) }
        .addOnFailureListener { continuation.resumeWithException(it) }
}

@Composable
internal fun TransferPanel(
    activity: Activity, state: VaultUiState, controller: VaultController,
    filePicker: @Composable () -> Unit,
) {
    val vault = state.selectedVault?.takeIf { it.isMember } ?: return
    val session = controller.session ?: return
    val scope = rememberCoroutineScope()
    val scan = remember { AuthenticatorScan() }
    var review by remember { mutableStateOf<Review?>(null) }
    var retry by remember { mutableStateOf<Transfer?>(null) }
    var progress by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    var waiting by remember { mutableStateOf(false) }
    DisposableEffect(Unit) {
        onDispose { scan.clear(); review?.transfer?.discard(); retry?.discard() }
    }

    fun start(type: String?) {
        if (waiting || state.busy) return
        waiting = true
        message = null
        scope.launch {
            var pending: Transfer? = null
            try {
                val transfer = if (type == null) {
                    retry?.also { retry = null } ?: run {
                        val raw = activity.scanPage() ?: return@launch
                        val result = scan.accept(raw)
                        progress = if (result == null) scan.progress else "All QRs scanned. Preparing review…"
                        result ?: return@launch
                    }
                } else {
                    val request = ImportCredentialsRequest(setOf(type), emptySet())
                    val response = ProviderEventsManager.create(activity).importCredentials(activity, request)
                    withContext(Dispatchers.Default) {
                        providerTransfer(response.callingAppInfo.packageName, response.response.responseJson, type)
                            .also { pending = it }
                    }
                }
                pending = transfer
                val ready = withContext(Dispatchers.IO) { Review.load(session, vault.id, vault.name, transfer) }
                if (controller.session !== session || controller.current.selectedVaultId != vault.id) return@launch
                progress = ""
                review = ready
                pending = null
            } catch (e: CancellationException) { throw e }
            catch (_: ImportCredentialsCancellationException) { /* no changes */ }
            catch (_: ImportCredentialsNoExportOptionException) {
                message = if (type == CREDENTIAL_TYPE_PUBLIC_KEY)
                    "No provider offered passkeys. Keep your old provider enabled and add a Deadbolt passkey in each site's security settings."
                else "No provider offered codes. Use the Google Authenticator QR option instead."
            } catch (_: ImportCredentialsProviderConfigurationException) {
                message = "System transfers aren't available on this device. Check for a Google Play services update."
            } catch (_: ImportCredentialsUnknownCallerException) {
                message = "The source didn't recognize this Deadbolt build. Keep the source enabled."
            } catch (_: ImportCredentialsInvalidJsonException) {
                message = "The source returned an invalid transfer. No changes made."
            } catch (e: ScanFailure) {
                message = e.explanation
            } catch (_: ApiException) {
                message = "The QR scanner isn't available. Check Google Play services."
            } catch (_: Exception) {
                message = when (type) {
                    null -> if (pending == null) {
                        "Couldn't read this QR. Scan it again."
                    } else {
                        retry = pending
                        pending = null
                        progress = "All QRs scanned."
                        "Couldn't load the vault for review. Nothing was saved."
                    }
                    CREDENTIAL_TYPE_PUBLIC_KEY -> "Android couldn't transfer passkeys. Keep your existing provider enabled."
                    else -> "Android couldn't transfer codes. Try the Google Authenticator QR option."
                }
            } finally {
                pending?.discard()
                waiting = false
            }
        }
    }

    val ready = review
    if (ready != null) {
        ReviewRows(ready, onCancel = { ready.transfer.discard(); review = null }) { selected ->
            if (controller.session === session && controller.current.selectedVaultId == ready.vault && !controller.current.busy) {
                controller.commitReview(ready, selected)
                review = null // commit owns the transfer until the last write
            }
        }
        return
    }
    val enabled = !waiting && !state.busy
    if (progress.isEmpty()) {
        Label("From another app on this phone")
        SecondaryButton("Transfer passkeys", Modifier.fillMaxWidth(), enabled) { start(CREDENTIAL_TYPE_PUBLIC_KEY) }
        SecondaryButton("Transfer verification codes", Modifier.fillMaxWidth(), enabled) { start(CREDENTIAL_TYPE_TOTP) }
        Label("Google Authenticator")
        Text("On a second device, choose Transfer accounts → Export accounts. Scan each QR here, then review before saving.",
            color = TextMuted, fontSize = 13.sp)
    } else Text(progress, color = TextPrimary)
    val action = when {
        retry != null -> "Retry review"
        progress.isEmpty() -> "Scan transfer QR"
        else -> "Scan next QR"
    }
    SecondaryButton(action, Modifier.fillMaxWidth(), enabled) { start(null) }
    message?.let { Text(it, color = Warn, fontSize = 13.sp) }
    if (progress.isNotEmpty()) {
        SecondaryButton("Start over", Modifier.fillMaxWidth(), enabled) {
            scan.clear()
            retry?.discard()
            retry = null
            progress = ""
            message = null
        }
    } else if (!waiting) {
        Label("From a file")
        filePicker()
    }
}

@Composable
private fun ReviewRows(review: Review, onCancel: () -> Unit, confirm: (List<Choice>) -> Unit) {
    val rows = remember(review) { review.rows.toMutableStateList() }
    var editing by remember(review) { mutableStateOf<Int?>(null) }
    var search by remember(review) { mutableStateOf("") }
    var selected by remember(review) { mutableStateOf(rows.indices.filter { rows[it].skip == null }.toSet()) }
    Text("${review.transfer.source} → ${review.name}", color = TextPrimary)
    val transfer = review.transfer
    val skipped = rows.count { it.skip != null }
    Text("${transfer.offered} offered · ${rows.size - skipped} ready · $skipped skipped · ${transfer.unsupported} unsupported",
        color = TextMuted, fontSize = 13.sp)
    if (transfer.unsupported > 0) Text(transfer.explanation, color = Warn, fontSize = 13.sp)
    if (rows.isEmpty()) {
        Text(if (transfer.offered == 0) "The source offered no entries of this type."
            else "Deadbolt couldn't import these entries. Nothing was saved.", color = TextPrimary)
        SecondaryButton("Back", Modifier.fillMaxWidth(), onClick = onCancel)
        return
    }
    editing?.let { index ->
        val entry = rows[index].entry
        fun choose(login: MobileItemSummary?) {
            rows[index] = Choice(entry, login, null)
            selected = selected + index
            editing = null
        }
        Text("${entry.service} · ${entry.account}", color = TextPrimary)
        SecondaryButton("Save as a separate code", Modifier.fillMaxWidth()) { choose(null) }
        DeadboltTextField(search, { search = it }, "Find a login without a code")
        val taken = rows.filterIndexed { i, _ -> i != index }.mapNotNullTo(hashSetOf()) { it.login?.id }
        val results = review.logins.filter {
            it.id !in taken && (it.label.contains(search, true) || it.detail.orEmpty().contains(search, true))
        }.sortedByDescending { it.detail.equals(entry.account, true) }
        LazyColumn(Modifier.heightIn(max = 280.dp)) {
            items(results, key = { it.id }) { login -> LoginChoice(login) { choose(login) } }
        }
        SecondaryButton("Back", Modifier.fillMaxWidth()) { editing = null }
        return
    }
    LazyColumn(Modifier.heightIn(max = 390.dp)) {
        itemsIndexed(rows) { i, row ->
            val checked = i in selected
            Row(Modifier.fillMaxWidth().toggleable(checked, enabled = row.skip == null) {
                selected = if (it) selected + i else selected - i
            }, verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked, onCheckedChange = null, enabled = row.skip == null)
                Column(Modifier.weight(1f)) {
                    Text(row.entry.service, color = TextPrimary, fontSize = 15.sp)
                    if (row.entry.account.isNotBlank()) Text(row.entry.account, color = TextMuted, fontSize = 13.sp)
                    Text(row.skip ?: when {
                        row.login != null -> "Add to ${row.login.label} · ${row.login.detail.orEmpty()}"
                        row.entry is Incoming.Passkey -> if (row.entry.prf == null) "New passkey" else "New passkey with encryption"
                        else -> "New code-only login"
                    }, color = if (row.skip != null) Warn else TextMuted, fontSize = 13.sp)
                }
                if (row.canChoose) {
                    TextButton(onClick = { search = ""; editing = i }) { Text("Choose") }
                }
            }
        }
    }
    PrimaryButton("Import ${selected.size} into ${review.name}", enabled = selected.isNotEmpty()) {
        confirm(rows.filterIndexed { i, row -> i in selected && row.skip == null })
    }
    SecondaryButton("Cancel", Modifier.fillMaxWidth(), onClick = onCancel)
}
