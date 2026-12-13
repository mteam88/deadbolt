package com.anomaly.deadbolt.transfer

import com.anomaly.deadbolt.passkeys.b64
import com.anomaly.deadbolt.state.ImportPhase
import com.anomaly.deadbolt.state.ImportProgressUi
import com.anomaly.deadbolt.state.ImportResultUi
import com.anomaly.deadbolt.state.ImportUiState
import com.anomaly.deadbolt.state.VaultController
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobileAutofillIdentity
import uniffi.deadbolt_mobile.MobileFieldInput
import uniffi.deadbolt_mobile.MobileItemSummary
import uniffi.deadbolt_mobile.MobileSession

internal class Choice(val entry: Incoming, val login: MobileItemSummary?, val skip: String?, val canChoose: Boolean = entry is Incoming.Code && skip == null)

/** No substring or email-only associations. A loose match can put a code
 * on the wrong website. Unclear matches become separate, URL-free items. */
internal fun choices(
    entries: List<Incoming>,
    logins: List<MobileItemSummary>,
    identities: List<MobileAutofillIdentity>,
): List<Choice> {
    val keys = identities.mapNotNullTo(hashSetOf()) { id ->
        id.credentialId?.let { id.rpId?.lowercase() to it.b64() }
    }
    val codes = mutableSetOf<String>()
    val targets = mutableSetOf<String>()
    val accounts = logins.filter { it.kind == "login" && it.deletedAt == null }.groupBy {
        it.label.trim().lowercase() to it.detail.orEmpty().trim().lowercase()
    }
    return entries.map { entry ->
        when (entry) {
            is Incoming.Passkey -> {
                val fresh = keys.add(entry.service to entry.value.credentialId.b64())
                Choice(entry, null, if (fresh) null else "Already present")
            }
            is Incoming.Code -> {
                val matches = accounts[entry.service.lowercase() to entry.account.lowercase()].orEmpty()
                val exact = matches.singleOrNull()?.takeIf { entry.account.isNotBlank() }
                when {
                    !codes.add(entry.uri) -> Choice(entry, null, "Repeated in transfer")
                    matches.any { it.hasTotp } -> Choice(entry, null, "Existing code kept", canChoose = true)
                    exact != null && targets.add(exact.id) -> Choice(entry, exact, null)
                    else -> Choice(entry, null, null)
                }
            }
        }
    }
}

internal class Review(
    val transfer: Transfer,
    val vault: String,
    val name: String,
    val rows: List<Choice>,
    val logins: List<MobileItemSummary>,
) {
    companion object {
        fun load(session: MobileSession, vault: String, name: String, transfer: Transfer): Review {
            val logins = session.listItems(vault, emptyList(), "login", emptyList(), false, false)
            val identities = session.listAutofillIdentities().filter { it.vaultId == vault }
            return Review(transfer, vault, name, choices(transfer.entries, logins, identities), logins.filterNot { it.hasTotp })
        }
    }
}

/** A direct transfer never goes through the file importer's relaxed-field retry. */
internal fun Choice.write(s: MobileSession, vault: String) {
    check(skip == null)
    when (val item = entry) {
        is Incoming.Passkey -> with(item.value) {
            val prf = item.prf
            if (prf == null) s.importPasskey(vault, rpId, userName, userHandle, credentialId, privateKeyPkcs8, displayName, title)
            else s.importPasskeyWithPrf(vault, item.value, prf.withUv, prf.withoutUv)
        }
        is Incoming.Code -> if (login != null) {
            check(s.addMissingOtp(vault, login.id, login.label, login.detail, item.uri))
        } else {
            val fields = buildList {
                if (item.account.isNotBlank()) add(MobileFieldInput("username", item.account))
                add(MobileFieldInput("otp", item.uri, "otp"))
            }
            s.createItem(vault, "login", item.service, fields, false, emptyList())
        }
    }
}

/** Take ownership only after Import. A closed review or a changed session
 * cannot start a write. Only aggregate progress goes to UI state. */
internal fun VaultController.commitReview(review: Review, rows: List<Choice>) {
    val s = session ?: return
    if (rows.isEmpty() || current.busy || current.selectedVaultId != review.vault ||
        current.importState.phase != ImportPhase.Idle) return
    launchAction {
        var saved = 0
        var failed = 0
        try {
            update { it.copy(importState = ImportUiState(ImportPhase.Running, progress = ImportProgressUi(0, rows.size))) }
            for ((i, row) in rows.withIndex()) {
                if (session !== s) return@launchAction
                try {
                    withContext(Dispatchers.IO) { row.write(s, review.vault) }
                    saved++
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { failed++ }
                if (session !== s) return@launchAction
                update { it.copy(importState = it.importState.copy(progress = ImportProgressUi(i + 1, rows.size))) }
            }
        } finally { review.transfer.discard() }
        if (session !== s) return@launchAction
        val note = buildList {
            if (review.transfer.unsupported > 0) add("Not imported:\n${review.transfer.explanation}")
            if (failed > 0) add("Some selected entries couldn't be saved. Keep the originals.")
        }.joinToString("\n").ifEmpty { null }
        val result = ImportResultUi(review.transfer.source, review.name, saved, 0, failed, note)
        update { it.copy(importState = ImportUiState(ImportPhase.Done, result = result)) }
        if (saved > 0) {
            itemsOps.refreshNow()
            if (session === s) repackAutofillVaults()
            if (session === s) backgroundPush()
        }
    }
}
