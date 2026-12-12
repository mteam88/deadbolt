package com.anomaly.deadbolt.passkeys

import com.anomaly.deadbolt.autofill.VaultBundleInput
import uniffi.deadbolt_mobile.MobileSession
import uniffi.deadbolt_viewer.ViewerHandle

/** A biometric unlock of the member slot can open a fresh viewer without a second prompt. */
internal fun MobileSession.registrationViewers(viewers: MutableList<ViewerHandle>): List<Choice> {
    val now = System.currentTimeMillis().toULong() / 1000u
    return listVaults().filter { it.isMember }.mapNotNull { vault ->
        val pack = runCatching { repackForAutofill(vault.id, now) }.getOrNull() ?: return@mapNotNull null
        try {
            val viewer = ViewerHandle.open(pack.vaultDir, pack.bundle, now)
            viewers += viewer
            Choice("Save in ${vault.name}", vault.id, viewer, null)
        } finally {
            pack.bundle.fill(0)
        }
    }
}

/** Drain the sealed registration and check the exact credential before returning success.
 * The shared wrapping key rotates on save, so reseal the full set, not just the selected vault. */
internal fun MobileSession.publishRegistration(
    vaultId: String, rp: String, credentialId: String, seal: (List<VaultBundleInput>) -> Boolean,
): Boolean {
    val now = System.currentTimeMillis().toULong() / 1000u
    val inputs = mutableListOf<VaultBundleInput>()
    var found = false
    try {
        for (vault in listVaults().filter { it.isMember }) {
            val pack = repackForAutofill(vault.id, now)
            inputs += VaultBundleInput(vault.id, vault.name, pack.vaultDir, pack.expiresUnix.toLong(), pack.bundle)
            if (vault.id == vaultId) {
                found = ViewerHandle.open(pack.vaultDir, pack.bundle, now).use { viewer ->
                    viewer.lookupRp(rp).any { it.passkeyCredentialId?.b64() == credentialId }
                }
            }
        }
        return found && seal(inputs)
    } finally {
        inputs.forEach { it.bundle.fill(0) }
    }
}
