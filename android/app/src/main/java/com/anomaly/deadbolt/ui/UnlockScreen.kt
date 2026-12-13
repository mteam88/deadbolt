package com.anomaly.deadbolt.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.state.Phase
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary

internal val VaultUiState.canUnlockWithBiometrics: Boolean
    get() = phase == Phase.Locked && biometricEnrolled &&
        biometricAvailability == BiometricKeyStore.Availability.Ready

@Composable
fun UnlockScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    var useBackup by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .imePadding()
            .padding(horizontal = 24.dp, vertical = 32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        DeadboltMark(size = 64.dp)
        Spacer(Modifier.height(18.dp))
        Text("Vault locked", color = TextPrimary, fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(6.dp))
        Text(
            state.deviceName.ifBlank { "Unlock this device to continue" },
            color = TextMuted,
            fontSize = 13.sp,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(28.dp))

        if (state.canUnlockWithBiometrics && !useBackup) {
            PrimaryButton(
                text = "Unlock with biometrics",
                enabled = !state.busy,
                loading = state.busy,
                onClick = { controller.unlockBiometric(activity) },
            )
            Spacer(Modifier.height(10.dp))
            SecondaryButton(
                text = "Use backup passphrase",
                icon = Icons.Rounded.Lock,
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
                onClick = { useBackup = true },
            )
            return@Column
        }

        // Do not retain typed text when switching back to the biometric prompt.
        var passphrase by remember { mutableStateOf("") }
        DeadboltTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = "Passphrase",
            isPassword = true,
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(14.dp))
        PrimaryButton(
            text = "Unlock",
            enabled = passphrase.isNotBlank() && !state.busy,
            loading = state.busy,
            onClick = { controller.unlock(passphrase) },
        )

        if (state.canUnlockWithBiometrics) {
            Spacer(Modifier.height(10.dp))
            SecondaryButton(
                text = "Unlock with biometrics",
                icon = Icons.Rounded.Fingerprint,
                enabled = !state.busy,
                color = Accent,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    useBackup = false
                    controller.unlockBiometric(activity)
                },
            )
        }
    }
}
