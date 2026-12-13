package com.anomaly.deadbolt.ui

import com.anomaly.deadbolt.crypto.BiometricKeyStore.Availability
import com.anomaly.deadbolt.state.Phase
import com.anomaly.deadbolt.state.VaultUiState
import org.junit.Assert.*
import org.junit.Test

class UnlockTest {
    private val enrolled = VaultUiState(
        phase = Phase.Locked, biometricEnrolled = true, biometricAvailability = Availability.Ready,
    )

    @Test fun biometricFirstOnlyForALockedEnrolledVault() {
        assertTrue(enrolled.canUnlockWithBiometrics)
        for (phase in listOf(Phase.Starting, Phase.Onboarding, Phase.Unlocked)) {
            assertFalse(enrolled.copy(phase = phase).canUnlockWithBiometrics)
        }
    }

    @Test fun showBackupImmediatelyWhenBiometricsCannotWork() {
        assertFalse(enrolled.copy(biometricEnrolled = false).canUnlockWithBiometrics)
        for (unavailable in listOf(Availability.NoHardware, Availability.NoneEnrolled)) {
            assertFalse(enrolled.copy(biometricAvailability = unavailable).canUnlockWithBiometrics)
        }
    }
}
