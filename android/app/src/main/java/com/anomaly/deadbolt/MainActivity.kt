package com.anomaly.deadbolt

import android.app.KeyguardManager
import android.content.Intent
import android.os.Bundle
import android.view.Display
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.withResumed
import com.anomaly.deadbolt.state.Phase
import com.anomaly.deadbolt.ui.DeadboltRoot
import com.anomaly.deadbolt.ui.canUnlockWithBiometrics
import com.anomaly.deadbolt.ui.theme.DeadboltTheme
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class MainActivity : FragmentActivity() {

    private val controller
        get() = (application as DeadboltApplication).controller

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Passwords, Add device codes and the recovery kit stay out of
        // screenshots and the Recents thumbnail.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        // An otpauth: or dbjoin1: link that launched the app; once, not again on recreation.
        if (savedInstanceState == null) intent?.let { launch ->
            if (launch.action == Intent.ACTION_MAIN && launch.hasCategory(Intent.CATEGORY_LAUNCHER) &&
                launch.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY == 0) {
                promptOnLaunch()
            }
            consumeLink(launch)
        }
        setContent {
            DeadboltTheme {
                DeadboltRoot(controller = controller, activity = this)
            }
        }
    }

    // A single prompt per fresh launcher entry. Never re-prompt after Cancel,
    // Lock now, rotation, an incoming link, or a provider request.
    private fun promptOnLaunch() = lifecycleScope.launch {
        val initial = controller.state.first { it.phase != Phase.Starting }
        if (!initial.canUnlockWithBiometrics || initial.busy) return@launch
        lifecycle.withResumed {
            val current = controller.state.value
            if (current.canUnlockWithBiometrics && !current.busy &&
                window.decorView.display?.displayId == Display.DEFAULT_DISPLAY &&
                getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false) {
                controller.unlockBiometric(this@MainActivity)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        consumeLink(intent)
        setIntent(intent)
    }

    /**
     * Hands a link to the controller once, then drops it from the intent so
     * the otpauth: secret isn't kept in Recents or handled again on a relaunch
     * from there.
     */
    private fun consumeLink(intent: Intent) {
        if ((intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) == 0) {
            intent.dataString?.let { controller.handleIncomingUri(it) }
        }
        intent.data = null
    }

    override fun onResume() {
        super.onResume()
        controller.refreshItems()
    }

    // Revealed secrets hide as soon as the app leaves the foreground or shows in the app switcher.
    override fun onPause() {
        super.onPause()
        controller.onAppBackgrounded()
    }

    override fun onStop() {
        super.onStop()
        controller.onAppBackgrounded()
    }
}