package com.anomaly.deadbolt.passkeys

import android.content.pm.PackageManager
import androidx.credentials.provider.CallingAppInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import com.anomaly.deadbolt.R
import com.anomaly.deadbolt.state.JoinCode
import com.anomaly.deadbolt.state.OtpLinkHelper
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.deadbolt_mobile.mobileParseOtpUri

@RunWith(AndroidJUnit4::class)
class QrCompatibilityTest {
    private fun roundTrip(text: String): String {
        val image = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 512, 512)
        val pixels = IntArray(image.width * image.height) {
            if (image[it % image.width, it / image.width]) 0xff000000.toInt() else -1
        }
        val source = RGBLuminanceSource(image.width, image.height, pixels)
        return QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source))).text
    }

    @Test fun pairingAndOtpCodesHaveDistinctDestinations() {
        val words = "violin-garden-tiger-lamp"
        val invite = "dbjoin1:fixture_12-34"
        val otp = "otpauth://totp/Example:sample?secret=JBSWY3DPEHPK3PXP&issuer=Example"
        assertEquals(JoinCode.Words(words), JoinCode.parse(roundTrip(words)))
        assertEquals(JoinCode.Invite(invite), JoinCode.parse(roundTrip(invite)))
        val scanned = roundTrip(otp)
        assertNull(JoinCode.parse(scanned))
        assertTrue(OtpLinkHelper.looksLikeOtpUri(scanned))
        assertEquals("Example", mobileParseOtpUri(scanned).issuer)
        // Cross-device WebAuthn codes belong to the OS camera, not either in-app scanner.
        val hybrid = roundTrip("FIDO:/1234567890")
        assertNull(JoinCode.parse(hybrid))
        assertFalse(OtpLinkHelper.looksLikeOtpUri(hybrid))
    }

    /** Check the installed broker's signing identity, not a real cross-device transport. */
    @Test @SdkSuppress(minSdkVersion = 34)
    fun installedPlayServicesMatchesThePrivilegedCallerList() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val name = "com.google.android.gms"
        val info = try {
            context.packageManager.getPackageInfo(name, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
        } catch (_: PackageManager.NameNotFoundException) { null }
        assumeNotNull(info)
        val list = context.resources.openRawResource(R.raw.passkey_browsers).bufferedReader().use { it.readText() }
        val origin = "https://example.org"
        val caller = CallingAppInfo(name, info!!, origin)
        val fingerprint = info.signingCertificateHistory.first().toByteArray().sha256().joinToString(":") { "%02X".format(it) }
        // The Google APIs system image uses the public Android test certificate. Never grant it web origins.
        if (fingerprint == "19:75:B2:F1:71:77:BC:89:A5:DF:F3:1F:9E:64:A6:CA:E2:81:A5:3D:C1:D1:D5:9B:1D:14:7F:E1:C8:2A:FA:00") {
            assertThrows(IllegalStateException::class.java) { caller.getOrigin(list) }
        } else {
            assertEquals(origin, caller.getOrigin(list))
        }
    }
}
