package com.adsinkdns.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class V031Wave1SecurityTddTest {
    private fun resolveAndroidSource(relativePath: String): String {
        val candidates = listOf(
            File("src/main/$relativePath"),
            File("app/src/main/$relativePath"),
            File("app/android/app/src/main/$relativePath"),
        )
        val found = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate $relativePath from ${File(".").absolutePath}")
        return found.readText()
    }

    @Test
    fun rc01_vpn_service_does_not_fail_open_to_plaintext_1111_fallback() {
        val vpnSrc = resolveAndroidSource("kotlin/com/adsinkdns/app/AdSinkDnsVpnService.kt")
        assertFalse(
            "AdSinkDnsVpnService must not pass hardcoded 1.1.1.1 external DNS fallback (fail-open leak)",
            vpnSrc.contains("fallbackHost = \"1.1.1.1\""),
        )
    }

    @Test
    fun rc06_vpn_notification_hides_stop_when_locked_or_managed_and_uses_visibility_private() {
        val vpnSrc = resolveAndroidSource("kotlin/com/adsinkdns/app/AdSinkDnsVpnService.kt")
        assertTrue(
            "Ongoing VPN notification must set VISIBILITY_PRIVATE so lock screen cannot kill shield",
            vpnSrc.contains("VISIBILITY_PRIVATE") || vpnSrc.contains("VISIBILITY_SECRET"),
        )
        assertTrue(
            "AdSinkDnsVpnService must check Admin Lock / managed User policy before allowing ACTION_STOP",
            vpnSrc.contains("isStopActionAllowed") || vpnSrc.contains("allowStopAction"),
        )
    }
}
