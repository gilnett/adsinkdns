package com.adsinkdns.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class V031Wave2SecurityTddTest {
    @Test
    fun rc24_bootAutoStartHelperRejectsQuickbootPoweron() {
        val state = BootAutoStartHelper.BootState(
            launchAtStartup = true,
            desiredShieldActive = true,
        )
        assertFalse(
            "QUICKBOOT_POWERON must not trigger VPN auto-start",
            BootAutoStartHelper.shouldAutoStartVpn(
                action = "android.intent.action.QUICKBOOT_POWERON",
                state = state,
                hasVpnConsent = true,
            ),
        )
        assertTrue(
            "BOOT_COMPLETED must still trigger VPN auto-start when launchAtStartup is enabled",
            BootAutoStartHelper.shouldAutoStartVpn(
                action = BootAutoStartHelper.ACTION_BOOT_COMPLETED,
                state = state,
                hasVpnConsent = true,
            ),
        )
    }
}
