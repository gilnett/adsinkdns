package com.adsinkdns.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class BootAutoStartHelperTest {

    @Test
    fun boot_completed_with_startup_and_shield_enabled_starts_vpn() {
        val state = BootAutoStartHelper.BootState(
            launchAtStartup = true,
            desiredShieldActive = true,
            notificationsEnabled = true,
            dnsPort = 15353,
        )
        assertTrue(
            BootAutoStartHelper.shouldAutoStartVpn(
                action = BootAutoStartHelper.ACTION_BOOT_COMPLETED,
                state = state,
                hasVpnConsent = true,
            ),
        )
    }

    @Test
    fun boot_completed_with_startup_disabled_does_not_start_vpn() {
        val state = BootAutoStartHelper.BootState(
            launchAtStartup = false,
            desiredShieldActive = true,
        )
        assertFalse(
            BootAutoStartHelper.shouldAutoStartVpn(
                action = BootAutoStartHelper.ACTION_BOOT_COMPLETED,
                state = state,
                hasVpnConsent = true,
            ),
        )
    }

    @Test
    fun boot_completed_with_shield_disabled_does_not_start_vpn() {
        val state = BootAutoStartHelper.BootState(
            launchAtStartup = true,
            desiredShieldActive = false,
        )
        assertFalse(
            BootAutoStartHelper.shouldAutoStartVpn(
                action = BootAutoStartHelper.ACTION_BOOT_COMPLETED,
                state = state,
                hasVpnConsent = true,
            ),
        )
    }

    @Test
    fun package_replaced_resumes_when_shield_active_even_if_boot_disabled() {
        val state = BootAutoStartHelper.BootState(
            launchAtStartup = false,
            desiredShieldActive = true,
        )
        assertTrue(
            BootAutoStartHelper.shouldAutoStartVpn(
                action = BootAutoStartHelper.ACTION_MY_PACKAGE_REPLACED,
                state = state,
                hasVpnConsent = true,
            ),
        )
        assertFalse(
            BootAutoStartHelper.shouldAutoStartVpn(
                action = BootAutoStartHelper.ACTION_MY_PACKAGE_REPLACED,
                state = state,
                hasVpnConsent = false,
            ),
        )
    }

    @Test
    fun boot_state_properties_roundtrip_and_stop_clears_desired_state() {
        val tmpDir = Files.createTempDirectory("adsinkdns_boot_test").toFile()
        try {
            BootAutoStartHelper.updateState(tmpDir) {
                it.copy(
                    launchAtStartup = true,
                    desiredShieldActive = true,
                    notificationsEnabled = false,
                    dnsPort = 15353,
                )
            }
            val loaded = BootAutoStartHelper.readState(tmpDir)
            assertTrue(loaded.launchAtStartup)
            assertTrue(loaded.desiredShieldActive)
            assertFalse(loaded.notificationsEnabled)
            assertEquals(15353, loaded.dnsPort)

            // Simulate user tapping Stop in notification
            BootAutoStartHelper.updateState(tmpDir) {
                it.copy(desiredShieldActive = false, lastHandledExitTimestamp = 1796425000000L)
            }
            val afterStop = BootAutoStartHelper.readState(tmpDir)
            assertTrue(afterStop.launchAtStartup)
            assertFalse(afterStop.desiredShieldActive)
            assertFalse(afterStop.notificationsEnabled)
            assertEquals(1796425000000L, afterStop.lastHandledExitTimestamp)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun unknown_action_and_missing_consent_never_start_vpn() {
        val state = BootAutoStartHelper.BootState(
            launchAtStartup = true,
            desiredShieldActive = true,
            notificationsEnabled = true,
            dnsPort = 15353,
        )
        assertFalse(
            BootAutoStartHelper.shouldAutoStartVpn(
                action = "android.intent.action.AIRPLANE_MODE",
                state = state,
                hasVpnConsent = true,
            ),
        )
        assertFalse(
            BootAutoStartHelper.shouldAutoStartVpn(
                action = BootAutoStartHelper.ACTION_BOOT_COMPLETED,
                state = state,
                hasVpnConsent = false,
            ),
        )
    }

    @Test
    fun read_state_on_empty_dir_returns_safe_defaults() {
        val tmpDir = Files.createTempDirectory("adsinkdns_boot_empty").toFile()
        try {
            val state = BootAutoStartHelper.readState(tmpDir)
            assertFalse(state.launchAtStartup)
            assertFalse(state.desiredShieldActive)
            assertEquals(15353, state.dnsPort)
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
