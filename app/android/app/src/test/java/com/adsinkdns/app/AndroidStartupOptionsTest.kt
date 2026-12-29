package com.adsinkdns.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AndroidStartupOptionsTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun bootStatePersistsAllAndroidStartupOptionsAtomically() {
        val dir = tempFolder.newFolder("adsinkdns_boot")
        val saved = BootAutoStartHelper.BootState(
            launchAtStartup = true,
            desiredShieldActive = true,
            notificationsEnabled = false,
            dnsPort = 15353,
            alwaysOnVpnEnabled = true,
            lastHandledExitTimestamp = 1700000123L,
        )

        BootAutoStartHelper.writeState(dir, saved)
        val loaded = BootAutoStartHelper.readState(dir)

        assertEquals(saved, loaded)
    }

    @Test
    fun shouldAutoStartVpnHonorsEveryBootActionAndConsentFlag() {
        val activeBoot = BootAutoStartHelper.BootState(
            launchAtStartup = true,
            desiredShieldActive = true,
        )
        val manualOnly = BootAutoStartHelper.BootState(
            launchAtStartup = false,
            desiredShieldActive = true,
        )
        val shieldOff = BootAutoStartHelper.BootState(
            launchAtStartup = true,
            desiredShieldActive = false,
        )

        for (bootAction in listOf(
            BootAutoStartHelper.ACTION_BOOT_COMPLETED,
            BootAutoStartHelper.ACTION_LOCKED_BOOT_COMPLETED,
        )) {
            assertTrue(BootAutoStartHelper.shouldAutoStartVpn(bootAction, activeBoot, hasVpnConsent = true))
            assertFalse(BootAutoStartHelper.shouldAutoStartVpn(bootAction, activeBoot, hasVpnConsent = false))
            assertFalse(BootAutoStartHelper.shouldAutoStartVpn(bootAction, manualOnly, hasVpnConsent = true))
            assertFalse(BootAutoStartHelper.shouldAutoStartVpn(bootAction, shieldOff, hasVpnConsent = true))
        }
        assertFalse(
            BootAutoStartHelper.shouldAutoStartVpn(
                BootAutoStartHelper.ACTION_QUICKBOOT_POWERON,
                activeBoot,
                hasVpnConsent = true,
            ),
        )

        // App update (MY_PACKAGE_REPLACED) resumes shield whenever desiredShieldActive && consent
        assertTrue(
            BootAutoStartHelper.shouldAutoStartVpn(
                BootAutoStartHelper.ACTION_MY_PACKAGE_REPLACED,
                manualOnly,
                hasVpnConsent = true,
            ),
        )
        assertFalse(
            BootAutoStartHelper.shouldAutoStartVpn(
                BootAutoStartHelper.ACTION_MY_PACKAGE_REPLACED,
                shieldOff,
                hasVpnConsent = true,
            ),
        )
    }
}
