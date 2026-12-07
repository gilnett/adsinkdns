package com.adsinkdns.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PhysicalNetworkTrackerTest {

    private val wifiNet = 101L
    private val cellNet = 102L

    @Test
    fun airplane_mode_loss_and_wifi_recovery_transitions() {
        val tracker = VpnNotificationPolicy.PhysicalNetworkTracker()
        val seed = tracker.seedInitialNetworks(listOf(wifiNet))
        assertTrue(seed.isAvailable)
        assertFalse(seed.becameLost)

        val lost = tracker.onNetworkLost(wifiNet, hasOtherPhysicalInternet = false)
        assertFalse(lost.isAvailable)
        assertTrue(lost.becameLost)
        assertFalse(lost.becameAvailable)

        val recovered = tracker.onNetworkAvailable(cellNet)
        assertTrue(recovered.isAvailable)
        assertTrue(recovered.becameAvailable)
        assertFalse(recovered.becameLost)
    }

    @Test
    fun wifi_to_cellular_handover_does_not_trigger_false_positive_network_lost() {
        val tracker = VpnNotificationPolicy.PhysicalNetworkTracker()
        tracker.seedInitialNetworks(listOf(wifiNet))

        // Make-before-break: cellular comes up before Wi-Fi drops
        val cellUp = tracker.onNetworkAvailable(cellNet)
        assertTrue(cellUp.isAvailable)
        assertFalse(cellUp.becameAvailable)

        val wifiDown = tracker.onNetworkLost(wifiNet, hasOtherPhysicalInternet = true)
        assertTrue(wifiDown.isAvailable)
        assertFalse(wifiDown.becameLost)

        // Break-before-make where ConnectivityManager.allNetworks still reports another physical network
        val cellDownWithBackup = tracker.onNetworkLost(cellNet, hasOtherPhysicalInternet = true)
        assertTrue(cellDownWithBackup.isAvailable)
        assertFalse(cellDownWithBackup.becameLost)
    }

    @Test
    fun already_offline_seed_and_capabilities_downgrade_are_detected() {
        val tracker = VpnNotificationPolicy.PhysicalNetworkTracker()
        val offlineSeed = tracker.seedInitialNetworks(emptyList())
        assertFalse(offlineSeed.isAvailable)
        assertTrue(offlineSeed.becameLost)

        val backOnline = tracker.onCapabilitiesChanged(
            handle = wifiNet,
            hasInternetNotVpn = true,
            hasOtherPhysicalInternet = false,
        )
        assertTrue(backOnline.isAvailable)
        assertTrue(backOnline.becameAvailable)

        val downgraded = tracker.onCapabilitiesChanged(
            handle = wifiNet,
            hasInternetNotVpn = false,
            hasOtherPhysicalInternet = false,
        )
        assertFalse(downgraded.isAvailable)
        assertTrue(downgraded.becameLost)
        assertEquals(false, tracker.isAvailable)
    }
}
