package com.adsinkdns.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnNotificationPolicyTest {

    // Group A: Ongoing Notification (41001) States & Labels

    @Test
    fun ongoing_active_when_tunnel_and_rust_running_and_not_in_cooldown() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = true,
            rustEngineRunning = true,
            primaryInCooldown = false,
            notificationsEnabled = true,
            blockedCount = 12,
            totalCount = 48,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.ACTIVE, spec.status)
        assertEquals("Active", spec.statusLabel)
        assertEquals("Blocked: 12 · Queries: 48", spec.contentText)
        assertEquals(VpnNotificationPolicy.ALERT_NOTIFICATION_ID, spec.cancelAlertId)
    }

    @Test
    fun ongoing_fallback_when_rust_engine_not_running() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = true,
            rustEngineRunning = false,
            primaryInCooldown = false,
            notificationsEnabled = true,
            blockedCount = 0,
            totalCount = 5,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.FALLBACK, spec.status)
        assertEquals("Fallback", spec.statusLabel)
        assertNotEquals("Active", spec.statusLabel)
        assertTrue(spec.contentText.contains("fallback", ignoreCase = true))
    }

    @Test
    fun ongoing_fallback_when_primary_in_cooldown() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = true,
            rustEngineRunning = true,
            primaryInCooldown = true,
            notificationsEnabled = true,
            blockedCount = 3,
            totalCount = 10,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.FALLBACK, spec.status)
        assertEquals("Fallback", spec.statusLabel)
        assertNotEquals("Active", spec.statusLabel)
    }

    @Test
    fun ongoing_silent_when_notifications_disabled_and_tunnel_active() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = true,
            rustEngineRunning = true,
            primaryInCooldown = false,
            notificationsEnabled = false,
            blockedCount = 9,
            totalCount = 30,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.SILENT, spec.status)
        assertEquals("Silent", spec.statusLabel)
        assertEquals("VPN & DNS Blocker: Silent", spec.contentText)
    }

    @Test
    fun ongoing_stopped_when_tunnel_not_running() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = false,
            rustEngineRunning = false,
            primaryInCooldown = false,
            notificationsEnabled = true,
            blockedCount = 0,
            totalCount = 0,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.STOPPED, spec.status)
        assertEquals("Stopped", spec.statusLabel)
        assertNotEquals("Active", spec.statusLabel)
    }

    // Group B: Crash & System-Kill Classification

    @Test
    fun classify_exit_reason_maps_one_key_clean_and_swipe_up_clean() {
        assertEquals(
            VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN,
            VpnNotificationPolicy.classifyExitReason(
                VpnNotificationPolicy.EXIT_REASON_OTHER,
                "OneKeyClean",
            ),
        )
        assertEquals(
            VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN,
            VpnNotificationPolicy.classifyExitReason(
                VpnNotificationPolicy.EXIT_REASON_OTHER,
                "SwipeUpClean",
            ),
        )
    }

    @Test
    fun classify_exit_reason_maps_low_memory_crash_native_and_anr() {
        assertEquals(
            VpnNotificationPolicy.TerminationCause.LOW_MEMORY,
            VpnNotificationPolicy.classifyExitReason(VpnNotificationPolicy.EXIT_REASON_LOW_MEMORY, null),
        )
        assertEquals(
            VpnNotificationPolicy.TerminationCause.APP_CRASH,
            VpnNotificationPolicy.classifyExitReason(VpnNotificationPolicy.EXIT_REASON_CRASH, null),
        )
        assertEquals(
            VpnNotificationPolicy.TerminationCause.NATIVE_CRASH,
            VpnNotificationPolicy.classifyExitReason(VpnNotificationPolicy.EXIT_REASON_CRASH_NATIVE, null),
        )
        assertEquals(
            VpnNotificationPolicy.TerminationCause.ANR,
            VpnNotificationPolicy.classifyExitReason(VpnNotificationPolicy.EXIT_REASON_ANR, null),
        )
        assertEquals(
            VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL,
            VpnNotificationPolicy.classifyExitReason(999, "mystery"),
        )
    }

    // Group C: Security Alert (41002) Policy & Anti-Zombie Invariants

    @Test
    fun explicit_user_stop_never_posts_alert_and_cancels_both_notifications() {
        val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
            cause = VpnNotificationPolicy.TerminationCause.EXPLICIT_USER_STOP,
            desiredShieldActive = true,
        )
        assertFalse(decision.shouldNotify)
        assertTrue(decision.shouldCancelOngoingNotification)
        assertTrue(decision.shouldCancelAlertNotification)
        assertFalse(decision.showRestartAction)
    }

    @Test
    fun desired_shield_disabled_never_posts_alert_even_on_crash_or_one_key_clean() {
        val unexpectedCauses = listOf(
            VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN,
            VpnNotificationPolicy.TerminationCause.LOW_MEMORY,
            VpnNotificationPolicy.TerminationCause.APP_CRASH,
            VpnNotificationPolicy.TerminationCause.NATIVE_CRASH,
            VpnNotificationPolicy.TerminationCause.ANR,
            VpnNotificationPolicy.TerminationCause.VPN_REVOKED,
            VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL,
        )
        for (cause in unexpectedCauses) {
            val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
                cause = cause,
                desiredShieldActive = false,
            )
            assertFalse("Expected no alert for $cause when desiredShieldActive=false", decision.shouldNotify)
        }
    }

    @Test
    fun every_unexpected_termination_posts_alert_and_cancels_zombie_ongoing_41001() {
        val unexpectedCauses = listOf(
            VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN,
            VpnNotificationPolicy.TerminationCause.LOW_MEMORY,
            VpnNotificationPolicy.TerminationCause.APP_CRASH,
            VpnNotificationPolicy.TerminationCause.NATIVE_CRASH,
            VpnNotificationPolicy.TerminationCause.ANR,
            VpnNotificationPolicy.TerminationCause.VPN_REVOKED,
            VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL,
        )
        val seenMessages = mutableSetOf<String>()
        for (cause in unexpectedCauses) {
            val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
                cause = cause,
                desiredShieldActive = true,
            )
            assertTrue("Expected alert for $cause", decision.shouldNotify)
            assertTrue("Must cancel zombie 41001 for $cause", decision.shouldCancelOngoingNotification)
            assertFalse(decision.shouldCancelAlertNotification)
            assertTrue(decision.showRestartAction)
            assertTrue(decision.title.isNotBlank())
            assertTrue(decision.message.isNotBlank())
            assertTrue("Message must be ASCII/English only: ${decision.message}", decision.message.all { it.code < 128 })
            seenMessages.add(decision.message)
        }
        assertEquals(unexpectedCauses.size, seenMessages.size)
    }

    // Group D: Watchdog & Channel Invariants

    @Test
    fun watchdog_triggers_alert_and_cancels_zombie_when_desired_active_and_vpn_dead() {
        val decision = VpnNotificationPolicy.evaluateWatchdog(
            desiredShieldActive = true,
            vpnTransportActive = false,
        )
        assertTrue(decision.shouldTriggerAlert)
        assertTrue(decision.shouldCancelZombieOngoing)
        assertFalse(decision.shouldCancelWatchdog)
    }

    @Test
    fun watchdog_is_noop_when_vpn_is_healthy_and_cancels_self_when_desired_disabled() {
        val healthy = VpnNotificationPolicy.evaluateWatchdog(
            desiredShieldActive = true,
            vpnTransportActive = true,
        )
        assertFalse(healthy.shouldTriggerAlert)
        assertFalse(healthy.shouldCancelZombieOngoing)
        assertFalse(healthy.shouldCancelWatchdog)

        val disabled = VpnNotificationPolicy.evaluateWatchdog(
            desiredShieldActive = false,
            vpnTransportActive = false,
        )
        assertFalse(disabled.shouldTriggerAlert)
        assertFalse(disabled.shouldCancelZombieOngoing)
        assertTrue(disabled.shouldCancelWatchdog)
    }

    @Test
    fun notification_ids_and_channels_are_distinct_and_non_empty() {
        assertNotEquals(
            VpnNotificationPolicy.ONGOING_NOTIFICATION_ID,
            VpnNotificationPolicy.ALERT_NOTIFICATION_ID,
        )
        assertNotEquals(
            VpnNotificationPolicy.ONGOING_CHANNEL_ID,
            VpnNotificationPolicy.ALERT_CHANNEL_ID,
        )
        assertTrue(VpnNotificationPolicy.ONGOING_CHANNEL_ID.isNotBlank())
        assertTrue(VpnNotificationPolicy.ALERT_CHANNEL_ID.isNotBlank())
    }
}
