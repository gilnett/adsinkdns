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
        assertEquals("Blocked: 12 | Queries: 48", spec.contentText)
        assertTrue(spec.contentText.all { it.code < 128 })
        assertTrue(spec.shouldShowNotification)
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
        assertTrue(spec.shouldShowNotification)
        assertEquals(0, spec.cancelAlertId)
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
        assertTrue(spec.shouldShowNotification)
        assertEquals(0, spec.cancelAlertId)
    }

    @Test
    fun ongoing_offline_when_network_unavailable() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = true,
            rustEngineRunning = true,
            primaryInCooldown = false,
            notificationsEnabled = true,
            blockedCount = 7,
            totalCount = 20,
            networkAvailable = false,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.OFFLINE, spec.status)
        assertEquals("Offline", spec.statusLabel)
        assertNotEquals("Active", spec.statusLabel)
        assertTrue(spec.shouldShowNotification)
        assertEquals(0, spec.cancelAlertId)
    }

    @Test
    fun ongoing_hidden_when_notifications_disabled_and_keeps_alert_41002() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = true,
            rustEngineRunning = true,
            primaryInCooldown = false,
            notificationsEnabled = false,
            blockedCount = 9,
            totalCount = 30,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.SILENT, spec.status)
        assertFalse(spec.shouldShowNotification)
        assertEquals(0, spec.cancelAlertId)
    }

    @Test
    fun ongoing_stopped_when_tunnel_not_running() {
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = false,
            rustEngineRunning = false,
            primaryInCooldown = false,
            notificationsEnabled = true,
        )
        assertEquals(VpnNotificationPolicy.VpnRuntimeStatus.STOPPED, spec.status)
        assertEquals("Stopped", spec.statusLabel)
        assertNotEquals("Active", spec.statusLabel)
        assertFalse(spec.shouldShowNotification)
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
    fun every_unexpected_termination_posts_alert_and_handles_ongoing_41001() {
        val tunnelDeadCauses = listOf(
            VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN,
            VpnNotificationPolicy.TerminationCause.LOW_MEMORY,
            VpnNotificationPolicy.TerminationCause.APP_CRASH,
            VpnNotificationPolicy.TerminationCause.NATIVE_CRASH,
            VpnNotificationPolicy.TerminationCause.ANR,
            VpnNotificationPolicy.TerminationCause.VPN_REVOKED,
            VpnNotificationPolicy.TerminationCause.TUNNEL_ERROR,
            VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL,
        )
        val liveDegradedCauses = listOf(
            VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED,
        )
        val allCauses = tunnelDeadCauses + liveDegradedCauses
        val seenMessages = mutableSetOf<String>()
        for (cause in allCauses) {
            val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
                cause = cause,
                desiredShieldActive = true,
            )
            assertTrue("Expected alert for $cause", decision.shouldNotify)
            if (cause in tunnelDeadCauses) {
                assertTrue("Must cancel zombie 41001 for $cause", decision.shouldCancelOngoingNotification)
            } else {
                assertFalse("Live degraded $cause keeps updated 41001", decision.shouldCancelOngoingNotification)
            }
            assertFalse(decision.shouldCancelAlertNotification)
            assertEquals(cause != VpnNotificationPolicy.TerminationCause.NETWORK_LOST, decision.showRestartAction)
            assertTrue(decision.title.isNotBlank())
            assertTrue(decision.message.isNotBlank())
            assertTrue("Message must be ASCII/English only: ${decision.message}", decision.message.all { it.code < 128 })
            seenMessages.add(decision.message)
        }
        assertEquals(allCauses.size, seenMessages.size)
    }

    // Group D: Event-Driven Reconciliation & Channel Invariants

    @Test
    fun reconciliation_cancels_zombie_and_triggers_alert_when_desired_active_and_vpn_dead() {
        val decision = VpnNotificationPolicy.evaluateReconciliation(
            desiredShieldActive = true,
            vpnTransportActive = false,
        )
        assertTrue(decision.shouldCancelZombieOngoing)
        assertTrue(decision.shouldTriggerAlert)
    }

    @Test
    fun reconciliation_cancels_zombie_without_alert_when_desired_disabled_and_vpn_dead() {
        val decision = VpnNotificationPolicy.evaluateReconciliation(
            desiredShieldActive = false,
            vpnTransportActive = false,
        )
        assertTrue(decision.shouldCancelZombieOngoing)
        assertFalse(decision.shouldTriggerAlert)
    }

    @Test
    fun reconciliation_is_noop_when_vpn_transport_is_active_or_start_in_flight() {
        val healthy = VpnNotificationPolicy.evaluateReconciliation(
            desiredShieldActive = true,
            vpnTransportActive = true,
        )
        assertFalse(healthy.shouldCancelZombieOngoing)
        assertFalse(healthy.shouldTriggerAlert)

        val starting = VpnNotificationPolicy.evaluateReconciliation(
            desiredShieldActive = true,
            vpnTransportActive = false,
            vpnStartInFlight = true,
        )
        assertFalse(starting.shouldCancelZombieOngoing)
        assertFalse(starting.shouldTriggerAlert)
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

    // Group E: Manual Phone Scenarios 1-7 End-to-End Policy & Lifecycle Contracts

    @Test
    fun scenario1_dns_traffic_counter_tracker_and_metric_view_data() {
        val tracker = VpnNotificationPolicy.DnsTrafficCounterTracker(throttleMs = 1500L)
        // Allowed upstream response (rcode=0, ancount=1, IP 93.184.216.34)
        val allowed = ByteArray(16).apply {
            this[3] = 0x80.toByte()
            this[7] = 0x01
            this[12] = 93
            this[13] = 184.toByte()
            this[14] = 216.toByte()
            this[15] = 34
        }
        // Sinkholed 0.0.0.0 response
        val sinkholedZero = ByteArray(16).apply {
            this[3] = 0x80.toByte()
            this[7] = 0x01
        }
        // Sinkholed NXDOMAIN (rcode=3)
        val sinkholedNx = ByteArray(12).apply {
            this[3] = 0x83.toByte()
        }

        assertTrue(tracker.recordResponse(allowed, nowMs = 1000L))
        assertEquals(1L, tracker.totalQueries)
        assertEquals(0L, tracker.blockedQueries)

        assertFalse(tracker.recordResponse(sinkholedZero, nowMs = 1500L))
        assertEquals(2L, tracker.totalQueries)
        assertEquals(1L, tracker.blockedQueries)

        assertTrue(tracker.recordResponse(sinkholedNx, nowMs = 2600L))
        assertEquals(3L, tracker.totalQueries)
        assertEquals(2L, tracker.blockedQueries)

        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = true,
            rustEngineRunning = true,
            primaryInCooldown = false,
            notificationsEnabled = true,
            blockedCount = tracker.blockedQueries,
            totalCount = tracker.totalQueries,
        )
        val viewData = VpnNotificationPolicy.buildOngoingMetricViewData(
            spec = spec,
            blockedCount = tracker.blockedQueries,
            totalCount = tracker.totalQueries,
        )
        assertEquals("2", viewData.blockedText)
        assertEquals("3", viewData.queriesText)
        assertEquals("Active", viewData.statusText)
        assertEquals("Blocked: 2 | Queries: 3", viewData.contentText)
        assertEquals("AdSinkDNS", viewData.title)
        assertEquals("Local DNS", viewData.subText)
        assertEquals("Stop", viewData.stopActionLabel)
        assertTrue(viewData.contentText.all { it.code < 128 })
    }

    @Test
    fun scenario2_notifications_toggle_hides_only_41001_and_preserves_41002() {
        val offRunning = VpnNotificationPolicy.evaluateNotificationsToggle(
            enabled = false,
            vpnRunning = true,
        )
        assertFalse(offRunning.persistEnabled)
        assertTrue(offRunning.shouldStopForeground)
        assertTrue(offRunning.shouldCancelOngoing41001)
        assertFalse(offRunning.shouldCancelAlert41002)

        val offStopped = VpnNotificationPolicy.evaluateNotificationsToggle(
            enabled = false,
            vpnRunning = false,
        )
        assertFalse(offStopped.shouldStopForeground)
        assertTrue(offStopped.shouldCancelOngoing41001)
        assertFalse(offStopped.shouldCancelAlert41002)

        val onRunning = VpnNotificationPolicy.evaluateNotificationsToggle(
            enabled = true,
            vpnRunning = true,
        )
        assertTrue(onRunning.persistEnabled)
        assertTrue(onRunning.shouldStartForeground)
        assertFalse(onRunning.shouldCancelOngoing41001)
        assertFalse(onRunning.shouldCancelAlert41002)
    }

    @Test
    fun scenario4_vpn_revocation_routes_to_main_activity_and_survives_on_destroy() {
        val lifecycle = VpnNotificationPolicy.ServiceLifecycleTracker(
            desiredShieldActive = true,
            notificationsEnabled = true,
        )
        lifecycle.onTunnelEstablished()
        assertTrue(lifecycle.ongoing41001Visible)
        assertFalse(lifecycle.alert41002Visible)

        lifecycle.onRevoke()
        assertFalse(lifecycle.ongoing41001Visible)
        assertTrue(lifecycle.alert41002Visible)
        assertEquals(VpnNotificationPolicy.TerminationCause.VPN_REVOKED, lifecycle.activeAlertCause)

        // Subsequent onDestroy() must NOT cancel 41002
        lifecycle.onDestroy(hasVpnConsent = false)
        assertTrue(lifecycle.alert41002Visible)
        assertFalse(lifecycle.ongoing41001Visible)

        assertEquals(
            VpnNotificationPolicy.RestartActionTarget.ACTIVITY_MAIN,
            VpnNotificationPolicy.resolveRestartActionTarget(
                cause = VpnNotificationPolicy.TerminationCause.VPN_REVOKED,
                showRestartAction = true,
                needsPrepareConsent = false,
            ),
        )
        assertEquals(
            VpnNotificationPolicy.RestartActionTarget.FOREGROUND_SERVICE,
            VpnNotificationPolicy.resolveRestartActionTarget(
                cause = VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED,
                showRestartAction = true,
                needsPrepareConsent = false,
            ),
        )
        assertEquals(
            VpnNotificationPolicy.RestartActionTarget.NONE,
            VpnNotificationPolicy.resolveRestartActionTarget(
                cause = VpnNotificationPolicy.TerminationCause.NETWORK_LOST,
                showRestartAction = false,
                needsPrepareConsent = false,
            ),
        )
    }

    @Test
    fun scenario5_dns_filter_stopped_and_tunnel_error_and_clean_stop_guard() {
        val lifecycle = VpnNotificationPolicy.ServiceLifecycleTracker()
        lifecycle.onTunnelEstablished()

        // Branch A: DNS_FILTER_STOPPED -> recovery
        lifecycle.onCooldownChanged(true)
        assertTrue(lifecycle.alert41002Visible)
        assertTrue(lifecycle.ongoing41001Visible)
        assertEquals(VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED, lifecycle.activeAlertCause)

        lifecycle.onCooldownChanged(false)
        assertFalse(lifecycle.alert41002Visible)
        assertEquals(null, lifecycle.activeAlertCause)

        // Branch B: TUNNEL_ERROR -> survives onDestroy
        lifecycle.onTunnelReadUnexpectedExit()
        assertFalse(lifecycle.ongoing41001Visible)
        assertTrue(lifecycle.alert41002Visible)
        lifecycle.onDestroy()
        assertTrue(lifecycle.alert41002Visible)

        // Branch C: Clean stop suppresses TUNNEL_ERROR
        val cleanStop = VpnNotificationPolicy.ServiceLifecycleTracker()
        cleanStop.onTunnelEstablished()
        cleanStop.onStartCommandStop()
        cleanStop.onTunnelReadUnexpectedExit()
        cleanStop.onDestroy()
        assertFalse(cleanStop.alert41002Visible)
        assertFalse(cleanStop.ongoing41001Visible)
    }

    @Test
    fun scenario6_explicit_stop_clears_existing_alerts_and_prevents_new_alert() {
        val lifecycle = VpnNotificationPolicy.ServiceLifecycleTracker()
        lifecycle.onTunnelEstablished()
        lifecycle.onEngineInitResult(false)
        assertTrue(lifecycle.alert41002Visible)

        lifecycle.onStartCommandStop()
        assertFalse(lifecycle.desiredShieldActive)
        assertFalse(lifecycle.ongoing41001Visible)
        assertFalse(lifecycle.alert41002Visible)

        lifecycle.onDestroy()
        assertFalse(lifecycle.alert41002Visible)
    }

    @Test
    fun scenario7_clear_all_task_removal_and_cold_start_reconciliation() {
        // Case 1: onTaskRemoved while already dead -> posts 41002
        val deadOnSwipe = VpnNotificationPolicy.ServiceLifecycleTracker(desiredShieldActive = true)
        deadOnSwipe.onTaskRemoved(hasVpnConsent = true)
        assertTrue(deadOnSwipe.alert41002Visible)
        assertFalse(deadOnSwipe.ongoing41001Visible)

        // Case 2: onTaskRemoved while healthy -> no false 41002
        val aliveOnSwipe = VpnNotificationPolicy.ServiceLifecycleTracker(desiredShieldActive = true)
        aliveOnSwipe.onTunnelEstablished()
        aliveOnSwipe.onTaskRemoved(hasVpnConsent = true, fgsReinforceFailed = false)
        assertFalse(aliveOnSwipe.alert41002Visible)
        assertTrue(aliveOnSwipe.isRunning)

        // Case 3: onTaskRemoved when FGS reinforce fails -> posts 41002
        aliveOnSwipe.onTaskRemoved(hasVpnConsent = true, fgsReinforceFailed = true)
        assertTrue(aliveOnSwipe.alert41002Visible)
        assertFalse(aliveOnSwipe.isRunning)

        // Case 4: Cold start with consent -> auto-restarts VPN, does not post 41002 now
        val coldPlan = VpnNotificationPolicy.evaluateColdStartReconciliation(
            isColdStartLaunch = true,
            desiredShieldActive = true,
            vpnTransportActive = false,
            vpnStartInFlight = false,
            hasConsent = true,
            hasLiveDegradedCause = false,
            interruptionMessage = "DNS shield was stopped by the system cleaner (Clear All / OneKeyClean). Tap Restart Shield to resume.",
        )
        assertTrue(coldPlan.shouldCancelZombieOngoing41001)
        assertFalse(coldPlan.shouldCancelStaleAlert41002)
        assertFalse(coldPlan.shouldPostAlert41002Now)
        assertTrue(coldPlan.shouldAutoRestartVpn)

        // Case 5: Healthy VPN on reopen clears stale 41002, unless degraded cause is live
        val healthyPlan = VpnNotificationPolicy.evaluateColdStartReconciliation(
            isColdStartLaunch = false,
            desiredShieldActive = true,
            vpnTransportActive = true,
            vpnStartInFlight = false,
            hasConsent = true,
            hasLiveDegradedCause = false,
        )
        assertTrue(healthyPlan.shouldCancelStaleAlert41002)
        assertFalse(healthyPlan.shouldCancelZombieOngoing41001)

        val degradedPlan = VpnNotificationPolicy.evaluateColdStartReconciliation(
            isColdStartLaunch = false,
            desiredShieldActive = true,
            vpnTransportActive = true,
            vpnStartInFlight = false,
            hasConsent = true,
            hasLiveDegradedCause = true,
        )
        assertFalse(degradedPlan.shouldCancelStaleAlert41002)

        // Case 6: onTunnelEstablished clears 41002 even when notificationsEnabled = false
        val silentRestart = VpnNotificationPolicy.ServiceLifecycleTracker(
            desiredShieldActive = true,
            notificationsEnabled = false,
        )
        silentRestart.alert41002Visible = true
        silentRestart.onTunnelEstablished()
        assertFalse(silentRestart.alert41002Visible)
        assertFalse(silentRestart.ongoing41001Visible)
    }

    @Test
    fun network_lost_updates_ongoing_offline_without_posting_intrusive_alert_41002() {
        val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
            cause = VpnNotificationPolicy.TerminationCause.NETWORK_LOST,
            desiredShieldActive = true,
        )
        assertFalse(decision.shouldNotify)
        assertFalse(decision.shouldCancelOngoingNotification)
    }

    @Test
    fun primary_cooldown_suppresses_alert_when_offline_or_rust_engine_alive() {
        assertFalse(
            VpnNotificationPolicy.shouldAlertOnPrimaryCooldown(
                networkAvailable = false,
                rustEngineRunning = false,
            ),
        )
        assertFalse(
            VpnNotificationPolicy.shouldAlertOnPrimaryCooldown(
                networkAvailable = true,
                rustEngineRunning = true,
            ),
        )
        assertTrue(
            VpnNotificationPolicy.shouldAlertOnPrimaryCooldown(
                networkAvailable = true,
                rustEngineRunning = false,
            ),
        )

        val lifecycle = VpnNotificationPolicy.ServiceLifecycleTracker()
        lifecycle.onTunnelEstablished()

        // Wi-Fi drops -> upstream timeouts trip cooldown while Rust engine is still alive
        lifecycle.onCooldownChanged(inCooldown = true, rustEngineRunning = true)
        assertFalse(lifecycle.alert41002Visible)
        assertEquals(null, lifecycle.activeAlertCause)

        // Device offline -> cooldown never pops up DNS_FILTER_STOPPED
        lifecycle.physicalNetworkAvailable = false
        lifecycle.onCooldownChanged(inCooldown = true, rustEngineRunning = false)
        assertFalse(lifecycle.alert41002Visible)
        assertEquals(null, lifecycle.activeAlertCause)

        // Online + Rust engine actually down -> alert fires
        lifecycle.physicalNetworkAvailable = true
        lifecycle.onCooldownChanged(inCooldown = true, rustEngineRunning = false)
        assertTrue(lifecycle.alert41002Visible)
        assertEquals(VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED, lifecycle.activeAlertCause)
    }
}
