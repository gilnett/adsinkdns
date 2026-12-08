package com.adsinkdns.app

/**
 * Pure-JVM notification state machine, crash/exit-reason classifier, and
 * anti-zombie alert policy. Zero `android.*` imports so JUnit tests verify
 * every notification state and crash path deterministically.
 */
object VpnNotificationPolicy {
    const val ONGOING_NOTIFICATION_ID = 41001
    const val ALERT_NOTIFICATION_ID = 41002
    const val ONGOING_CHANNEL_ID = "adsinkdns_local_dns_vpn"
    const val ALERT_CHANNEL_ID = "adsinkdns_protection_alerts"
    const val NETWORK_LOST_DEBOUNCE_MS = 12_000L

    // Standard Android ApplicationExitInfo reason constants (mirrored here for JVM tests)
    const val EXIT_REASON_LOW_MEMORY = 3
    const val EXIT_REASON_CRASH = 4
    const val EXIT_REASON_CRASH_NATIVE = 5
    const val EXIT_REASON_ANR = 6
    const val EXIT_REASON_USER_REQUESTED = 10
    const val EXIT_REASON_OTHER = 13

    enum class VpnRuntimeStatus {
        ACTIVE,
        FALLBACK,
        OFFLINE,
        SILENT,
        STOPPED,
    }

    enum class TerminationCause {
        EXPLICIT_USER_STOP,
        ONE_KEY_CLEAN,
        LOW_MEMORY,
        APP_CRASH,
        NATIVE_CRASH,
        ANR,
        VPN_REVOKED,
        NETWORK_LOST,
        DNS_FILTER_STOPPED,
        TUNNEL_ERROR,
        UNKNOWN_SYSTEM_KILL,
    }

    data class OngoingNotificationSpec(
        val status: VpnRuntimeStatus,
        val statusLabel: String,
        val contentText: String,
        val cancelAlertId: Int,
        val shouldShowNotification: Boolean,
    )

    data class AlertDecision(
        val shouldNotify: Boolean,
        val shouldCancelOngoingNotification: Boolean,
        val shouldCancelAlertNotification: Boolean,
        val title: String,
        val message: String,
        val showRestartAction: Boolean,
    )

    data class ReconciliationDecision(
        val shouldCancelZombieOngoing: Boolean,
        val shouldTriggerAlert: Boolean,
    )

    fun buildOngoingNotificationSpec(
        tunnelRunning: Boolean,
        rustEngineRunning: Boolean,
        primaryInCooldown: Boolean,
        notificationsEnabled: Boolean,
        blockedCount: Long = 0L,
        totalCount: Long = 0L,
        networkAvailable: Boolean = true,
    ): OngoingNotificationSpec {
        if (!tunnelRunning) {
            return OngoingNotificationSpec(
                status = VpnRuntimeStatus.STOPPED,
                statusLabel = "Stopped",
                contentText = "VPN DNS shield is stopped",
                cancelAlertId = 0,
                shouldShowNotification = false,
            )
        }
        if (!notificationsEnabled) {
            return OngoingNotificationSpec(
                status = VpnRuntimeStatus.SILENT,
                statusLabel = "Off",
                contentText = "Notifications disabled",
                cancelAlertId = 0,
                shouldShowNotification = false,
            )
        }
        if (!networkAvailable) {
            return OngoingNotificationSpec(
                status = VpnRuntimeStatus.OFFLINE,
                statusLabel = "Offline",
                contentText = "No internet connection (DNS standby)",
                cancelAlertId = 0,
                shouldShowNotification = true,
            )
        }
        if (!rustEngineRunning || primaryInCooldown) {
            return OngoingNotificationSpec(
                status = VpnRuntimeStatus.FALLBACK,
                statusLabel = "Fallback",
                contentText = "DNS fallback active (filter engine unavailable)",
                cancelAlertId = 0,
                shouldShowNotification = true,
            )
        }
        return OngoingNotificationSpec(
            status = VpnRuntimeStatus.ACTIVE,
            statusLabel = "Active",
            contentText = "Blocked: $blockedCount | Queries: $totalCount",
            cancelAlertId = ALERT_NOTIFICATION_ID,
            shouldShowNotification = true,
        )
    }

    fun classifyExitReason(reasonCode: Int, description: String?): TerminationCause {
        val desc = description?.lowercase() ?: ""
        if (desc.contains("onekeyclean") || desc.contains("swipeupclean")) {
            return TerminationCause.ONE_KEY_CLEAN
        }
        return when (reasonCode) {
            EXIT_REASON_LOW_MEMORY -> TerminationCause.LOW_MEMORY
            EXIT_REASON_CRASH -> TerminationCause.APP_CRASH
            EXIT_REASON_CRASH_NATIVE -> TerminationCause.NATIVE_CRASH
            EXIT_REASON_ANR -> TerminationCause.ANR
            EXIT_REASON_USER_REQUESTED -> TerminationCause.ONE_KEY_CLEAN
            EXIT_REASON_OTHER -> TerminationCause.UNKNOWN_SYSTEM_KILL
            else -> TerminationCause.UNKNOWN_SYSTEM_KILL
        }
    }

    fun buildInterruptedAlertDecision(
        cause: TerminationCause,
        desiredShieldActive: Boolean,
    ): AlertDecision {
        if (cause == TerminationCause.EXPLICIT_USER_STOP || !desiredShieldActive) {
            return AlertDecision(
                shouldNotify = false,
                shouldCancelOngoingNotification = true,
                shouldCancelAlertNotification = true,
                title = "",
                message = "",
                showRestartAction = false,
            )
        }
        if (cause == TerminationCause.NETWORK_LOST) {
            return AlertDecision(
                shouldNotify = false,
                shouldCancelOngoingNotification = false,
                shouldCancelAlertNotification = false,
                title = "",
                message = "",
                showRestartAction = false,
            )
        }

        val message = when (cause) {
            TerminationCause.ONE_KEY_CLEAN ->
                "DNS shield was stopped by the system cleaner (Clear All / OneKeyClean). Tap Restart Shield to resume."
            TerminationCause.LOW_MEMORY ->
                "DNS shield was stopped due to low system memory. Tap Restart Shield to resume."
            TerminationCause.APP_CRASH ->
                "DNS shield stopped after an unexpected app crash. Tap Restart Shield to resume."
            TerminationCause.NATIVE_CRASH ->
                "DNS shield stopped after an unexpected native engine crash. Tap Restart Shield to resume."
            TerminationCause.ANR ->
                "DNS shield stopped because the service became unresponsive (ANR). Tap Restart Shield to resume."
            TerminationCause.VPN_REVOKED ->
                "VPN DNS shield was revoked by the system or another VPN. Tap Restart Shield to re-enable."
            TerminationCause.NETWORK_LOST ->
                "Internet connection lost. DNS protection will resume automatically when connectivity returns."
            TerminationCause.DNS_FILTER_STOPPED ->
                "Local DNS filtering stopped responding and fell back. Tap Restart Shield to restore filtering."
            TerminationCause.TUNNEL_ERROR ->
                "VPN tunnel interface stopped unexpectedly. Tap Restart Shield to resume."
            TerminationCause.UNKNOWN_SYSTEM_KILL,
            TerminationCause.EXPLICIT_USER_STOP,
            ->
                "VPN DNS shield was stopped unexpectedly by the system. Tap Restart Shield to resume."
        }

        val keepLiveDegradedOngoing = cause == TerminationCause.NETWORK_LOST ||
            cause == TerminationCause.DNS_FILTER_STOPPED

        return AlertDecision(
            shouldNotify = true,
            shouldCancelOngoingNotification = !keepLiveDegradedOngoing,
            shouldCancelAlertNotification = false,
            title = "AdSinkDNS - Protection Interrupted",
            message = message,
            showRestartAction = cause != TerminationCause.NETWORK_LOST,
        )
    }

    fun shouldAlertOnPrimaryCooldown(
        networkAvailable: Boolean,
        rustEngineRunning: Boolean,
    ): Boolean {
        return networkAvailable && !rustEngineRunning
    }

    fun evaluateReconciliation(
        desiredShieldActive: Boolean,
        vpnTransportActive: Boolean,
        vpnStartInFlight: Boolean = false,
    ): ReconciliationDecision {
        if (vpnTransportActive || vpnStartInFlight) {
            return ReconciliationDecision(
                shouldCancelZombieOngoing = false,
                shouldTriggerAlert = false,
            )
        }
        return ReconciliationDecision(
            shouldCancelZombieOngoing = true,
            shouldTriggerAlert = desiredShieldActive,
        )
    }

    data class OngoingMetricViewData(
        val blockedText: String,
        val queriesText: String,
        val statusText: String,
        val contentText: String,
        val subText: String,
        val title: String,
        val stopActionLabel: String,
    )

    fun buildOngoingMetricViewData(
        spec: OngoingNotificationSpec,
        blockedCount: Long,
        totalCount: Long,
    ): OngoingMetricViewData {
        return OngoingMetricViewData(
            blockedText = blockedCount.toString(),
            queriesText = totalCount.toString(),
            statusText = spec.statusLabel,
            contentText = spec.contentText,
            subText = "Local DNS",
            title = "AdSinkDNS",
            stopActionLabel = "Stop",
        )
    }

    fun isSinkholedDnsResponse(dnsResp: ByteArray): Boolean {
        if (dnsResp.size < 12) return false
        val rcode = dnsResp[3].toInt() and 0x0F
        if (rcode == 3) return true
        val ancount = ((dnsResp[6].toInt() and 0xFF) shl 8) or (dnsResp[7].toInt() and 0xFF)
        if (ancount <= 0) return false
        val n = dnsResp.size
        return n >= 16 &&
            dnsResp[n - 1] == 0.toByte() &&
            dnsResp[n - 2] == 0.toByte() &&
            dnsResp[n - 3] == 0.toByte() &&
            dnsResp[n - 4] == 0.toByte()
    }

    class DnsTrafficCounterTracker(private val throttleMs: Long = 1500L) {
        var totalQueries: Long = 0L
            private set
        var blockedQueries: Long = 0L
            private set
        private var lastNotifyMs: Long = Long.MIN_VALUE

        fun reset() {
            totalQueries = 0L
            blockedQueries = 0L
            lastNotifyMs = Long.MIN_VALUE
        }

        fun recordResponse(dnsResp: ByteArray, nowMs: Long): Boolean {
            totalQueries += 1L
            if (isSinkholedDnsResponse(dnsResp)) {
                blockedQueries += 1L
            }
            if (lastNotifyMs == Long.MIN_VALUE || nowMs - lastNotifyMs >= throttleMs) {
                lastNotifyMs = nowMs
                return true
            }
            return false
        }
    }

    data class NotificationToggleCommandPlan(
        val persistEnabled: Boolean,
        val shouldStartForeground: Boolean,
        val shouldStopForeground: Boolean,
        val shouldCancelOngoing41001: Boolean,
        val shouldCancelAlert41002: Boolean,
    )

    fun evaluateNotificationsToggle(
        enabled: Boolean,
        vpnRunning: Boolean,
    ): NotificationToggleCommandPlan {
        if (!enabled) {
            return NotificationToggleCommandPlan(
                persistEnabled = false,
                shouldStartForeground = false,
                shouldStopForeground = vpnRunning,
                shouldCancelOngoing41001 = true,
                shouldCancelAlert41002 = false,
            )
        }
        return NotificationToggleCommandPlan(
            persistEnabled = true,
            shouldStartForeground = vpnRunning,
            shouldStopForeground = false,
            shouldCancelOngoing41001 = false,
            shouldCancelAlert41002 = false,
        )
    }

    data class NetworkTransition(
        val isAvailable: Boolean,
        val becameAvailable: Boolean,
        val becameLost: Boolean,
    )

    class PhysicalNetworkTracker {
        private val handles = linkedSetOf<Long>()
        var isAvailable: Boolean = true
            private set

        fun seedInitialNetworks(initialHandles: Collection<Long>): NetworkTransition {
            handles.clear()
            handles.addAll(initialHandles)
            val prev = isAvailable
            val next = handles.isNotEmpty()
            isAvailable = next
            return NetworkTransition(
                isAvailable = next,
                becameAvailable = !prev && next,
                becameLost = prev && !next,
            )
        }

        fun onNetworkAvailable(handle: Long): NetworkTransition {
            handles.add(handle)
            val prev = isAvailable
            isAvailable = true
            return NetworkTransition(
                isAvailable = true,
                becameAvailable = !prev,
                becameLost = false,
            )
        }

        fun onNetworkLost(handle: Long, hasOtherPhysicalInternet: Boolean): NetworkTransition {
            handles.remove(handle)
            val prev = isAvailable
            val stillHasNet = handles.isNotEmpty() || hasOtherPhysicalInternet
            isAvailable = stillHasNet
            return NetworkTransition(
                isAvailable = stillHasNet,
                becameAvailable = false,
                becameLost = prev && !stillHasNet,
            )
        }

        fun onCapabilitiesChanged(
            handle: Long,
            hasInternetNotVpn: Boolean,
            hasOtherPhysicalInternet: Boolean,
        ): NetworkTransition {
            return if (hasInternetNotVpn) {
                onNetworkAvailable(handle)
            } else {
                onNetworkLost(handle, hasOtherPhysicalInternet)
            }
        }
    }

    enum class RestartActionTarget {
        NONE,
        FOREGROUND_SERVICE,
        ACTIVITY_MAIN,
    }

    fun resolveRestartActionTarget(
        cause: TerminationCause?,
        showRestartAction: Boolean,
        needsPrepareConsent: Boolean,
    ): RestartActionTarget {
        if (!showRestartAction) return RestartActionTarget.NONE
        if (cause == TerminationCause.VPN_REVOKED || needsPrepareConsent) {
            return RestartActionTarget.ACTIVITY_MAIN
        }
        return RestartActionTarget.FOREGROUND_SERVICE
    }

    data class ColdStartReconciliationPlan(
        val shouldCancelZombieOngoing41001: Boolean,
        val shouldCancelStaleAlert41002: Boolean,
        val shouldPostAlert41002Now: Boolean,
        val pendingBannerMessage: String?,
        val shouldAutoRestartVpn: Boolean,
    )

    fun evaluateColdStartReconciliation(
        isColdStartLaunch: Boolean,
        desiredShieldActive: Boolean,
        vpnTransportActive: Boolean,
        vpnStartInFlight: Boolean,
        hasConsent: Boolean,
        hasLiveDegradedCause: Boolean = false,
        interruptionMessage: String? = null,
    ): ColdStartReconciliationPlan {
        if (vpnTransportActive) {
            return ColdStartReconciliationPlan(
                shouldCancelZombieOngoing41001 = false,
                shouldCancelStaleAlert41002 = !hasLiveDegradedCause,
                shouldPostAlert41002Now = false,
                pendingBannerMessage = null,
                shouldAutoRestartVpn = false,
            )
        }
        if (vpnStartInFlight) {
            return ColdStartReconciliationPlan(
                shouldCancelZombieOngoing41001 = false,
                shouldCancelStaleAlert41002 = false,
                shouldPostAlert41002Now = false,
                pendingBannerMessage = null,
                shouldAutoRestartVpn = false,
            )
        }
        if (!desiredShieldActive) {
            return ColdStartReconciliationPlan(
                shouldCancelZombieOngoing41001 = true,
                shouldCancelStaleAlert41002 = false,
                shouldPostAlert41002Now = false,
                pendingBannerMessage = null,
                shouldAutoRestartVpn = false,
            )
        }
        if (isColdStartLaunch && hasConsent) {
            return ColdStartReconciliationPlan(
                shouldCancelZombieOngoing41001 = true,
                shouldCancelStaleAlert41002 = false,
                shouldPostAlert41002Now = false,
                pendingBannerMessage = interruptionMessage,
                shouldAutoRestartVpn = true,
            )
        }
        return ColdStartReconciliationPlan(
            shouldCancelZombieOngoing41001 = true,
            shouldCancelStaleAlert41002 = false,
            shouldPostAlert41002Now = true,
            pendingBannerMessage = null,
            shouldAutoRestartVpn = isColdStartLaunch,
        )
    }

    class ServiceLifecycleTracker(
        var desiredShieldActive: Boolean = true,
        var notificationsEnabled: Boolean = true,
    ) {
        var isRunning: Boolean = false
        var stoppedExplicitlyByUser: Boolean = false
        var terminationCauseHandled: TerminationCause? = null
        var activeAlertCause: TerminationCause? = null
        var dnsEngineFailed: Boolean = false
        var primaryInCooldown: Boolean = false
        var physicalNetworkAvailable: Boolean = true
        var ongoing41001Visible: Boolean = false
        var alert41002Visible: Boolean = false

        fun onTunnelEstablished() {
            isRunning = true
            stoppedExplicitlyByUser = false
            terminationCauseHandled = null
            dnsEngineFailed = false
            primaryInCooldown = false
            activeAlertCause = null
            alert41002Visible = false
            ongoing41001Visible = notificationsEnabled
        }

        fun onStartCommandStop() {
            stoppedExplicitlyByUser = true
            terminationCauseHandled = TerminationCause.EXPLICIT_USER_STOP
            activeAlertCause = null
            desiredShieldActive = false
            isRunning = false
            ongoing41001Visible = false
            alert41002Visible = false
        }

        fun onRevoke() {
            val wasDesired = desiredShieldActive
            val cause = if (stoppedExplicitlyByUser) {
                TerminationCause.EXPLICIT_USER_STOP
            } else {
                TerminationCause.VPN_REVOKED
            }
            terminationCauseHandled = cause
            applyPolicy(cause, wasDesired)
            desiredShieldActive = false
            isRunning = false
            ongoing41001Visible = false
        }

        fun onEngineInitResult(ok: Boolean) {
            if (ok) {
                dnsEngineFailed = false
                primaryInCooldown = false
                if (activeAlertCause == TerminationCause.DNS_FILTER_STOPPED) {
                    activeAlertCause = null
                    alert41002Visible = false
                }
            } else {
                dnsEngineFailed = true
                applyPolicy(TerminationCause.DNS_FILTER_STOPPED, desiredShieldActive)
            }
        }

        fun onCooldownChanged(inCooldown: Boolean, rustEngineRunning: Boolean = false) {
            primaryInCooldown = inCooldown
            if (inCooldown) {
                if (shouldAlertOnPrimaryCooldown(physicalNetworkAvailable, rustEngineRunning)) {
                    applyPolicy(TerminationCause.DNS_FILTER_STOPPED, desiredShieldActive)
                }
            } else if (activeAlertCause == TerminationCause.DNS_FILTER_STOPPED) {
                activeAlertCause = null
                alert41002Visible = false
            }
        }

        fun onTunnelReadUnexpectedExit() {
            if (isRunning && !stoppedExplicitlyByUser && terminationCauseHandled == null) {
                terminationCauseHandled = TerminationCause.TUNNEL_ERROR
                applyPolicy(TerminationCause.TUNNEL_ERROR, desiredShieldActive)
                isRunning = false
                ongoing41001Visible = false
            }
        }

        fun onTaskRemoved(hasVpnConsent: Boolean = true, fgsReinforceFailed: Boolean = false) {
            if (!isRunning) {
                if (!stoppedExplicitlyByUser && desiredShieldActive && terminationCauseHandled == null) {
                    val cause = if (!hasVpnConsent) {
                        TerminationCause.VPN_REVOKED
                    } else {
                        TerminationCause.ONE_KEY_CLEAN
                    }
                    terminationCauseHandled = cause
                    applyPolicy(cause, desiredShieldActive)
                } else {
                    ongoing41001Visible = false
                }
            } else if (!stoppedExplicitlyByUser && terminationCauseHandled == null) {
                if (!hasVpnConsent) {
                    terminationCauseHandled = TerminationCause.VPN_REVOKED
                    applyPolicy(TerminationCause.VPN_REVOKED, desiredShieldActive)
                    desiredShieldActive = false
                    isRunning = false
                    ongoing41001Visible = false
                } else if (fgsReinforceFailed) {
                    terminationCauseHandled = TerminationCause.ONE_KEY_CLEAN
                    applyPolicy(TerminationCause.ONE_KEY_CLEAN, desiredShieldActive)
                    isRunning = false
                    ongoing41001Visible = false
                }
            }
        }

        fun onDestroy(hasVpnConsent: Boolean = true) {
            if (terminationCauseHandled == null) {
                val cause = when {
                    stoppedExplicitlyByUser -> TerminationCause.EXPLICIT_USER_STOP
                    !hasVpnConsent -> TerminationCause.VPN_REVOKED
                    else -> TerminationCause.UNKNOWN_SYSTEM_KILL
                }
                terminationCauseHandled = cause
                applyPolicy(cause, desiredShieldActive)
            }
            isRunning = false
            ongoing41001Visible = false
        }

        private fun applyPolicy(cause: TerminationCause, desired: Boolean) {
            val decision = buildInterruptedAlertDecision(cause, desired)
            if (decision.shouldCancelOngoingNotification) {
                ongoing41001Visible = false
            }
            if (decision.shouldCancelAlertNotification) {
                activeAlertCause = null
                alert41002Visible = false
            }
            if (decision.shouldNotify) {
                activeAlertCause = cause
                alert41002Visible = true
            }
        }
    }
}
