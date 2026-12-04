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
        UNKNOWN_SYSTEM_KILL,
    }

    data class OngoingNotificationSpec(
        val status: VpnRuntimeStatus,
        val statusLabel: String,
        val contentText: String,
        val cancelAlertId: Int,
    )

    data class AlertDecision(
        val shouldNotify: Boolean,
        val shouldCancelOngoingNotification: Boolean,
        val shouldCancelAlertNotification: Boolean,
        val title: String,
        val message: String,
        val showRestartAction: Boolean,
    )

    data class WatchdogDecision(
        val shouldTriggerAlert: Boolean,
        val shouldCancelZombieOngoing: Boolean,
        val shouldCancelWatchdog: Boolean,
    )

    fun buildOngoingNotificationSpec(
        tunnelRunning: Boolean,
        rustEngineRunning: Boolean,
        primaryInCooldown: Boolean,
        notificationsEnabled: Boolean,
        blockedCount: Long,
        totalCount: Long,
    ): OngoingNotificationSpec {
        if (!tunnelRunning) {
            return OngoingNotificationSpec(
                status = VpnRuntimeStatus.STOPPED,
                statusLabel = "Stopped",
                contentText = "VPN DNS shield is stopped",
                cancelAlertId = 0,
            )
        }
        if (!notificationsEnabled) {
            return OngoingNotificationSpec(
                status = VpnRuntimeStatus.SILENT,
                statusLabel = "Silent",
                contentText = "VPN & DNS Blocker: Silent",
                cancelAlertId = ALERT_NOTIFICATION_ID,
            )
        }
        if (!rustEngineRunning || primaryInCooldown) {
            return OngoingNotificationSpec(
                status = VpnRuntimeStatus.FALLBACK,
                statusLabel = "Fallback",
                contentText = "DNS fallback active (filter engine starting)",
                cancelAlertId = ALERT_NOTIFICATION_ID,
            )
        }
        return OngoingNotificationSpec(
            status = VpnRuntimeStatus.ACTIVE,
            statusLabel = "Active",
            contentText = "Blocked: $blockedCount · Queries: $totalCount",
            cancelAlertId = ALERT_NOTIFICATION_ID,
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
            TerminationCause.UNKNOWN_SYSTEM_KILL,
            TerminationCause.EXPLICIT_USER_STOP,
            ->
                "VPN DNS shield was stopped unexpectedly by the system. Tap Restart Shield to resume."
        }

        return AlertDecision(
            shouldNotify = true,
            shouldCancelOngoingNotification = true,
            shouldCancelAlertNotification = false,
            title = "AdSinkDNS - Protection Interrupted",
            message = message,
            showRestartAction = true,
        )
    }

    fun evaluateWatchdog(
        desiredShieldActive: Boolean,
        vpnTransportActive: Boolean,
    ): WatchdogDecision {
        if (!desiredShieldActive) {
            return WatchdogDecision(
                shouldTriggerAlert = false,
                shouldCancelZombieOngoing = false,
                shouldCancelWatchdog = true,
            )
        }
        if (vpnTransportActive) {
            return WatchdogDecision(
                shouldTriggerAlert = false,
                shouldCancelZombieOngoing = false,
                shouldCancelWatchdog = false,
            )
        }
        return WatchdogDecision(
            shouldTriggerAlert = true,
            shouldCancelZombieOngoing = true,
            shouldCancelWatchdog = false,
        )
    }
}
