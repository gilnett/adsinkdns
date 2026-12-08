package com.adsinkdns.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build

/**
 * Automatically resumes the isolated :vpn DNS shield after an in-place APK update
 * if the user had the shield active prior to the upgrade.
 */
class PackageReplacedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        val state = BootAutoStartHelper.readState(context.filesDir)
        val hasVpnConsent = try {
            VpnService.prepare(context) == null
        } catch (_: Exception) {
            false
        }
        if (!hasVpnConsent) {
            if (state.desiredShieldActive) {
                val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
                    cause = VpnNotificationPolicy.TerminationCause.VPN_REVOKED,
                    desiredShieldActive = true,
                )
                if (decision.shouldNotify) {
                    AdSinkDnsVpnService.showProtectionInterruptedAlert(
                        context = context,
                        title = decision.title,
                        message = decision.message,
                        dnsPort = state.dnsPort,
                        notificationsEnabled = state.notificationsEnabled,
                        cause = VpnNotificationPolicy.TerminationCause.VPN_REVOKED,
                        showRestartAction = decision.showRestartAction,
                        cancelOngoing = decision.shouldCancelOngoingNotification,
                    )
                }
            }
            return
        }
        if (!BootAutoStartHelper.shouldAutoStartVpn(action, state, hasVpnConsent)) {
            return
        }

        val startIntent = Intent(context, AdSinkDnsVpnService::class.java).apply {
            this.action = AdSinkDnsVpnService.ACTION_START
            putExtra(AdSinkDnsVpnService.EXTRA_DNS_PORT, state.dnsPort)
            putExtra(
                AdSinkDnsVpnService.EXTRA_NOTIFICATIONS_ENABLED,
                state.notificationsEnabled,
            )
            putExtra(
                AdSinkDnsVpnService.EXTRA_STARTED_AS_FGS,
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.O,
            )
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(startIntent)
            } else {
                context.startService(startIntent)
            }
        } catch (_: Exception) {
            val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
                cause = VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL,
                desiredShieldActive = state.desiredShieldActive,
            )
            if (decision.shouldNotify) {
                AdSinkDnsVpnService.showProtectionInterruptedAlert(
                    context = context,
                    title = decision.title,
                    message = decision.message,
                    dnsPort = state.dnsPort,
                    notificationsEnabled = state.notificationsEnabled,
                    cause = VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL,
                    showRestartAction = decision.showRestartAction,
                    cancelOngoing = decision.shouldCancelOngoingNotification,
                )
            }
        }
    }
}
