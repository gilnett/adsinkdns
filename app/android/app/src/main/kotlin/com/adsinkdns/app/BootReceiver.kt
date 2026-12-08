package com.adsinkdns.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.UserManager

/**
 * Starts the DNS shield (with embedded Rust DNS engine) directly at device boot
 * without launching the Flutter UI, provided the user enabled Start on Boot
 * and left the shield active prior to shutdown.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val um = context.getSystemService(UserManager::class.java)
            if (um != null && !um.isUserUnlocked) {
                // Credential-encrypted filesDir is unavailable during LOCKED_BOOT_COMPLETED;
                // wait for BOOT_COMPLETED after first unlock.
                return
            }
        }
        val state = BootAutoStartHelper.readState(context.filesDir)
        val hasVpnConsent = try {
            VpnService.prepare(context) == null
        } catch (_: Exception) {
            false
        }
        if (!hasVpnConsent) {
            if (state.desiredShieldActive && state.launchAtStartup) {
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
