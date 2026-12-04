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
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(startIntent)
            } else {
                context.startService(startIntent)
            }
        } catch (_: Exception) {
            // Best-effort resume; user can re-enable from app if OS restricts background start.
        }
    }
}
