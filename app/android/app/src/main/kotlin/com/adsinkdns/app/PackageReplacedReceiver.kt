package com.adsinkdns.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import java.io.File

/**
 * Automatically resumes the isolated :vpn DNS shield after an in-place APK update
 * if the user had the shield active prior to the upgrade.
 */
class PackageReplacedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val marker = File(context.filesDir, "vpn_active.flag")
        if (!marker.exists()) return
        if (VpnService.prepare(context) != null) return

        val startIntent = Intent(context, AdSinkDnsVpnService::class.java).apply {
            action = AdSinkDnsVpnService.ACTION_START
            putExtra(AdSinkDnsVpnService.EXTRA_DNS_PORT, DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT)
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
