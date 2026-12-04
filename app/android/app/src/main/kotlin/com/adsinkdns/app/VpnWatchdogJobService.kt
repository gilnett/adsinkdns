package com.adsinkdns.app

import android.app.ActivityManager
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build

/**
 * Out-of-process JobScheduler watchdog that detects when `:vpn` was killed by
 * an aggressive OS cleaner (e.g. HyperOS OneKeyClean SIGKILL) or crash while the
 * user had left DNS protection enabled. Cancels any zombie 41001 ("Active")
 * notification and posts the accurate 41002 Protection Interrupted alert.
 */
class VpnWatchdogJobService : JobService() {

    companion object {
        private const val PERIODIC_JOB_ID = 41091
        private const val FAST_CHECK_JOB_ID = 41092
        private const val PERIODIC_INTERVAL_MS = 15L * 60L * 1000L
        private const val FAST_CHECK_MIN_LATENCY_MS = 3_000L
        private const val FAST_CHECK_DEADLINE_MS = 5_000L

        fun schedule(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val component = ComponentName(context, VpnWatchdogJobService::class.java)
            val periodic = JobInfo.Builder(PERIODIC_JOB_ID, component)
                .setPeriodic(PERIODIC_INTERVAL_MS)
                .setPersisted(false)
                .build()
            try {
                scheduler.schedule(periodic)
            } catch (_: Exception) {
            }
        }

        fun scheduleFastCheck(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            val component = ComponentName(context, VpnWatchdogJobService::class.java)
            val fast = JobInfo.Builder(FAST_CHECK_JOB_ID, component)
                .setMinimumLatency(FAST_CHECK_MIN_LATENCY_MS)
                .setOverrideDeadline(FAST_CHECK_DEADLINE_MS)
                .build()
            try {
                scheduler.schedule(fast)
            } catch (_: Exception) {
            }
        }

        fun cancel(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            try {
                scheduler.cancel(PERIODIC_JOB_ID)
                scheduler.cancel(FAST_CHECK_JOB_ID)
            } catch (_: Exception) {
            }
        }
    }

    override fun onStartJob(params: JobParameters?): Boolean {
        val state = BootAutoStartHelper.readState(filesDir)
        val decision = VpnNotificationPolicy.evaluateWatchdog(
            desiredShieldActive = state.desiredShieldActive,
            vpnTransportActive = isVpnTransportActive(),
        )
        if (decision.shouldCancelWatchdog) {
            cancel(this)
            return false
        }
        if (decision.shouldTriggerAlert) {
            val cause = detectLatestVpnExitCause()
            val alert = VpnNotificationPolicy.buildInterruptedAlertDecision(
                cause = cause,
                desiredShieldActive = state.desiredShieldActive,
            )
            if (alert.shouldNotify) {
                if (state.notificationsEnabled) {
                    AdSinkDnsVpnService.showProtectionInterruptedAlert(
                        context = this,
                        title = alert.title,
                        message = alert.message,
                        dnsPort = state.dnsPort,
                        notificationsEnabled = state.notificationsEnabled,
                    )
                } else {
                    // Even if notifications are muted, always remove any stale zombie 41001 ("Active").
                    try {
                        getSystemService(android.app.NotificationManager::class.java)
                            ?.cancel(VpnNotificationPolicy.ONGOING_NOTIFICATION_ID)
                    } catch (_: Exception) {
                    }
                }
            }
        }
        return false
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        return false
    }

    private fun detectLatestVpnExitCause(): VpnNotificationPolicy.TerminationCause {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL
        }
        return try {
            val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                ?: return VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL
            val reasons = am.getHistoricalProcessExitReasons(packageName, 0, 5)
            val vpnExit = reasons.firstOrNull { it.processName.endsWith(":vpn") }
                ?: reasons.firstOrNull()
                ?: return VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL
            VpnNotificationPolicy.classifyExitReason(vpnExit.reason, vpnExit.description)
        } catch (_: Exception) {
            VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL
        }
    }

    private fun isVpnTransportActive(): Boolean {
        if (AdSinkDnsVpnService.isRunning.get()) return true
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        @Suppress("DEPRECATION")
        return cm.allNetworks.any { network ->
            cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }
    }
}
