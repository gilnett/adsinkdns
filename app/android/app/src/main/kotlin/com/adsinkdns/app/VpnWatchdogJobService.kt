package com.adsinkdns.app

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/**
 * Out-of-process JobScheduler watchdog that detects when `:vpn` was killed by
 * an aggressive OS cleaner (e.g. HyperOS OneKeyClean SIGKILL) while the user had
 * left DNS protection enabled, and posts the Protection Interrupted security alert
 * with a one-tap Restart Shield action.
 */
class VpnWatchdogJobService : JobService() {

    companion object {
        private const val PERIODIC_JOB_ID = 41091
        private const val PERIODIC_INTERVAL_MS = 15L * 60L * 1000L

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

        fun cancel(context: Context) {
            val scheduler = context.getSystemService(JobScheduler::class.java) ?: return
            try {
                scheduler.cancel(PERIODIC_JOB_ID)
            } catch (_: Exception) {
            }
        }
    }

    override fun onStartJob(params: JobParameters?): Boolean {
        val state = BootAutoStartHelper.readState(filesDir)
        if (!state.desiredShieldActive) {
            cancel(this)
            return false
        }

        if (!isVpnTransportActive()) {
            AdSinkDnsVpnService.showProtectionInterruptedAlert(
                context = this,
                message = "VPN DNS shield was stopped by the system. Tap Restart Shield to resume protection.",
                dnsPort = state.dnsPort,
                notificationsEnabled = state.notificationsEnabled,
            )
        }
        return false
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        return false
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
