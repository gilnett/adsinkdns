package com.adsinkdns.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobScheduler
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.widget.RemoteViews
import com.adsinkdns.app.adsinkdns_app.MainActivity
import com.adsinkdns.app.adsinkdns_app.R
import io.flutter.plugin.common.EventChannel
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Local-only Android VpnService that establishes a split-route TUN interface
 * (`10.215.173.1/24`, DNS `10.215.173.2/32`) and forwards UDP/TCP DNS queries
 * to the in-process Rust DNS proxy on `127.0.0.1:15353`.
 */
class AdSinkDnsVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.adsinkdns.app.VPN_START"
        const val ACTION_STOP = "com.adsinkdns.app.VPN_STOP"
        const val ACTION_SET_NOTIFICATIONS = "com.adsinkdns.app.SET_NOTIFICATIONS"
        const val ACTION_RELOAD_CONFIG = "com.adsinkdns.app.VPN_RELOAD_CONFIG"
        const val EXTRA_DNS_PORT = "dns_port"
        const val EXTRA_NOTIFICATIONS_ENABLED = "notifications_enabled"
        const val EXTRA_STARTED_AS_FGS = "started_as_fgs"
        const val EXTRA_FORCE_RESTART_ENGINE = "force_restart_engine"

        private const val NOTIFICATION_ID = 41001
        private const val NOTIFICATION_CHANNEL_ID = "adsinkdns_local_dns_vpn"
        private const val ALERT_NOTIFICATION_ID = 41002
        private const val ALERT_CHANNEL_ID = "adsinkdns_protection_alerts"
        private const val LEGACY_WATCHDOG_PERIODIC_JOB_ID = 41091
        private const val LEGACY_WATCHDOG_FAST_JOB_ID = 41092
        private const val TUN_READ_BUFFER_SIZE = 4096
        private const val UDP_TIMEOUT_MS = 3500
        private const val TCP_TIMEOUT_MS = 5000
        private const val TCP_IDLE_TIMEOUT_MS = 5000L
        private const val MAX_TCP_SESSIONS = 64
        private const val MAX_TCP_SEGMENT_PAYLOAD = 1400

        val isRunning = AtomicBoolean(false)
        val isStarting = AtomicBoolean(false)

        @Volatile
        private var companionActiveAlertCause: VpnNotificationPolicy.TerminationCause? = null

        @Volatile
        private var companionPhysicalNetworkAvailable: Boolean = true

        @Volatile
        private var companionDnsEngineStartFailed: Boolean = false

        fun hasLiveDegradedCause(): Boolean {
            val alert = companionActiveAlertCause
            return !companionPhysicalNetworkAvailable ||
                companionDnsEngineStartFailed ||
                DnsForwarder.isPrimaryInCooldown() ||
                alert == VpnNotificationPolicy.TerminationCause.NETWORK_LOST ||
                alert == VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED
        }

        fun cancelAlertIfHealthy(context: Context) {
            if (isRunning.get() && !hasLiveDegradedCause()) {
                companionActiveAlertCause = null
                cancelProtectionInterruptedAlert(context)
            }
        }

        private val uehInstalled = AtomicBoolean(false)
        private val mainHandler = Handler(Looper.getMainLooper())

        fun installUncaughtExceptionHandler(context: Context) {
            if (!uehInstalled.compareAndSet(false, true)) return
            val appCtx = context.applicationContext
            val previous = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
                try {
                    val state = BootAutoStartHelper.readState(appCtx.filesDir)
                    val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
                        cause = VpnNotificationPolicy.TerminationCause.APP_CRASH,
                        desiredShieldActive = state.desiredShieldActive,
                    )
                    if (decision.shouldNotify) {
                        showProtectionInterruptedAlert(
                            context = appCtx,
                            title = decision.title,
                            message = decision.message,
                            dnsPort = state.dnsPort,
                            notificationsEnabled = state.notificationsEnabled,
                            cause = VpnNotificationPolicy.TerminationCause.APP_CRASH,
                            showRestartAction = decision.showRestartAction,
                            cancelOngoing = decision.shouldCancelOngoingNotification,
                        )
                    }
                } catch (_: Throwable) {
                } finally {
                    previous?.uncaughtException(thread, throwable)
                }
            }
        }

        @Volatile
        private var metricsEventSink: EventChannel.EventSink? = null

        fun setMetricsEventSink(sink: EventChannel.EventSink?) {
            metricsEventSink = sink
            if (sink != null && isRunning.get()) {
                emitMetricsSnapshotIfObserved()
            }
        }

        fun emitMetricsSnapshotIfObserved() {
            val sink = metricsEventSink ?: return
            val json = VpnRustBridge.getMetricsJson() ?: return
            if (json.length < 4) return
            mainHandler.post {
                if (metricsEventSink === sink) {
                    try {
                        sink.success(json)
                    } catch (_: Exception) {
                    }
                }
            }
        }

        fun cancelProtectionInterruptedAlert(context: Context) {
            try {
                val manager = context.getSystemService(NotificationManager::class.java)
                manager?.cancel(ALERT_NOTIFICATION_ID)
            } catch (_: Exception) {
            }
        }

        fun showProtectionInterruptedAlert(
            context: Context,
            message: String,
            dnsPort: Int = DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT,
            notificationsEnabled: Boolean = true,
            title: String = "AdSinkDNS - Protection Interrupted",
            cause: VpnNotificationPolicy.TerminationCause? = null,
            showRestartAction: Boolean = true,
            cancelOngoing: Boolean = true,
        ) {
            try {
                val manager = context.getSystemService(NotificationManager::class.java) ?: return
                if (cancelOngoing) {
                    // Always clear any stale ongoing 41001 ("Active") notification first so it never
                    // contradicts the Protection Interrupted security alert.
                    manager.cancel(NOTIFICATION_ID)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    val alertChannel = NotificationChannel(
                        ALERT_CHANNEL_ID,
                        "AdSinkDNS Protection Alerts",
                        NotificationManager.IMPORTANCE_HIGH,
                    ).apply {
                        description = "Security alert when the DNS VPN shield stops unexpectedly"
                    }
                    manager.createNotificationChannel(alertChannel)
                }

                val openIntent = Intent(context, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP
                }
                val openPendingIntent = PendingIntent.getActivity(
                    context,
                    2,
                    openIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )

                val needsActivityConsent = cause == VpnNotificationPolicy.TerminationCause.VPN_REVOKED ||
                    try {
                        VpnService.prepare(context) != null
                    } catch (_: Exception) {
                        true
                    }

                val restartPendingIntent = if (needsActivityConsent) {
                    val activityRestartIntent = Intent(context, MainActivity::class.java).apply {
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP or
                            Intent.FLAG_ACTIVITY_CLEAR_TOP
                        putExtra(ChannelContract.EXTRA_RESTART_SHIELD, true)
                    }
                    PendingIntent.getActivity(
                        context,
                        4,
                        activityRestartIntent,
                        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    )
                } else {
                    val restartIntent = Intent(context, AdSinkDnsVpnService::class.java).apply {
                        action = ACTION_START
                        putExtra(EXTRA_DNS_PORT, dnsPort)
                        putExtra(EXTRA_NOTIFICATIONS_ENABLED, notificationsEnabled)
                        putExtra(EXTRA_STARTED_AS_FGS, Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                        putExtra(EXTRA_FORCE_RESTART_ENGINE, true)
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        PendingIntent.getForegroundService(
                            context,
                            3,
                            restartIntent,
                            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                        )
                    } else {
                        PendingIntent.getService(
                            context,
                            3,
                            restartIntent,
                            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                        )
                    }
                }

                val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    Notification.Builder(context, ALERT_CHANNEL_ID)
                } else {
                    @Suppress("DEPRECATION")
                    Notification.Builder(context)
                }

                builder
                    .setContentTitle(title)
                    .setContentText(message)
                    .setStyle(Notification.BigTextStyle().bigText(message))
                    .setSmallIcon(R.drawable.ic_stat_shield)
                    .setContentIntent(openPendingIntent)
                    .setAutoCancel(true)
                    .setCategory(Notification.CATEGORY_ERROR)

                if (showRestartAction && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    @Suppress("DEPRECATION")
                    builder.addAction(
                        Notification.Action.Builder(
                            null,
                            "Restart Shield",
                            restartPendingIntent,
                        ).build(),
                    )
                }

                manager.notify(ALERT_NOTIFICATION_ID, builder.build())
            } catch (_: Exception) {
            }
        }
    }

    private data class TcpFlowKey(
        val srcIpInt: Int,
        val srcPort: Int,
        val dstIpInt: Int,
        val dstPort: Int,
    )

    private enum class TcpState {
        SYN_RECEIVED,
        ESTABLISHED,
        CLOSED,
    }

    private class TcpDnsSession(
        val key: TcpFlowKey,
        val clientIp: ByteArray,
        val clientPort: Int,
        val serverIp: ByteArray,
        val serverPort: Int,
        var clientNextSeq: Long,
        var serverSeq: Long,
        var state: TcpState,
        var lastActivityMs: Long,
    ) {
        val incomingBuffer = ByteArrayOutputStream()
        var forwarded = false
    }

    private val writeLock = Any()
    private val ipIdGenerator = AtomicInteger(1)
    private val tcpSessions = ConcurrentHashMap<TcpFlowKey, TcpDnsSession>()
    private val totalQueriesCount = AtomicLong(0L)
    private val blockedQueriesCount = AtomicLong(0L)
    private val lastNotificationUpdateMs = AtomicLong(0L)

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var tunOutput: FileOutputStream? = null

    @Volatile
    private var readerThread: Thread? = null

    @Volatile
    private var workerPool: ThreadPoolExecutor? = null

    @Volatile
    private var activeDnsPort: Int = DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT

    @Volatile
    private var notificationsEnabled: Boolean = true

    @Volatile
    private var stoppedExplicitlyByUser: Boolean = false

    @Volatile
    private var terminationCauseHandled: VpnNotificationPolicy.TerminationCause? = null

    @Volatile
    private var activeAlertCause: VpnNotificationPolicy.TerminationCause? = null
        set(value) {
            field = value
            companionActiveAlertCause = value
        }

    @Volatile
    private var physicalNetworkAvailable: Boolean = true
        set(value) {
            field = value
            companionPhysicalNetworkAvailable = value
        }

    @Volatile
    private var hasImmediatePhysicalNetwork: Boolean = true

    @Volatile
    private var dnsEngineStartFailed: Boolean = false
        set(value) {
            field = value
            companionDnsEngineStartFailed = value
        }

    @Volatile
    private var rustEngineInitCompleted: Boolean = false

    private val availablePhysicalNetworks = ConcurrentHashMap.newKeySet<Long>()

    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        installUncaughtExceptionHandler(this)
        purgeLegacyWatchdogJobs()
    }

    private fun purgeLegacyWatchdogJobs() {
        try {
            val scheduler = getSystemService(JobScheduler::class.java) ?: return
            scheduler.cancel(LEGACY_WATCHDOG_PERIODIC_JOB_ID)
            scheduler.cancel(LEGACY_WATCHDOG_FAST_JOB_ID)
        } catch (_: Exception) {
        }
    }

    private fun isStopActionAllowed(): Boolean {
        return try {
            val runtimeDir = File(filesDir, "adsinkdns_runtime")
            val cfgFile = File(runtimeDir, "v02_config.json")
            val vaultFile = File(runtimeDir, "admin_vault.enc")
            val sessionFile = File(runtimeDir, "admin_session.enc")
            if (!cfgFile.exists()) {
                return !vaultFile.exists()
            }
            val json = org.json.JSONObject(cfgFile.readText())
            val role = json.optString("device_role", "user").lowercase()
            val linkMode = json.optString("user_link_mode", "standalone").lowercase()
            val peerName = json.optString("last_sync_peer_name", "")
            val peerId = json.optString("last_sync_peer_id", "")
            if (role == "user" && (linkMode == "managed" || peerName.isNotBlank() || peerId.isNotBlank())) {
                return false
            }
            if (role == "admin" && vaultFile.exists() && !sessionFile.exists()) {
                return false
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP) {
            if (!isStopActionAllowed()) {
                return START_STICKY
            }
            stoppedExplicitlyByUser = true
            terminationCauseHandled = VpnNotificationPolicy.TerminationCause.EXPLICIT_USER_STOP
            activeAlertCause = null
            cancelProtectionInterruptedAlert(this)
            BootAutoStartHelper.updateState(filesDir) { it.copy(desiredShieldActive = false) }
            clearVpnActiveMarker()
            stopVpn()
            return START_NOT_STICKY
        }
        if (action == ACTION_SET_NOTIFICATIONS) {
            notificationsEnabled = intent.getBooleanExtra(EXTRA_NOTIFICATIONS_ENABLED, true)
            BootAutoStartHelper.updateState(filesDir) {
                it.copy(notificationsEnabled = notificationsEnabled)
            }
            if (isRunning.get()) {
                if (notificationsEnabled) {
                    try {
                        startForegroundWithNotification(starting = false)
                    } catch (_: Exception) {
                        updateOngoingNotification()
                    }
                } else {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    cancelOngoingNotification()
                }
            } else if (!notificationsEnabled) {
                cancelOngoingNotification()
            }
            return START_NOT_STICKY
        }
        if (action == ACTION_RELOAD_CONFIG) {
            if (isRunning.get()) {
                val port = activeDnsPort
                val dir = runtimeDataDir()
                Thread(
                    {
                        val ok = VpnRustBridge.reload(dir, port)
                        if (ok) {
                            dnsEngineStartFailed = false
                            DnsForwarder.resetCircuitBreaker()
                            if (activeAlertCause == VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED) {
                                activeAlertCause = null
                                cancelProtectionInterruptedAlert(this)
                            }
                        } else {
                            dnsEngineStartFailed = true
                            postDegradedAlert(VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED)
                        }
                        updateOngoingNotification()
                        emitMetricsSnapshotIfObserved()
                    },
                    "AdSinkDNSVpnReload",
                ).start()
            }
            return START_NOT_STICKY
        }

        val persistedState = BootAutoStartHelper.readState(filesDir)
        if (intent != null && intent.hasExtra(EXTRA_NOTIFICATIONS_ENABLED)) {
            notificationsEnabled = intent.getBooleanExtra(EXTRA_NOTIFICATIONS_ENABLED, true)
        } else {
            notificationsEnabled = persistedState.notificationsEnabled
        }

        val startedAsFgs = intent?.getBooleanExtra(
            EXTRA_STARTED_AS_FGS,
            action != ACTION_START,
        ) ?: true
        val forceRestartEngine = intent?.getBooleanExtra(EXTRA_FORCE_RESTART_ENGINE, false) ?: false

        if (notificationsEnabled || startedAsFgs) {
            startForegroundWithNotification(starting = true)
        } else {
            cancelOngoingNotification()
        }

        val requestedPort = intent?.getIntExtra(
            EXTRA_DNS_PORT,
            persistedState.dnsPort,
        ) ?: persistedState.dnsPort
        val validPort = if (requestedPort in 1..65535) {
            requestedPort
        } else {
            DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
        }

        if (isRunning.get() && tunInterface != null && activeDnsPort == validPort) {
            val engineHealthy = !forceRestartEngine &&
                VpnRustBridge.isEngineRunning() &&
                !DnsForwarder.isPrimaryInCooldown() &&
                !dnsEngineStartFailed
            if (!engineHealthy) {
                val dir = runtimeDataDir()
                Thread(
                    {
                        val ok = VpnRustBridge.reload(dir, validPort)
                        if (ok) {
                            dnsEngineStartFailed = false
                            DnsForwarder.resetCircuitBreaker()
                            if (activeAlertCause == VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED) {
                                activeAlertCause = null
                                cancelProtectionInterruptedAlert(this)
                            }
                        } else {
                            dnsEngineStartFailed = true
                            postDegradedAlert(VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED)
                        }
                        updateOngoingNotification()
                        emitMetricsSnapshotIfObserved()
                    },
                    "AdSinkDNSRustEngineRestart",
                ).start()
            }
            isStarting.set(false)
            cancelAlertIfHealthy(this)
            if (!notificationsEnabled) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                cancelOngoingNotification()
            } else {
                updateOngoingNotification()
            }
            return START_NOT_STICKY
        }

        startTunnel(validPort)
        if (!notificationsEnabled) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            cancelOngoingNotification()
        }
        return START_NOT_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        val wasDesired = BootAutoStartHelper.readState(filesDir).desiredShieldActive
        if (!isRunning.get()) {
            if (!stoppedExplicitlyByUser && wasDesired && terminationCauseHandled == null) {
                val consentRevoked = try {
                    VpnService.prepare(this) != null
                } catch (_: Exception) {
                    false
                }
                val cause = if (consentRevoked) {
                    VpnNotificationPolicy.TerminationCause.VPN_REVOKED
                } else {
                    VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN
                }
                terminationCauseHandled = cause
                applyTerminationAlertPolicy(cause, wasDesired)
            } else {
                cancelOngoingNotification()
            }
        } else if (!stoppedExplicitlyByUser && terminationCauseHandled == null) {
            val consentRevoked = try {
                VpnService.prepare(this) != null
            } catch (_: Exception) {
                false
            }
            if (consentRevoked || tunInterface == null) {
                val cause = if (consentRevoked) {
                    VpnNotificationPolicy.TerminationCause.VPN_REVOKED
                } else {
                    VpnNotificationPolicy.TerminationCause.TUNNEL_ERROR
                }
                terminationCauseHandled = cause
                applyTerminationAlertPolicy(cause, wasDesired)
                if (consentRevoked) {
                    BootAutoStartHelper.updateState(filesDir) { it.copy(desiredShieldActive = false) }
                }
                stopVpn()
            } else if (notificationsEnabled) {
                try {
                    startForegroundWithNotification(starting = false)
                } catch (_: Exception) {
                    if (!stoppedExplicitlyByUser && terminationCauseHandled == null) {
                        terminationCauseHandled = VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN
                        applyTerminationAlertPolicy(
                            VpnNotificationPolicy.TerminationCause.ONE_KEY_CLEAN,
                            wasDesired,
                        )
                        stopVpn()
                    }
                }
            }
        }
    }

    override fun onRevoke() {
        val wasDesired = BootAutoStartHelper.readState(filesDir).desiredShieldActive
        val cause = if (stoppedExplicitlyByUser) {
            VpnNotificationPolicy.TerminationCause.EXPLICIT_USER_STOP
        } else {
            VpnNotificationPolicy.TerminationCause.VPN_REVOKED
        }
        terminationCauseHandled = cause
        applyTerminationAlertPolicy(cause, wasDesired)
        BootAutoStartHelper.updateState(filesDir) { it.copy(desiredShieldActive = false) }
        clearVpnActiveMarker()
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (terminationCauseHandled == null) {
            val wasDesired = BootAutoStartHelper.readState(filesDir).desiredShieldActive
            val consentRevoked = !stoppedExplicitlyByUser && try {
                VpnService.prepare(this) != null
            } catch (_: Exception) {
                false
            }
            val cause = when {
                stoppedExplicitlyByUser -> VpnNotificationPolicy.TerminationCause.EXPLICIT_USER_STOP
                consentRevoked -> VpnNotificationPolicy.TerminationCause.VPN_REVOKED
                else -> VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL
            }
            terminationCauseHandled = cause
            applyTerminationAlertPolicy(cause, wasDesired)
        }
        stopVpn()
        super.onDestroy()
    }

    private fun postDegradedAlert(cause: VpnNotificationPolicy.TerminationCause) {
        val wasDesired = BootAutoStartHelper.readState(filesDir).desiredShieldActive
        val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
            cause = cause,
            desiredShieldActive = wasDesired,
        )
        if (decision.shouldNotify) {
            activeAlertCause = cause
            showProtectionInterruptedAlert(
                context = this,
                title = decision.title,
                message = decision.message,
                dnsPort = activeDnsPort,
                notificationsEnabled = notificationsEnabled,
                cause = cause,
                showRestartAction = decision.showRestartAction,
                cancelOngoing = decision.shouldCancelOngoingNotification,
            )
        }
    }

    private fun applyTerminationAlertPolicy(
        cause: VpnNotificationPolicy.TerminationCause,
        desiredShieldActive: Boolean,
    ) {
        val decision = VpnNotificationPolicy.buildInterruptedAlertDecision(
            cause = cause,
            desiredShieldActive = desiredShieldActive,
        )
        if (decision.shouldCancelOngoingNotification) {
            cancelOngoingNotification()
        }
        if (decision.shouldCancelAlertNotification) {
            activeAlertCause = null
            cancelProtectionInterruptedAlert(this)
        }
        if (decision.shouldNotify) {
            activeAlertCause = cause
            showProtectionInterruptedAlert(
                context = this,
                title = decision.title,
                message = decision.message,
                dnsPort = activeDnsPort,
                notificationsEnabled = notificationsEnabled,
                cause = cause,
                showRestartAction = decision.showRestartAction,
                cancelOngoing = decision.shouldCancelOngoingNotification,
            )
        }
    }

    private fun cancelOngoingNotification() {
        try {
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        } catch (_: Exception) {
        }
    }

    private fun updateOngoingNotification() {
        if (!isRunning.get() || !notificationsEnabled) return
        try {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(NOTIFICATION_ID, buildNotification())
        } catch (_: Exception) {
        }
    }

    private fun startForegroundWithNotification(starting: Boolean = false) {
        val notification = buildNotification(starting = starting)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
                )
            } catch (_: SecurityException) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
            } catch (_: IllegalArgumentException) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
            }
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(starting: Boolean = false): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "AdSinkDNS Local DNS",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Silent VPN and DNS blocker status"
                setShowBadge(false)
                enableVibration(false)
                setSound(null, null)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }

        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val blocked = blockedQueriesCount.get()
        val total = totalQueriesCount.get()
        val spec = VpnNotificationPolicy.buildOngoingNotificationSpec(
            tunnelRunning = isRunning.get() || starting,
            rustEngineRunning = !starting && !dnsEngineStartFailed && VpnRustBridge.isEngineRunning(),
            primaryInCooldown = DnsForwarder.isPrimaryInCooldown(),
            notificationsEnabled = notificationsEnabled,
            blockedCount = blocked,
            totalCount = total,
            networkAvailable = physicalNetworkAvailable,
        )
        if (spec.cancelAlertId != 0) {
            activeAlertCause = null
            cancelProtectionInterruptedAlert(this)
        }
        val statusText = spec.contentText

        val stopIntent = Intent(this, AdSinkDnsVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val metricViews = RemoteViews(packageName, R.layout.notification_metric_vpn).apply {
            setTextViewText(R.id.metric_blocked_value, blocked.toString())
            setTextViewText(R.id.metric_queries_value, total.toString())
            setTextViewText(R.id.metric_status_value, spec.statusLabel)
        }

        builder
            .setContentTitle("AdSinkDNS")
            .setContentText(statusText)
            .setSubText("Local DNS")
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder
                .setStyle(Notification.DecoratedCustomViewStyle())
                .setCustomBigContentView(metricViews)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && isStopActionAllowed()) {
            @Suppress("DEPRECATION")
            builder.addAction(
                Notification.Action.Builder(
                    null,
                    "Stop",
                    stopPendingIntent,
                ).build(),
            )
        }

        return builder.build()
    }

    @Synchronized
    private fun startTunnel(localDnsPort: Int) {
        teardownTunnelResources()

        val builder = Builder()
            .setSession("AdSinkDNS Local DNS")
            .setBlocking(true)
            .addAddress(DnsVpnPacketCodec.VPN_CLIENT_ADDRESS, DnsVpnPacketCodec.VPN_CLIENT_PREFIX)
            .addRoute(DnsVpnPacketCodec.VPN_DNS_ADDRESS, 32)
            .addDnsServer(DnsVpnPacketCodec.VPN_DNS_ADDRESS)
            .setMtu(1500)
            .setUnderlyingNetworks(null)

        // Bind a sinkholed IPv6 DNS endpoint so Android IPv6 DNS traffic cannot bypass the VPN.
        try {
            builder
                .addAddress("fd00:ad51::1", 128)
                .addRoute("fd00:ad51::2", 128)
                .addDnsServer("fd00:ad51::2")
        } catch (_: IllegalArgumentException) {
            // Best-effort on kernels without IPv6 TUN support.
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            // Package lookup should always succeed for own package; ignore defensively.
        }

        val established = try {
            builder.establish()
        } catch (_: SecurityException) {
            null
        } catch (_: IllegalStateException) {
            null
        }

        if (established == null) {
            isStarting.set(false)
            val wasDesired = BootAutoStartHelper.readState(filesDir).desiredShieldActive
            if (!stoppedExplicitlyByUser && wasDesired) {
                terminationCauseHandled = VpnNotificationPolicy.TerminationCause.VPN_REVOKED
                applyTerminationAlertPolicy(
                    VpnNotificationPolicy.TerminationCause.VPN_REVOKED,
                    wasDesired,
                )
                BootAutoStartHelper.updateState(filesDir) { it.copy(desiredShieldActive = false) }
            }
            stopVpn()
            return
        }

        tunInterface = established
        tunOutput = FileOutputStream(established.fileDescriptor)
        activeDnsPort = localDnsPort
        stoppedExplicitlyByUser = false
        terminationCauseHandled = null
        dnsEngineStartFailed = false
        rustEngineInitCompleted = false
        totalQueriesCount.set(0L)
        blockedQueriesCount.set(0L)
        lastNotificationUpdateMs.set(0L)
        isRunning.set(true)
        isStarting.set(false)
        activeAlertCause = null
        cancelProtectionInterruptedAlert(this)
        writeVpnActiveMarker()
        val alwaysOn = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            isAlwaysOn
        } else {
            false
        }
        BootAutoStartHelper.updateState(filesDir) {
            it.copy(
                desiredShieldActive = true,
                notificationsEnabled = notificationsEnabled,
                dnsPort = localDnsPort,
                alwaysOnVpnEnabled = alwaysOn,
            )
        }
        registerPhysicalNetworkCallback()
        DnsForwarder.onPrimaryCooldownChanged = { inCooldown ->
            if (isRunning.get() && rustEngineInitCompleted) {
                if (inCooldown) {
                    updateOngoingNotification()
                    val shouldAlert = VpnNotificationPolicy.shouldAlertOnPrimaryCooldown(
                        networkAvailable = physicalNetworkAvailable && hasImmediatePhysicalNetwork,
                        rustEngineRunning = VpnRustBridge.isEngineRunning(),
                    )
                    if (shouldAlert) {
                        postDegradedAlert(VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED)
                    }
                } else {
                    if (activeAlertCause == VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED) {
                        activeAlertCause = null
                        cancelProtectionInterruptedAlert(this)
                    }
                    updateOngoingNotification()
                }
            }
        }
        DnsForwarder.resetCircuitBreaker()

        val dir = runtimeDataDir()
        Thread(
            {
                val startedOk = VpnRustBridge.start(dir, localDnsPort)
                rustEngineInitCompleted = true
                if (startedOk) {
                    dnsEngineStartFailed = false
                    DnsForwarder.resetCircuitBreaker()
                } else {
                    dnsEngineStartFailed = true
                    postDegradedAlert(VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED)
                }
                emitMetricsSnapshotIfObserved()
                updateOngoingNotification()
            },
            "AdSinkDNSRustEngineInit",
        ).start()

        val executor = ThreadPoolExecutor(
            4,
            32,
            30L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(256),
            ThreadPoolExecutor.DiscardPolicy(),
        )
        workerPool = executor

        val thread = Thread(
            { runTunReadLoop(established, localDnsPort, executor) },
            "AdSinkDNSVpnTunReader",
        )
        readerThread = thread
        thread.start()
    }

    private fun hasAnyPhysicalInternetNetwork(cm: ConnectivityManager): Boolean {
        @Suppress("DEPRECATION")
        return cm.allNetworks.any { network ->
            val caps = cm.getNetworkCapabilities(network)
            caps != null &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        }
    }

    private fun registerPhysicalNetworkCallback() {
        unregisterPhysicalNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        availablePhysicalNetworks.clear()
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                availablePhysicalNetworks.add(network.networkHandle)
                val wasImmediatelyOffline = !hasImmediatePhysicalNetwork
                hasImmediatePhysicalNetwork = true
                cancelPendingNetworkLostTransition()
                if (!physicalNetworkAvailable || wasImmediatelyOffline) {
                    physicalNetworkAvailable = true
                    DnsForwarder.resetCircuitBreaker()
                    try {
                        setUnderlyingNetworks(null)
                    } catch (_: Exception) {
                    }
                    if (activeAlertCause == VpnNotificationPolicy.TerminationCause.NETWORK_LOST ||
                        activeAlertCause == VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED
                    ) {
                        activeAlertCause = null
                        cancelProtectionInterruptedAlert(this@AdSinkDnsVpnService)
                    }
                    updateOngoingNotification()
                }
            }

            override fun onLost(network: Network) {
                availablePhysicalNetworks.remove(network.networkHandle)
                if (availablePhysicalNetworks.isEmpty() && !hasAnyPhysicalInternetNetwork(cm)) {
                    hasImmediatePhysicalNetwork = false
                    scheduleNetworkLostTransition(cm)
                }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                val hasInternet = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                if (hasInternet) {
                    availablePhysicalNetworks.add(network.networkHandle)
                    val wasImmediatelyOffline = !hasImmediatePhysicalNetwork
                    hasImmediatePhysicalNetwork = true
                    cancelPendingNetworkLostTransition()
                    if (!physicalNetworkAvailable || wasImmediatelyOffline) {
                        physicalNetworkAvailable = true
                        DnsForwarder.resetCircuitBreaker()
                        try {
                            setUnderlyingNetworks(null)
                        } catch (_: Exception) {
                        }
                        if (activeAlertCause == VpnNotificationPolicy.TerminationCause.NETWORK_LOST ||
                            activeAlertCause == VpnNotificationPolicy.TerminationCause.DNS_FILTER_STOPPED
                        ) {
                            activeAlertCause = null
                            cancelProtectionInterruptedAlert(this@AdSinkDnsVpnService)
                        }
                        updateOngoingNotification()
                    }
                } else {
                    availablePhysicalNetworks.remove(network.networkHandle)
                    if (availablePhysicalNetworks.isEmpty() && !hasAnyPhysicalInternetNetwork(cm)) {
                        hasImmediatePhysicalNetwork = false
                        scheduleNetworkLostTransition(cm)
                    }
                }
            }
        }
        try {
            cm.registerNetworkCallback(request, callback)
            networkCallback = callback
            // Synchronous initial seed so starting while already offline surfaces immediately
            @Suppress("DEPRECATION")
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net)
                if (caps != null &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    availablePhysicalNetworks.add(net.networkHandle)
                }
            }
            if (availablePhysicalNetworks.isEmpty()) {
                hasImmediatePhysicalNetwork = false
                physicalNetworkAvailable = false
                updateOngoingNotification()
            } else {
                hasImmediatePhysicalNetwork = true
                physicalNetworkAvailable = true
            }
        } catch (_: Exception) {
            hasImmediatePhysicalNetwork = true
            physicalNetworkAvailable = true
        }
    }

    @Volatile
    private var pendingNetworkLostRunnable: Runnable? = null

    private fun cancelPendingNetworkLostTransition() {
        val pending = pendingNetworkLostRunnable ?: return
        pendingNetworkLostRunnable = null
        mainHandler.removeCallbacks(pending)
    }

    private fun scheduleNetworkLostTransition(cm: ConnectivityManager) {
        if (!physicalNetworkAvailable || pendingNetworkLostRunnable != null) return
        val runnable = Runnable {
            pendingNetworkLostRunnable = null
            if (availablePhysicalNetworks.isEmpty() && !hasAnyPhysicalInternetNetwork(cm)) {
                if (physicalNetworkAvailable) {
                    physicalNetworkAvailable = false
                    updateOngoingNotification()
                }
            }
        }
        pendingNetworkLostRunnable = runnable
        mainHandler.postDelayed(runnable, VpnNotificationPolicy.NETWORK_LOST_DEBOUNCE_MS)
    }

    private fun unregisterPhysicalNetworkCallback() {
        cancelPendingNetworkLostTransition()
        val cb = networkCallback ?: return
        networkCallback = null
        availablePhysicalNetworks.clear()
        try {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
        }
    }

    private fun runTunReadLoop(
        pfd: ParcelFileDescriptor,
        localDnsPort: Int,
        executor: ThreadPoolExecutor,
    ) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(TUN_READ_BUFFER_SIZE)

        try {
            while (isRunning.get() && !Thread.currentThread().isInterrupted) {
                val bytesRead = try {
                    input.read(buffer)
                } catch (_: IOException) {
                    break
                }
                if (bytesRead <= 0) {
                    if (bytesRead < 0) break
                    try {
                        Thread.sleep(5)
                    } catch (_: InterruptedException) {
                        break
                    }
                    continue
                }

                when (val parsed = DnsVpnPacketCodec.parseIpPacket(buffer, bytesRead)) {
                    is DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery -> {
                        executor.execute {
                            handleUdpDnsQuery(parsed, localDnsPort)
                        }
                    }
                    is DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket -> {
                        executor.execute {
                            handleTcpDnsPacket(parsed, localDnsPort)
                        }
                    }
                    is DnsVpnPacketCodec.ParsedVpnPacket.Ignored -> {
                        // Non-DNS or malformed/fragmented traffic ignored cleanly.
                    }
                }
            }
        } finally {
            if (isRunning.get() && !stoppedExplicitlyByUser && terminationCauseHandled == null) {
                val wasDesired = BootAutoStartHelper.readState(filesDir).desiredShieldActive
                terminationCauseHandled = VpnNotificationPolicy.TerminationCause.TUNNEL_ERROR
                applyTerminationAlertPolicy(
                    VpnNotificationPolicy.TerminationCause.TUNNEL_ERROR,
                    wasDesired,
                )
                stopVpn()
            }
        }
    }

    private fun handleUdpDnsQuery(
        query: DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery,
        localDnsPort: Int,
    ) {
        if (!isRunning.get()) return
        val dnsResp = DnsForwarder.forwardUdpWithFallback(
            dnsPayload = query.dnsPayload,
            primaryHost = DnsVpnPacketCodec.LOCAL_DNS_HOST,
            primaryPort = localDnsPort,
            primaryTimeoutMs = 1500,
            fallbackHost = null,
            fallbackPort = 0,
            fallbackTimeoutMs = UDP_TIMEOUT_MS,
            protectSocket = { protect(it) },
        ) ?: return

        val ipResp = DnsVpnPacketCodec.buildIpv4UdpResponse(
            query = query,
            dnsResponse = dnsResp,
            ipId = nextIpId(),
        ) ?: return
        writeTunPacket(ipResp)
        recordDnsResponseAndMaybeNotify(dnsResp)
    }

    private fun handleTcpDnsPacket(
        pkt: DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket,
        localDnsPort: Int,
    ) {
        if (!isRunning.get()) return
        pruneExpiredTcpSessions()

        val key = TcpFlowKey(
            srcIpInt = ipBytesToInt(pkt.srcIp),
            srcPort = pkt.srcPort,
            dstIpInt = ipBytesToInt(pkt.dstIp),
            dstPort = pkt.dstPort,
        )

        if ((pkt.flags and DnsVpnPacketCodec.TCP_RST) != 0) {
            tcpSessions.remove(key)
            return
        }

        val isSyn = (pkt.flags and DnsVpnPacketCodec.TCP_SYN) != 0
        val isAck = (pkt.flags and DnsVpnPacketCodec.TCP_ACK) != 0
        val isFin = (pkt.flags and DnsVpnPacketCodec.TCP_FIN) != 0

        if (isSyn && !isAck) {
            if (tcpSessions.size >= MAX_TCP_SESSIONS) {
                emitTcpRst(pkt)
                return
            }
            val initialServerSeq = (System.nanoTime() and 0x7FFF_FFFFL)
            val nextClientSeq = (pkt.seqNum + 1L) and 0xFFFF_FFFFL
            val session = TcpDnsSession(
                key = key,
                clientIp = pkt.srcIp,
                clientPort = pkt.srcPort,
                serverIp = pkt.dstIp,
                serverPort = pkt.dstPort,
                clientNextSeq = nextClientSeq,
                serverSeq = initialServerSeq,
                state = TcpState.SYN_RECEIVED,
                lastActivityMs = System.currentTimeMillis(),
            )
            synchronized(session) {
                tcpSessions[key] = session
                val synAck = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_SYN or DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                session.serverSeq = (session.serverSeq + 1L) and 0xFFFF_FFFFL
                if (synAck != null) {
                    writeTunPacket(synAck)
                }
            }
            return
        }

        val session = tcpSessions[key]
        if (session == null) {
            if (isAck || pkt.payload.isNotEmpty() || isFin) {
                emitTcpRst(pkt)
            }
            return
        }

        var queryToForward: ByteArray? = null
        synchronized(session) {
            session.lastActivityMs = System.currentTimeMillis()
            if (session.state == TcpState.CLOSED) {
                tcpSessions.remove(key)
                emitTcpRst(pkt)
                return
            }

            if (session.state == TcpState.SYN_RECEIVED && isAck && pkt.ackNum == session.serverSeq) {
                session.state = TcpState.ESTABLISHED
            }

            if (pkt.payload.isNotEmpty()) {
                if (pkt.seqNum != session.clientNextSeq ||
                    session.incomingBuffer.size() + pkt.payload.size > DnsVpnPacketCodec.MAX_DNS_PAYLOAD_BYTES + 2
                ) {
                    session.state = TcpState.CLOSED
                    tcpSessions.remove(key)
                    emitTcpRst(pkt)
                    return
                }
                session.incomingBuffer.write(pkt.payload)
                session.clientNextSeq = (session.clientNextSeq + pkt.payload.size) and 0xFFFF_FFFFL

                val ackPacket = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                if (ackPacket != null) {
                    writeTunPacket(ackPacket)
                }

                if (!session.forwarded && session.incomingBuffer.size() >= 2) {
                    val buffered = session.incomingBuffer.toByteArray()
                    val expectedLen = DnsVpnPacketCodec.readU16(buffered, 0)
                    if (expectedLen !in 1..DnsVpnPacketCodec.MAX_DNS_PAYLOAD_BYTES) {
                        session.state = TcpState.CLOSED
                        tcpSessions.remove(key)
                        emitTcpRst(pkt)
                        return
                    }
                    if (buffered.size >= 2 + expectedLen) {
                        session.forwarded = true
                        queryToForward = buffered.copyOfRange(2, 2 + expectedLen)
                    }
                }
            } else if (isFin) {
                session.clientNextSeq = (pkt.seqNum + 1L) and 0xFFFF_FFFFL
                val finAck = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                if (finAck != null) {
                    writeTunPacket(finAck)
                }
                session.state = TcpState.CLOSED
                tcpSessions.remove(key)
                return
            }
        }

        val dnsQuery = queryToForward ?: return
        val framedResponse = forwardTcpDnsToLoopback(dnsQuery, localDnsPort)
        if (framedResponse != null && framedResponse.size > 2) {
            recordDnsResponseAndMaybeNotify(framedResponse.copyOfRange(2, framedResponse.size))
        }
        synchronized(session) {
            if (framedResponse == null) {
                session.state = TcpState.CLOSED
                tcpSessions.remove(key)
                val rst = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_RST or DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                if (rst != null) {
                    writeTunPacket(rst)
                }
                return
            }

            var offset = 0
            while (offset < framedResponse.size) {
                val chunkEnd = minOf(offset + MAX_TCP_SEGMENT_PAYLOAD, framedResponse.size)
                val chunk = framedResponse.copyOfRange(offset, chunkEnd)
                val isLast = chunkEnd == framedResponse.size
                val flagsOut = if (isLast) {
                    DnsVpnPacketCodec.TCP_PSH or DnsVpnPacketCodec.TCP_ACK
                } else {
                    DnsVpnPacketCodec.TCP_ACK
                }
                val seg = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = flagsOut,
                    payload = chunk,
                    ipId = nextIpId(),
                )
                session.serverSeq = (session.serverSeq + chunk.size) and 0xFFFF_FFFFL
                if (seg != null) {
                    writeTunPacket(seg)
                }
                offset = chunkEnd
            }

            val finPacket = DnsVpnPacketCodec.buildIpv4TcpPacket(
                srcIp = session.serverIp,
                dstIp = session.clientIp,
                srcPort = session.serverPort,
                dstPort = session.clientPort,
                seqNum = session.serverSeq,
                ackNum = session.clientNextSeq,
                flags = DnsVpnPacketCodec.TCP_FIN or DnsVpnPacketCodec.TCP_ACK,
                ipId = nextIpId(),
            )
            session.serverSeq = (session.serverSeq + 1L) and 0xFFFF_FFFFL
            if (finPacket != null) {
                writeTunPacket(finPacket)
            }
            session.state = TcpState.CLOSED
            tcpSessions.remove(key)
        }
    }

    private fun forwardTcpDnsToLoopback(
        dnsQuery: ByteArray,
        localDnsPort: Int,
    ): ByteArray? {
        return DnsForwarder.forwardTcpWithFallback(
            dnsQuery = dnsQuery,
            primaryHost = DnsVpnPacketCodec.LOCAL_DNS_HOST,
            primaryPort = localDnsPort,
            fallbackHost = null,
            fallbackPort = 0,
            connectTimeoutMs = 1500,
            readTimeoutMs = TCP_TIMEOUT_MS,
            protectSocket = { protect(it) },
        )
    }

    private fun emitTcpRst(pkt: DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket) {
        val ackForClient = if ((pkt.flags and DnsVpnPacketCodec.TCP_SYN) != 0 ||
            (pkt.flags and DnsVpnPacketCodec.TCP_FIN) != 0
        ) {
            (pkt.seqNum + pkt.payload.size + 1L) and 0xFFFF_FFFFL
        } else {
            (pkt.seqNum + pkt.payload.size) and 0xFFFF_FFFFL
        }
        val rst = DnsVpnPacketCodec.buildIpv4TcpPacket(
            srcIp = pkt.dstIp,
            dstIp = pkt.srcIp,
            srcPort = pkt.dstPort,
            dstPort = pkt.srcPort,
            seqNum = pkt.ackNum,
            ackNum = ackForClient,
            flags = DnsVpnPacketCodec.TCP_RST or DnsVpnPacketCodec.TCP_ACK,
            ipId = nextIpId(),
        )
        if (rst != null) {
            writeTunPacket(rst)
        }
    }

    private fun pruneExpiredTcpSessions() {
        val now = System.currentTimeMillis()
        val iterator = tcpSessions.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (now - entry.value.lastActivityMs > TCP_IDLE_TIMEOUT_MS) {
                iterator.remove()
            }
        }
    }

    private fun writeTunPacket(packet: ByteArray) {
        synchronized(writeLock) {
            if (!isRunning.get()) return
            try {
                tunOutput?.write(packet)
            } catch (_: IOException) {
                // Tunnel closed during shutdown.
            }
        }
    }

    @Synchronized
    private fun teardownTunnelResources() {
        isRunning.set(false)
        isStarting.set(false)
        rustEngineInitCompleted = false
        dnsEngineStartFailed = false
        hasImmediatePhysicalNetwork = true
        physicalNetworkAvailable = true
        DnsForwarder.onPrimaryCooldownChanged = null
        unregisterPhysicalNetworkCallback()
        VpnRustBridge.stop()
        tcpSessions.clear()
        readerThread?.interrupt()
        readerThread = null
        workerPool?.shutdownNow()
        workerPool = null
        synchronized(writeLock) {
            try {
                tunOutput?.close()
            } catch (_: IOException) {
            }
            tunOutput = null
            try {
                tunInterface?.close()
            } catch (_: IOException) {
            }
            tunInterface = null
        }
    }

    @Synchronized
    private fun stopVpn() {
        teardownTunnelResources()
        stopForeground(STOP_FOREGROUND_REMOVE)
        cancelOngoingNotification()
        stopSelf()
    }

    private fun runtimeDataDir(): String {
        val dir = File(filesDir, "adsinkdns_runtime")
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return dir.absolutePath
    }

    private fun recordDnsResponseAndMaybeNotify(dnsResp: ByteArray) {
        totalQueriesCount.incrementAndGet()
        if (isSinkholedResponse(dnsResp)) {
            blockedQueriesCount.incrementAndGet()
        }
        val now = System.currentTimeMillis()
        val prev = lastNotificationUpdateMs.get()
        if (now - prev >= 1500L && lastNotificationUpdateMs.compareAndSet(prev, now)) {
            if (notificationsEnabled && isRunning.get()) {
                updateOngoingNotification()
            }
            if (metricsEventSink != null) {
                emitMetricsSnapshotIfObserved()
            }
        }
    }

    private fun isSinkholedResponse(dnsResp: ByteArray): Boolean {
        return VpnNotificationPolicy.isSinkholedDnsResponse(dnsResp)
    }

    private fun writeVpnActiveMarker() {
        try {
            File(filesDir, "vpn_active.flag").writeText("1")
        } catch (_: IOException) {
        }
    }

    private fun clearVpnActiveMarker() {
        try {
            File(filesDir, "vpn_active.flag").delete()
        } catch (_: SecurityException) {
        }
    }

    private fun nextIpId(): Int {
        return ipIdGenerator.getAndIncrement() and 0xFFFF
    }

    private fun ipBytesToInt(ip: ByteArray): Int {
        return ((ip[0].toInt() and 0xFF) shl 24) or
            ((ip[1].toInt() and 0xFF) shl 16) or
            ((ip[2].toInt() and 0xFF) shl 8) or
            (ip[3].toInt() and 0xFF)
    }
}
