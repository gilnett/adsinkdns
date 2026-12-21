package com.adsinkdns.app.adsinkdns_app

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import androidx.core.content.FileProvider
import java.io.File
import com.adsinkdns.app.AdSinkDnsVpnService
import com.adsinkdns.app.BootAutoStartHelper
import com.adsinkdns.app.ChannelContract
import com.adsinkdns.app.DnsVpnPacketCodec
import com.adsinkdns.app.QrCameraSessionBridge
import com.adsinkdns.app.QrCaptureActivity
import com.adsinkdns.app.VpnNotificationPolicy
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {

    private val vpnConsentCoordinator = ChannelContract.VpnConsentCoordinator()
    private val qrCameraCoordinator = ChannelContract.QrCameraCoordinator()

    private var pendingVpnResult: MethodChannel.Result? = null
    private var pendingVpnDnsPort: Int = DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
    private var pendingNotificationPermResult: MethodChannel.Result? = null
    private var notificationsEnabled: Boolean = true
    private var isColdStartLaunch: Boolean = true
    private var pendingInterruptionMessage: String? = null
    private var restartShieldFromIntentPending: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AdSinkDnsVpnService.installUncaughtExceptionHandler(applicationContext)
        notificationsEnabled = BootAutoStartHelper.readState(filesDir).notificationsEnabled
        isColdStartLaunch = true
        handleRestartShieldIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleRestartShieldIntent(intent)
    }

    private fun handleRestartShieldIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(ChannelContract.EXTRA_RESTART_SHIELD, false) == true) {
            intent.removeExtra(ChannelContract.EXTRA_RESTART_SHIELD)
            restartShieldFromIntentPending = true
        }
    }

    private var pendingPermissionResult: MethodChannel.Result? = null
    private var pendingCaptureResult: MethodChannel.Result? = null
    private var pendingLiveScanResult: MethodChannel.Result? = null
    private var pendingQrScanResult: MethodChannel.Result? = null
    private var pendingLiveScanIntervalMs: Int = ChannelContract.DEFAULT_FRAME_INTERVAL_MS
    private var pendingSingleCaptureAfterPerm: Boolean = false
    private var pendingQrScanAfterPerm: Boolean = false

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            ChannelContract.VPN_CHANNEL,
        ).setMethodCallHandler { call, result ->
            handleVpnMethodCall(call, result)
        }

        EventChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            ChannelContract.VPN_METRICS_EVENT_CHANNEL,
        ).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                AdSinkDnsVpnService.setMetricsEventSink(events)
            }

            override fun onCancel(arguments: Any?) {
                AdSinkDnsVpnService.setMetricsEventSink(null)
            }
        })

        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            ChannelContract.QR_CAMERA_CHANNEL,
        ).setMethodCallHandler { call, result ->
            handleQrCameraMethodCall(call, result)
        }

        EventChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            ChannelContract.QR_CAMERA_FRAMES_EVENT_CHANNEL,
        ).setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                QrCameraSessionBridge.setEventSink(events)
            }

            override fun onCancel(arguments: Any?) {
                QrCameraSessionBridge.setEventSink(null)
            }
        })

        QrCameraSessionBridge.setOnLiveClosedCallback {
            qrCameraCoordinator.onLiveScanEnded()
        }
    }

    private fun handleVpnMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            ChannelContract.METHOD_START_VPN -> {
                val requestedPort = call.argument<Int>(ChannelContract.ARG_DNS_PORT)
                    ?: call.argument<Int>("dns_port")
                    ?: DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
                val dnsPort = if (requestedPort in 1..65535) {
                    requestedPort
                } else {
                    DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
                }

                val prepareIntent = VpnService.prepare(this)
                val action = vpnConsentCoordinator.onStartRequested(
                    needsConsentDialog = prepareIntent != null,
                    isAlreadyActive = isVpnActiveCrossProcess(),
                )

                when (action) {
                    ChannelContract.VpnConsentCoordinator.StartAction.REJECT_BUSY -> {
                        result.error(
                            "VPN_PREPARE_IN_PROGRESS",
                            "VPN consent dialog is already pending",
                            null,
                        )
                    }
                    ChannelContract.VpnConsentCoordinator.StartAction.ALREADY_ACTIVE -> {
                        AdSinkDnsVpnService.cancelAlertIfHealthy(this)
                        result.success(true)
                    }
                    ChannelContract.VpnConsentCoordinator.StartAction.START_SERVICE_IMMEDIATELY -> {
                        startVpnServiceWithResult(dnsPort, result)
                    }
                    ChannelContract.VpnConsentCoordinator.StartAction.LAUNCH_CONSENT_INTENT -> {
                        pendingVpnDnsPort = dnsPort
                        pendingVpnResult = result
                        try {
                            @Suppress("DEPRECATION")
                            startActivityForResult(
                                prepareIntent,
                                ChannelContract.REQUEST_CODE_VPN_PREPARE,
                            )
                        } catch (e: Exception) {
                            vpnConsentCoordinator.reset()
                            pendingVpnResult = null
                            result.error(
                                "VPN_PREPARE_FAILED",
                                e.message ?: "Unable to launch VPN consent dialog",
                                null,
                            )
                        }
                    }
                }
            }

            ChannelContract.METHOD_STOP_VPN -> {
                val stopIntent = Intent(this, AdSinkDnsVpnService::class.java).apply {
                    action = AdSinkDnsVpnService.ACTION_STOP
                }
                startService(stopIntent)
                result.success(true)
            }

            ChannelContract.METHOD_IS_VPN_ACTIVE -> {
                result.success(isVpnActiveCrossProcess())
            }

            ChannelContract.METHOD_RELOAD_VPN_CONFIG -> {
                if (isVpnActiveCrossProcess()) {
                    val reloadIntent = Intent(this, AdSinkDnsVpnService::class.java).apply {
                        action = AdSinkDnsVpnService.ACTION_RELOAD_CONFIG
                    }
                    try {
                        startService(reloadIntent)
                    } catch (_: Exception) {
                    }
                }
                result.success(true)
            }

            ChannelContract.METHOD_SET_LAUNCH_AT_STARTUP -> {
                val enabled = call.argument<Boolean>(ChannelContract.ARG_ENABLED) ?: false
                BootAutoStartHelper.updateState(filesDir) {
                    it.copy(launchAtStartup = enabled)
                }
                result.success(true)
            }

            ChannelContract.METHOD_IS_LAUNCH_AT_STARTUP_ENABLED -> {
                result.success(BootAutoStartHelper.readState(filesDir).launchAtStartup)
            }

            ChannelContract.METHOD_GET_NATIVE_DESIRED_SHIELD_STATE -> {
                result.success(BootAutoStartHelper.readState(filesDir).desiredShieldActive)
            }

            ChannelContract.METHOD_GET_DATA_DIR -> {
                result.success(filesDir.absolutePath)
            }

            ChannelContract.METHOD_REQUEST_NOTIFICATION_PERMISSION -> {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    result.success(true)
                    return
                }
                if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) {
                    result.success(true)
                    return
                }
                pendingNotificationPermResult?.success(false)
                pendingNotificationPermResult = result
                requestPermissions(
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    ChannelContract.REQUEST_CODE_NOTIFICATION_PERMISSION,
                )
            }

            ChannelContract.METHOD_SET_NOTIFICATIONS_ENABLED -> {
                val enabled = call.argument<Boolean>(ChannelContract.ARG_ENABLED) ?: true
                notificationsEnabled = enabled
                BootAutoStartHelper.updateState(filesDir) {
                    it.copy(notificationsEnabled = enabled)
                }
                if (isVpnActiveCrossProcess()) {
                    val intent = Intent(this, AdSinkDnsVpnService::class.java).apply {
                        action = AdSinkDnsVpnService.ACTION_SET_NOTIFICATIONS
                        putExtra(AdSinkDnsVpnService.EXTRA_NOTIFICATIONS_ENABLED, enabled)
                    }
                    startService(intent)
                } else if (!enabled) {
                    getSystemService(NotificationManager::class.java)
                        ?.cancel(VpnNotificationPolicy.ONGOING_NOTIFICATION_ID)
                }
                result.success(true)
            }

            ChannelContract.METHOD_OPEN_EXTERNAL_URL -> {
                val rawUrl = call.argument<String>(ChannelContract.ARG_URL)?.trim() ?: ""
                if (!rawUrl.startsWith("https://")) {
                    result.error("INVALID_URL", "Only https:// URLs are allowed", null)
                    return
                }
                try {
                    val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(rawUrl)).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    startActivity(viewIntent)
                    result.success(true)
                } catch (e: Exception) {
                    result.error("OPEN_URL_FAILED", e.message ?: "Failed to open URL", null)
                }
            }

            ChannelContract.METHOD_OPEN_VPN_SETTINGS -> {
                val prepareIntent = VpnService.prepare(this)
                when (vpnConsentCoordinator.onOpenVpnSettingsRequested(needsConsentDialog = prepareIntent != null)) {
                    ChannelContract.VpnConsentCoordinator.SettingsAction.REJECT_BUSY -> {
                        result.error(
                            "VPN_PREPARE_IN_PROGRESS",
                            "VPN consent dialog is already pending",
                            null,
                        )
                    }
                    ChannelContract.VpnConsentCoordinator.SettingsAction.OPEN_SETTINGS_IMMEDIATELY -> {
                        openAndroidVpnSettings(result)
                    }
                    ChannelContract.VpnConsentCoordinator.SettingsAction.LAUNCH_CONSENT_INTENT -> {
                        pendingVpnResult = result
                        try {
                            @Suppress("DEPRECATION")
                            startActivityForResult(
                                prepareIntent,
                                ChannelContract.REQUEST_CODE_VPN_PREPARE,
                            )
                        } catch (e: Exception) {
                            vpnConsentCoordinator.reset()
                            pendingVpnResult = null
                            result.error(
                                "VPN_PREPARE_FAILED",
                                e.message ?: "Unable to launch VPN consent dialog",
                                null,
                            )
                        }
                    }
                }
            }

            ChannelContract.METHOD_OPEN_BATTERY_SETTINGS -> {
                val detailsIntent = Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:$packageName"),
                ).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                try {
                    startActivity(detailsIntent)
                    result.success(true)
                } catch (e: Exception) {
                    result.error("OPEN_BATTERY_SETTINGS_FAILED", e.message ?: "Failed to open app settings", null)
                }
            }

            ChannelContract.METHOD_GET_KEEP_ALIVE_STATUS -> {
                val alwaysOnBySetting = try {
                    Settings.Secure.getString(contentResolver, "always_on_vpn_app") == packageName
                } catch (_: Exception) {
                    false
                }
                val alwaysOnByService = BootAutoStartHelper.readState(filesDir).alwaysOnVpnEnabled
                val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
                val batteryUnrestricted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    pm?.isIgnoringBatteryOptimizations(packageName) == true
                } else {
                    true
                }
                result.success(
                    mapOf(
                        "alwaysOnVpn" to (alwaysOnBySetting || alwaysOnByService),
                        "batteryUnrestricted" to batteryUnrestricted,
                    ),
                )
            }

            ChannelContract.METHOD_GET_PENDING_INTERRUPTION_CAUSE -> {
                val msg = pendingInterruptionMessage
                pendingInterruptionMessage = null
                result.success(msg)
            }

            "installApkUpdate" -> {
                val rawPath = call.argument<String>("apkPath")?.trim().orEmpty()
                installVerifiedApkUpdate(rawPath, result)
            }

            else -> result.notImplemented()
        }
    }

    private fun installVerifiedApkUpdate(rawPath: String, result: MethodChannel.Result) {
        if (rawPath.isEmpty()) {
            result.error("INVALID_APK_PATH", "APK path is empty", null)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !packageManager.canRequestPackageInstalls()
        ) {
            val settingsIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:$packageName"),
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            try {
                startActivity(settingsIntent)
            } catch (_: Exception) {}
            result.error(
                "INSTALL_PERMISSION_REQUIRED",
                "Allow installing unknown apps for AdSinkDNS, then retry",
                null,
            )
            return
        }
        try {
            val updatesDir = File(cacheDir, "updates").canonicalFile
            val apkFile = File(rawPath).canonicalFile
            if (!apkFile.path.startsWith(updatesDir.path + File.separator) || !apkFile.isFile) {
                result.error(
                    "INVALID_APK_PATH",
                    "APK must reside inside the verified updates cache directory",
                    null,
                )
                return
            }
            val apkUri = FileProvider.getUriForFile(
                this,
                "$packageName.update_provider",
                apkFile,
            )
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(apkUri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(installIntent)
            result.success(true)
        } catch (e: Exception) {
            result.error("INSTALL_APK_FAILED", "Could not launch APK installer: ${e.message}", null)
        }
    }

    private fun openAndroidVpnSettings(result: MethodChannel.Result?) {
        val vpnIntent = Intent(Settings.ACTION_VPN_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            startActivity(vpnIntent)
            result?.success(true)
        } catch (_: Exception) {
            try {
                val fallback = Intent(Settings.ACTION_WIRELESS_SETTINGS).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivity(fallback)
                result?.success(true)
            } catch (e: Exception) {
                result?.error("OPEN_VPN_SETTINGS_FAILED", e.message ?: "Failed to open VPN settings", null)
            }
        }
    }

    private fun isVpnActiveCrossProcess(): Boolean {
        return AdSinkDnsVpnService.isRunning.get()
    }

    private fun startVpnServiceWithResult(dnsPort: Int, result: MethodChannel.Result?) {
        val useForegroundStart = notificationsEnabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
        val intent = Intent(this, AdSinkDnsVpnService::class.java).apply {
            action = AdSinkDnsVpnService.ACTION_START
            putExtra(AdSinkDnsVpnService.EXTRA_DNS_PORT, dnsPort)
            putExtra(AdSinkDnsVpnService.EXTRA_NOTIFICATIONS_ENABLED, notificationsEnabled)
            putExtra(AdSinkDnsVpnService.EXTRA_STARTED_AS_FGS, useForegroundStart)
            putExtra(AdSinkDnsVpnService.EXTRA_FORCE_RESTART_ENGINE, true)
        }
        AdSinkDnsVpnService.isStarting.set(true)
        try {
            if (useForegroundStart) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
            result?.success(true)
        } catch (e: SecurityException) {
            AdSinkDnsVpnService.isStarting.set(false)
            result?.error("VPN_START_FAILED", e.message ?: "SecurityException starting VPN", null)
        } catch (e: IllegalStateException) {
            AdSinkDnsVpnService.isStarting.set(false)
            result?.error("VPN_START_FAILED", e.message ?: "IllegalStateException starting VPN", null)
        }
    }

    private fun handleQrCameraMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            ChannelContract.METHOD_SCAN_QR_CODE -> {
                val action = qrCameraCoordinator.onScanQrRequested(
                    cameraAvailable = isCameraHardwareAvailable(),
                    hasPermission = hasCameraPermissionGranted(),
                )
                when (action) {
                    ChannelContract.QrCameraCoordinator.ScanQrAction.REJECT_CAMERA_UNAVAILABLE -> {
                        result.error("CAMERA_UNAVAILABLE", "No camera available on device", null)
                    }
                    ChannelContract.QrCameraCoordinator.ScanQrAction.REJECT_BUSY -> {
                        result.error("CAMERA_BUSY", "QR scan or camera operation already active", null)
                    }
                    ChannelContract.QrCameraCoordinator.ScanQrAction.LAUNCH_SCAN -> {
                        launchQrTextScanActivity(result)
                    }
                    ChannelContract.QrCameraCoordinator.ScanQrAction.REQUEST_PERMISSION_FIRST -> {
                        pendingQrScanResult = result
                        pendingQrScanAfterPerm = true
                        requestPermissions(
                            arrayOf(Manifest.permission.CAMERA),
                            ChannelContract.REQUEST_CODE_CAMERA_PERMISSION,
                        )
                    }
                }
            }

            ChannelContract.METHOD_IS_CAMERA_AVAILABLE -> {
                result.success(isCameraHardwareAvailable())
            }

            ChannelContract.METHOD_HAS_CAMERA_PERMISSION -> {
                result.success(hasCameraPermissionGranted())
            }

            ChannelContract.METHOD_REQUEST_CAMERA_PERMISSION -> {
                when (qrCameraCoordinator.onPermissionRequested(hasCameraPermissionGranted())) {
                    ChannelContract.QrCameraCoordinator.PermissionAction.ALREADY_GRANTED -> {
                        result.success(true)
                    }
                    ChannelContract.QrCameraCoordinator.PermissionAction.REJECT_BUSY -> {
                        result.error(
                            "CAMERA_PERMISSION_IN_PROGRESS",
                            "Camera permission request already pending",
                            null,
                        )
                    }
                    ChannelContract.QrCameraCoordinator.PermissionAction.LAUNCH_PERMISSION_REQUEST -> {
                        pendingPermissionResult = result
                        pendingSingleCaptureAfterPerm = false
                        requestPermissions(
                            arrayOf(Manifest.permission.CAMERA),
                            ChannelContract.REQUEST_CODE_CAMERA_PERMISSION,
                        )
                    }
                }
            }

            ChannelContract.METHOD_START_LIVE_SCAN -> {
                val intervalMs = ChannelContract.clampFrameIntervalMs(
                    call.argument<Int>(ChannelContract.ARG_INTERVAL_MS),
                )
                val action = qrCameraCoordinator.onStartLiveScanRequested(
                    cameraAvailable = isCameraHardwareAvailable(),
                    hasPermission = hasCameraPermissionGranted(),
                )
                when (action) {
                    ChannelContract.QrCameraCoordinator.LiveScanAction.REJECT_CAMERA_UNAVAILABLE -> {
                        result.error("CAMERA_UNAVAILABLE", "No camera available on device", null)
                    }
                    ChannelContract.QrCameraCoordinator.LiveScanAction.REJECT_BUSY -> {
                        result.error("CAMERA_BUSY", "Camera scan or permission already active", null)
                    }
                    ChannelContract.QrCameraCoordinator.LiveScanAction.LAUNCH_LIVE_SCAN -> {
                        launchLiveQrActivity(intervalMs, result)
                    }
                    ChannelContract.QrCameraCoordinator.LiveScanAction.REQUEST_PERMISSION_FIRST -> {
                        pendingLiveScanIntervalMs = intervalMs
                        pendingLiveScanResult = result
                        pendingSingleCaptureAfterPerm = false
                        requestPermissions(
                            arrayOf(Manifest.permission.CAMERA),
                            ChannelContract.REQUEST_CODE_CAMERA_PERMISSION,
                        )
                    }
                }
            }

            ChannelContract.METHOD_STOP_LIVE_SCAN -> {
                QrCameraSessionBridge.requestCloseActiveActivity()
                qrCameraCoordinator.onLiveScanEnded()
                result.success(true)
            }

            ChannelContract.METHOD_CAPTURE_QR_FRAME -> {
                val action = qrCameraCoordinator.onCaptureRequested(
                    cameraAvailable = isCameraHardwareAvailable(),
                    hasPermission = hasCameraPermissionGranted(),
                )
                when (action) {
                    ChannelContract.QrCameraCoordinator.CaptureAction.REJECT_CAMERA_UNAVAILABLE -> {
                        result.error("CAMERA_UNAVAILABLE", "No camera available on device", null)
                    }
                    ChannelContract.QrCameraCoordinator.CaptureAction.REJECT_BUSY -> {
                        result.error("CAMERA_BUSY", "Camera capture or scan already active", null)
                    }
                    ChannelContract.QrCameraCoordinator.CaptureAction.LAUNCH_CAPTURE -> {
                        launchSingleCaptureActivity(result)
                    }
                    ChannelContract.QrCameraCoordinator.CaptureAction.REQUEST_PERMISSION_FIRST -> {
                        pendingCaptureResult = result
                        pendingSingleCaptureAfterPerm = true
                        requestPermissions(
                            arrayOf(Manifest.permission.CAMERA),
                            ChannelContract.REQUEST_CODE_CAMERA_PERMISSION,
                        )
                    }
                }
            }

            else -> result.notImplemented()
        }
    }

    private fun launchQrTextScanActivity(result: MethodChannel.Result) {
        pendingQrScanResult = result
        val intent = Intent(this, QrCaptureActivity::class.java).apply {
            putExtra(ChannelContract.EXTRA_QR_MODE, ChannelContract.MODE_SCAN_TEXT)
        }
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, ChannelContract.REQUEST_CODE_QR_SCAN)
        } catch (e: Exception) {
            pendingQrScanResult = null
            qrCameraCoordinator.reset()
            result.error("CAMERA_LAUNCH_FAILED", e.message ?: "Unable to launch QR scanner", null)
        }
    }

    private fun launchLiveQrActivity(intervalMs: Int, result: MethodChannel.Result) {
        val intent = Intent(this, QrCaptureActivity::class.java).apply {
            putExtra(ChannelContract.EXTRA_QR_MODE, ChannelContract.MODE_LIVE)
            putExtra(ChannelContract.EXTRA_INTERVAL_MS, intervalMs)
        }
        try {
            startActivity(intent)
            result.success(true)
        } catch (e: Exception) {
            qrCameraCoordinator.onLiveScanEnded()
            result.error("CAMERA_LAUNCH_FAILED", e.message ?: "Unable to launch QR camera", null)
        }
    }

    private fun launchSingleCaptureActivity(result: MethodChannel.Result) {
        QrCameraSessionBridge.setSingleCaptureBytes(null)
        pendingCaptureResult = result
        val intent = Intent(this, QrCaptureActivity::class.java).apply {
            putExtra(ChannelContract.EXTRA_QR_MODE, ChannelContract.MODE_SINGLE)
        }
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(intent, ChannelContract.REQUEST_CODE_QR_CAPTURE)
        } catch (e: Exception) {
            pendingCaptureResult = null
            qrCameraCoordinator.reset()
            result.error("CAMERA_LAUNCH_FAILED", e.message ?: "Unable to launch QR capture", null)
        }
    }

    private fun isCameraHardwareAvailable(): Boolean {
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            return false
        }
        val manager = getSystemService(Context.CAMERA_SERVICE) as? CameraManager ?: return false
        return try {
            manager.cameraIdList.isNotEmpty()
        } catch (_: CameraAccessException) {
            false
        }
    }

    private fun hasCameraPermissionGranted(): Boolean {
        return checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val isOk = resultCode == Activity.RESULT_OK

        when (vpnConsentCoordinator.onActivityResult(requestCode, isOk)) {
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.CONSENT_GRANTED_START_SERVICE -> {
                val pending = pendingVpnResult
                pendingVpnResult = null
                startVpnServiceWithResult(pendingVpnDnsPort, pending)
                return
            }
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.CONSENT_GRANTED_OPEN_SETTINGS -> {
                val pending = pendingVpnResult
                pendingVpnResult = null
                openAndroidVpnSettings(pending)
                return
            }
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.CONSENT_DENIED -> {
                val pending = pendingVpnResult
                pendingVpnResult = null
                pending?.success(false)
                return
            }
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.IGNORE_FOREIGN_REQUEST -> Unit
        }

        val scannedText = if (requestCode == ChannelContract.REQUEST_CODE_QR_SCAN) {
            data?.getStringExtra(ChannelContract.EXTRA_QR_RESULT)
        } else {
            null
        }
        when (qrCameraCoordinator.onScanQrActivityResult(requestCode, isOk, scannedText)) {
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.DELIVER_TEXT -> {
                val pending = pendingQrScanResult
                pendingQrScanResult = null
                pending?.success(scannedText)
                return
            }
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.CANCELLED,
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.EMPTY_TEXT -> {
                val pending = pendingQrScanResult
                pendingQrScanResult = null
                pending?.success(null)
                return
            }
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.IGNORE_FOREIGN_REQUEST -> Unit
        }

        val capturedBytes = if (requestCode == ChannelContract.REQUEST_CODE_QR_CAPTURE) {
            QrCameraSessionBridge.consumeSingleCaptureBytes()
        } else {
            null
        }
        when (qrCameraCoordinator.onCaptureActivityResult(requestCode, isOk, capturedBytes)) {
            ChannelContract.QrCameraCoordinator.CaptureResultDecision.DELIVER_BYTES -> {
                val pending = pendingCaptureResult
                pendingCaptureResult = null
                pending?.success(capturedBytes)
                return
            }
            ChannelContract.QrCameraCoordinator.CaptureResultDecision.CANCELLED,
            ChannelContract.QrCameraCoordinator.CaptureResultDecision.EMPTY_BYTES -> {
                val pending = pendingCaptureResult
                pendingCaptureResult = null
                pending?.success(null)
                return
            }
            ChannelContract.QrCameraCoordinator.CaptureResultDecision.IGNORE_FOREIGN_REQUEST -> Unit
        }

        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
        if (requestCode == ChannelContract.REQUEST_CODE_NOTIFICATION_PERMISSION) {
            val res = pendingNotificationPermResult
            pendingNotificationPermResult = null
            res?.success(granted)
            return
        }
        when (qrCameraCoordinator.onPermissionResult(requestCode, granted)) {
            ChannelContract.QrCameraCoordinator.PermissionResultDecision.GRANTED -> {
                val permRes = pendingPermissionResult
                pendingPermissionResult = null
                permRes?.success(true)

                val liveRes = pendingLiveScanResult
                pendingLiveScanResult = null
                if (liveRes != null) {
                    qrCameraCoordinator.onPendingLiveScanPermissionGranted()
                    launchLiveQrActivity(pendingLiveScanIntervalMs, liveRes)
                }

                val scanRes = pendingQrScanResult
                if (pendingQrScanAfterPerm && scanRes != null) {
                    pendingQrScanAfterPerm = false
                    pendingQrScanResult = null
                    qrCameraCoordinator.onPendingScanQrPermissionGranted()
                    launchQrTextScanActivity(scanRes)
                }

                val capRes = pendingCaptureResult
                if (pendingSingleCaptureAfterPerm && capRes != null) {
                    pendingSingleCaptureAfterPerm = false
                    qrCameraCoordinator.onPendingCapturePermissionGranted()
                    launchSingleCaptureActivity(capRes)
                }
                return
            }
            ChannelContract.QrCameraCoordinator.PermissionResultDecision.DENIED -> {
                val permRes = pendingPermissionResult
                pendingPermissionResult = null
                permRes?.success(false)

                val liveRes = pendingLiveScanResult
                pendingLiveScanResult = null
                liveRes?.success(false)

                val scanRes = pendingQrScanResult
                if (pendingQrScanAfterPerm && scanRes != null) {
                    pendingQrScanAfterPerm = false
                    pendingQrScanResult = null
                    scanRes.error("CAMERA_PERMISSION_DENIED", "Camera permission was denied", null)
                }

                val capRes = pendingCaptureResult
                if (pendingSingleCaptureAfterPerm && capRes != null) {
                    pendingSingleCaptureAfterPerm = false
                    pendingCaptureResult = null
                    capRes.success(null)
                }
                return
            }
            ChannelContract.QrCameraCoordinator.PermissionResultDecision.IGNORE_FOREIGN_REQUEST -> Unit
        }

        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    override fun onResume() {
        super.onResume()
        if (restartShieldFromIntentPending) {
            restartShieldFromIntentPending = false
            isColdStartLaunch = false
            triggerRestartShieldFromAlertIntent()
            return
        }
        reconcileStaleVpnNotification()
        isColdStartLaunch = false
    }

    private fun triggerRestartShieldFromAlertIntent() {
        val state = BootAutoStartHelper.readState(filesDir)
        notificationsEnabled = state.notificationsEnabled
        val prepareIntent = try {
            VpnService.prepare(this)
        } catch (_: Exception) {
            null
        }
        if (prepareIntent == null) {
            startVpnServiceWithResult(state.dnsPort, null)
            return
        }
        val action = vpnConsentCoordinator.onStartRequested(
            needsConsentDialog = true,
            isAlreadyActive = isVpnActiveCrossProcess(),
        )
        if (action == ChannelContract.VpnConsentCoordinator.StartAction.LAUNCH_CONSENT_INTENT) {
            pendingVpnDnsPort = state.dnsPort
            pendingVpnResult = null
            try {
                @Suppress("DEPRECATION")
                startActivityForResult(prepareIntent, ChannelContract.REQUEST_CODE_VPN_PREPARE)
            } catch (_: Exception) {
                vpnConsentCoordinator.reset()
            }
        }
    }

    private fun detectUnhandledExitCause(
        lastHandledExitTimestamp: Long,
    ): Pair<VpnNotificationPolicy.TerminationCause, Long>? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return null
        }
        return try {
            val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return null
            val reasons = am.getHistoricalProcessExitReasons(packageName, 0, 5)
            val exitInfo = reasons.firstOrNull {
                it.processName == packageName || it.processName.endsWith(":vpn")
            } ?: return null
            if (exitInfo.timestamp <= lastHandledExitTimestamp) {
                return null
            }
            val cause = VpnNotificationPolicy.classifyExitReason(exitInfo.reason, exitInfo.description)
            Pair(cause, exitInfo.timestamp)
        } catch (_: Exception) {
            null
        }
    }

    private fun reconcileStaleVpnNotification() {
        try {
            val state = BootAutoStartHelper.readState(filesDir)
            val hasConsent = try {
                VpnService.prepare(this) == null
            } catch (_: Exception) {
                false
            }
            val detected = if (!isVpnActiveCrossProcess() && state.desiredShieldActive) {
                detectUnhandledExitCause(state.lastHandledExitTimestamp)
            } else {
                null
            }
            val cause = detected?.first ?: VpnNotificationPolicy.TerminationCause.UNKNOWN_SYSTEM_KILL
            val alert = VpnNotificationPolicy.buildInterruptedAlertDecision(
                cause = cause,
                desiredShieldActive = state.desiredShieldActive,
            )
            val plan = VpnNotificationPolicy.evaluateColdStartReconciliation(
                isColdStartLaunch = isColdStartLaunch,
                desiredShieldActive = state.desiredShieldActive,
                vpnTransportActive = isVpnActiveCrossProcess(),
                vpnStartInFlight = AdSinkDnsVpnService.isStarting.get(),
                hasConsent = hasConsent,
                hasLiveDegradedCause = AdSinkDnsVpnService.hasLiveDegradedCause(),
                interruptionMessage = if (alert.shouldNotify) alert.message else null,
            )
            if (plan.shouldCancelZombieOngoing41001) {
                try {
                    stopService(Intent(this, AdSinkDnsVpnService::class.java))
                } catch (_: Exception) {
                }
                getSystemService(NotificationManager::class.java)
                    ?.cancel(VpnNotificationPolicy.ONGOING_NOTIFICATION_ID)
            }
            if (plan.shouldCancelStaleAlert41002) {
                AdSinkDnsVpnService.cancelAlertIfHealthy(this)
            }
            if (detected != null && (plan.shouldPostAlert41002Now || plan.pendingBannerMessage != null)) {
                BootAutoStartHelper.updateState(filesDir) {
                    it.copy(lastHandledExitTimestamp = detected.second)
                }
            }
            if (plan.shouldPostAlert41002Now && alert.shouldNotify) {
                AdSinkDnsVpnService.showProtectionInterruptedAlert(
                    context = this,
                    title = alert.title,
                    message = alert.message,
                    dnsPort = state.dnsPort,
                    notificationsEnabled = state.notificationsEnabled,
                    cause = cause,
                    showRestartAction = alert.showRestartAction,
                    cancelOngoing = alert.shouldCancelOngoingNotification,
                )
            } else {
                pendingInterruptionMessage = plan.pendingBannerMessage
            }
        } catch (_: Exception) {
        }
    }

    override fun onDestroy() {
        AdSinkDnsVpnService.setMetricsEventSink(null)
        QrCameraSessionBridge.setOnLiveClosedCallback(null)
        QrCameraSessionBridge.setEventSink(null)
        vpnConsentCoordinator.reset()
        qrCameraCoordinator.reset()
        super.onDestroy()
    }
}
