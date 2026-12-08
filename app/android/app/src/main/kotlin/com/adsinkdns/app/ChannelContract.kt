package com.adsinkdns.app

/**
 * Pure-Kotlin Flutter platform channel contract and single-flight consent/camera
 * state machines. Zero `android.*` imports so JVM unit tests execute directly.
 */
object ChannelContract {
    const val VPN_CHANNEL = "com.adsinkdns.app/vpn"
    const val VPN_METRICS_EVENT_CHANNEL = "com.adsinkdns.app/vpn_metrics"
    const val METHOD_START_VPN = "startVpn"
    const val METHOD_STOP_VPN = "stopVpn"
    const val METHOD_IS_VPN_ACTIVE = "isVpnActive"
    const val METHOD_RELOAD_VPN_CONFIG = "reloadVpnConfig"
    const val METHOD_SET_LAUNCH_AT_STARTUP = "setLaunchAtStartup"
    const val METHOD_IS_LAUNCH_AT_STARTUP_ENABLED = "isLaunchAtStartupEnabled"
    const val METHOD_GET_NATIVE_DESIRED_SHIELD_STATE = "getNativeDesiredShieldState"
    const val METHOD_REQUEST_NOTIFICATION_PERMISSION = "requestNotificationPermission"
    const val METHOD_SET_NOTIFICATIONS_ENABLED = "setNotificationsEnabled"
    const val METHOD_OPEN_EXTERNAL_URL = "openExternalUrl"
    const val METHOD_OPEN_VPN_SETTINGS = "openVpnSettings"
    const val METHOD_OPEN_BATTERY_SETTINGS = "openBatterySettings"
    const val METHOD_GET_KEEP_ALIVE_STATUS = "getKeepAliveStatus"
    const val METHOD_GET_PENDING_INTERRUPTION_CAUSE = "getPendingInterruptionCause"
    const val METHOD_GET_DATA_DIR = "getDataDir"
    const val EXTRA_RESTART_SHIELD = "com.adsinkdns.app.EXTRA_RESTART_SHIELD"
    const val ARG_ENABLED = "enabled"
    const val ARG_URL = "url"

    const val QR_CAMERA_CHANNEL = "com.adsinkdns.app/qr_camera"
    const val QR_CAMERA_FRAMES_EVENT_CHANNEL = "com.adsinkdns.app/qr_camera/frames"
    const val METHOD_IS_CAMERA_AVAILABLE = "isCameraAvailable"
    const val METHOD_HAS_CAMERA_PERMISSION = "hasCameraPermission"
    const val METHOD_REQUEST_CAMERA_PERMISSION = "requestCameraPermission"
    const val METHOD_START_LIVE_SCAN = "startLiveScan"
    const val METHOD_STOP_LIVE_SCAN = "stopLiveScan"
    const val METHOD_CAPTURE_QR_FRAME = "captureQrFrame"
    const val METHOD_SCAN_QR_CODE = "scanQrCode"

    const val ARG_INTERVAL_MS = "intervalMs"
    const val ARG_DNS_PORT = "dnsPort"

    const val EVENT_KEY_EVENT = "event"
    const val EVENT_FRAME = "frame"
    const val EVENT_CANCELLED = "cancelled"
    const val EVENT_ERROR = "error"
    const val EVENT_KEY_BYTES = "bytes"
    const val EVENT_KEY_WIDTH = "width"
    const val EVENT_KEY_HEIGHT = "height"
    const val EVENT_KEY_CODE = "code"
    const val EVENT_KEY_MESSAGE = "message"

    const val EXTRA_QR_MODE = "qr_mode"
    const val EXTRA_INTERVAL_MS = "interval_ms"
    const val EXTRA_QR_RESULT = "qr_result"
    const val MODE_LIVE = "live"
    const val MODE_SINGLE = "single"
    const val MODE_SCAN_TEXT = "scan_text"

    const val DEFAULT_FRAME_INTERVAL_MS = 350
    const val MIN_FRAME_INTERVAL_MS = 150
    const val MAX_FRAME_INTERVAL_MS = 2000

    const val REQUEST_CODE_VPN_PREPARE = 4101
    const val REQUEST_CODE_CAMERA_PERMISSION = 4102
    const val REQUEST_CODE_QR_CAPTURE = 4103
    const val REQUEST_CODE_NOTIFICATION_PERMISSION = 4104
    const val REQUEST_CODE_QR_SCAN = 4105

    fun clampFrameIntervalMs(requestedMs: Int?): Int {
        return (requestedMs ?: DEFAULT_FRAME_INTERVAL_MS)
            .coerceIn(MIN_FRAME_INTERVAL_MS, MAX_FRAME_INTERVAL_MS)
    }

    /**
     * Single-flight state machine for `VpnService.prepare(...)` consent flow.
     */
    class VpnConsentCoordinator {
        enum class StartAction {
            ALREADY_ACTIVE,
            LAUNCH_CONSENT_INTENT,
            START_SERVICE_IMMEDIATELY,
            REJECT_BUSY,
        }

        enum class SettingsAction {
            OPEN_SETTINGS_IMMEDIATELY,
            LAUNCH_CONSENT_INTENT,
            REJECT_BUSY,
        }

        enum class ActivityResultDecision {
            IGNORE_FOREIGN_REQUEST,
            CONSENT_GRANTED_START_SERVICE,
            CONSENT_GRANTED_OPEN_SETTINGS,
            CONSENT_DENIED,
        }

        private enum class PendingReason {
            NONE,
            START_SERVICE,
            OPEN_VPN_SETTINGS,
        }

        var hasPendingRequest: Boolean = false
            private set

        private var pendingReason: PendingReason = PendingReason.NONE

        @Synchronized
        fun onStartRequested(
            needsConsentDialog: Boolean,
            isAlreadyActive: Boolean,
        ): StartAction {
            if (hasPendingRequest) {
                return StartAction.REJECT_BUSY
            }
            if (isAlreadyActive) {
                return StartAction.ALREADY_ACTIVE
            }
            return if (needsConsentDialog) {
                hasPendingRequest = true
                pendingReason = PendingReason.START_SERVICE
                StartAction.LAUNCH_CONSENT_INTENT
            } else {
                StartAction.START_SERVICE_IMMEDIATELY
            }
        }

        @Synchronized
        fun onOpenVpnSettingsRequested(needsConsentDialog: Boolean): SettingsAction {
            if (hasPendingRequest) {
                return SettingsAction.REJECT_BUSY
            }
            return if (needsConsentDialog) {
                hasPendingRequest = true
                pendingReason = PendingReason.OPEN_VPN_SETTINGS
                SettingsAction.LAUNCH_CONSENT_INTENT
            } else {
                SettingsAction.OPEN_SETTINGS_IMMEDIATELY
            }
        }

        @Synchronized
        fun onActivityResult(
            requestCode: Int,
            isResultOk: Boolean,
        ): ActivityResultDecision {
            if (requestCode != REQUEST_CODE_VPN_PREPARE || !hasPendingRequest) {
                return ActivityResultDecision.IGNORE_FOREIGN_REQUEST
            }
            val reason = pendingReason
            hasPendingRequest = false
            pendingReason = PendingReason.NONE
            return if (!isResultOk) {
                ActivityResultDecision.CONSENT_DENIED
            } else if (reason == PendingReason.OPEN_VPN_SETTINGS) {
                ActivityResultDecision.CONSENT_GRANTED_OPEN_SETTINGS
            } else {
                ActivityResultDecision.CONSENT_GRANTED_START_SERVICE
            }
        }

        @Synchronized
        fun reset() {
            hasPendingRequest = false
            pendingReason = PendingReason.NONE
        }
    }

    /**
     * Single-flight state machine for camera permission, live scan, and single-shot QR capture.
     */
    class QrCameraCoordinator {
        enum class PermissionAction {
            ALREADY_GRANTED,
            LAUNCH_PERMISSION_REQUEST,
            REJECT_BUSY,
        }

        enum class PermissionResultDecision {
            IGNORE_FOREIGN_REQUEST,
            GRANTED,
            DENIED,
        }

        enum class LiveScanAction {
            LAUNCH_LIVE_SCAN,
            REQUEST_PERMISSION_FIRST,
            REJECT_CAMERA_UNAVAILABLE,
            REJECT_BUSY,
        }

        enum class CaptureAction {
            LAUNCH_CAPTURE,
            REQUEST_PERMISSION_FIRST,
            REJECT_CAMERA_UNAVAILABLE,
            REJECT_BUSY,
        }

        enum class CaptureResultDecision {
            IGNORE_FOREIGN_REQUEST,
            DELIVER_BYTES,
            CANCELLED,
            EMPTY_BYTES,
        }

        enum class ScanQrAction {
            LAUNCH_SCAN,
            REQUEST_PERMISSION_FIRST,
            REJECT_CAMERA_UNAVAILABLE,
            REJECT_BUSY,
        }

        enum class ScanQrResultDecision {
            IGNORE_FOREIGN_REQUEST,
            DELIVER_TEXT,
            CANCELLED,
            EMPTY_TEXT,
        }

        var hasPendingPermission: Boolean = false
            private set

        var hasPendingCapture: Boolean = false
            private set

        var hasPendingScanQr: Boolean = false
            private set

        var isLiveScanActive: Boolean = false
            private set

        @Synchronized
        fun onPermissionRequested(isAlreadyGranted: Boolean): PermissionAction {
            if (hasPendingPermission) {
                return PermissionAction.REJECT_BUSY
            }
            if (isAlreadyGranted) {
                return PermissionAction.ALREADY_GRANTED
            }
            hasPendingPermission = true
            return PermissionAction.LAUNCH_PERMISSION_REQUEST
        }

        @Synchronized
        fun onPermissionResult(
            requestCode: Int,
            granted: Boolean,
        ): PermissionResultDecision {
            if (requestCode != REQUEST_CODE_CAMERA_PERMISSION || !hasPendingPermission) {
                return PermissionResultDecision.IGNORE_FOREIGN_REQUEST
            }
            hasPendingPermission = false
            return if (granted) {
                PermissionResultDecision.GRANTED
            } else {
                PermissionResultDecision.DENIED
            }
        }

        @Synchronized
        fun onStartLiveScanRequested(
            cameraAvailable: Boolean,
            hasPermission: Boolean,
        ): LiveScanAction {
            if (!cameraAvailable) {
                return LiveScanAction.REJECT_CAMERA_UNAVAILABLE
            }
            if (hasPendingPermission || hasPendingCapture || hasPendingScanQr || isLiveScanActive) {
                return LiveScanAction.REJECT_BUSY
            }
            return if (hasPermission) {
                isLiveScanActive = true
                LiveScanAction.LAUNCH_LIVE_SCAN
            } else {
                hasPendingPermission = true
                LiveScanAction.REQUEST_PERMISSION_FIRST
            }
        }

        @Synchronized
        fun onPendingLiveScanPermissionGranted() {
            isLiveScanActive = true
        }

        @Synchronized
        fun onLiveScanEnded() {
            isLiveScanActive = false
        }

        @Synchronized
        fun onCaptureRequested(
            cameraAvailable: Boolean,
            hasPermission: Boolean,
        ): CaptureAction {
            if (!cameraAvailable) {
                return CaptureAction.REJECT_CAMERA_UNAVAILABLE
            }
            if (hasPendingPermission || hasPendingCapture || hasPendingScanQr || isLiveScanActive) {
                return CaptureAction.REJECT_BUSY
            }
            return if (hasPermission) {
                hasPendingCapture = true
                CaptureAction.LAUNCH_CAPTURE
            } else {
                hasPendingPermission = true
                CaptureAction.REQUEST_PERMISSION_FIRST
            }
        }

        @Synchronized
        fun onPendingCapturePermissionGranted() {
            hasPendingCapture = true
        }

        @Synchronized
        fun onCaptureActivityResult(
            requestCode: Int,
            isResultOk: Boolean,
            capturedBytes: ByteArray?,
        ): CaptureResultDecision {
            if (requestCode != REQUEST_CODE_QR_CAPTURE || !hasPendingCapture) {
                return CaptureResultDecision.IGNORE_FOREIGN_REQUEST
            }
            hasPendingCapture = false
            if (!isResultOk) {
                return CaptureResultDecision.CANCELLED
            }
            return if (capturedBytes != null && capturedBytes.isNotEmpty()) {
                CaptureResultDecision.DELIVER_BYTES
            } else {
                CaptureResultDecision.EMPTY_BYTES
            }
        }

        @Synchronized
        fun onScanQrRequested(
            cameraAvailable: Boolean,
            hasPermission: Boolean,
        ): ScanQrAction {
            if (!cameraAvailable) {
                return ScanQrAction.REJECT_CAMERA_UNAVAILABLE
            }
            if (hasPendingPermission || hasPendingCapture || hasPendingScanQr || isLiveScanActive) {
                return ScanQrAction.REJECT_BUSY
            }
            return if (hasPermission) {
                hasPendingScanQr = true
                ScanQrAction.LAUNCH_SCAN
            } else {
                hasPendingPermission = true
                ScanQrAction.REQUEST_PERMISSION_FIRST
            }
        }

        @Synchronized
        fun onPendingScanQrPermissionGranted() {
            hasPendingScanQr = true
        }

        @Synchronized
        fun onScanQrActivityResult(
            requestCode: Int,
            isResultOk: Boolean,
            decodedText: String?,
        ): ScanQrResultDecision {
            if (requestCode != REQUEST_CODE_QR_SCAN || !hasPendingScanQr) {
                return ScanQrResultDecision.IGNORE_FOREIGN_REQUEST
            }
            hasPendingScanQr = false
            if (!isResultOk) {
                return ScanQrResultDecision.CANCELLED
            }
            return if (!decodedText.isNullOrBlank()) {
                ScanQrResultDecision.DELIVER_TEXT
            } else {
                ScanQrResultDecision.EMPTY_TEXT
            }
        }

        @Synchronized
        fun reset() {
            hasPendingPermission = false
            hasPendingCapture = false
            hasPendingScanQr = false
            isLiveScanActive = false
        }
    }
}
