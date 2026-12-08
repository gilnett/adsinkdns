package com.adsinkdns.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ChannelContractTest {

    @Test
    fun channelAndMethodNamesMatchContract() {
        assertEquals("com.adsinkdns.app/vpn", ChannelContract.VPN_CHANNEL)
        assertEquals("startVpn", ChannelContract.METHOD_START_VPN)
        assertEquals("stopVpn", ChannelContract.METHOD_STOP_VPN)
        assertEquals("isVpnActive", ChannelContract.METHOD_IS_VPN_ACTIVE)
        assertEquals("openVpnSettings", ChannelContract.METHOD_OPEN_VPN_SETTINGS)

        assertEquals("com.adsinkdns.app/qr_camera", ChannelContract.QR_CAMERA_CHANNEL)
        assertEquals("com.adsinkdns.app/qr_camera/frames", ChannelContract.QR_CAMERA_FRAMES_EVENT_CHANNEL)
        assertEquals("isCameraAvailable", ChannelContract.METHOD_IS_CAMERA_AVAILABLE)
        assertEquals("hasCameraPermission", ChannelContract.METHOD_HAS_CAMERA_PERMISSION)
        assertEquals("requestCameraPermission", ChannelContract.METHOD_REQUEST_CAMERA_PERMISSION)
        assertEquals("startLiveScan", ChannelContract.METHOD_START_LIVE_SCAN)
        assertEquals("stopLiveScan", ChannelContract.METHOD_STOP_LIVE_SCAN)
        assertEquals("captureQrFrame", ChannelContract.METHOD_CAPTURE_QR_FRAME)
        assertEquals("scanQrCode", ChannelContract.METHOD_SCAN_QR_CODE)
        assertEquals("qr_result", ChannelContract.EXTRA_QR_RESULT)
        assertEquals("scan_text", ChannelContract.MODE_SCAN_TEXT)
        assertEquals(4105, ChannelContract.REQUEST_CODE_QR_SCAN)
    }

    @Test
    fun clampFrameIntervalBoundsCorrectly() {
        assertEquals(350, ChannelContract.clampFrameIntervalMs(null))
        assertEquals(150, ChannelContract.clampFrameIntervalMs(10))
        assertEquals(2000, ChannelContract.clampFrameIntervalMs(9999))
        assertEquals(500, ChannelContract.clampFrameIntervalMs(500))
    }

    @Test
    fun vpnConsentCoordinatorTransitionsSingleFlightSafely() {
        val coordinator = ChannelContract.VpnConsentCoordinator()

        assertEquals(
            ChannelContract.VpnConsentCoordinator.StartAction.ALREADY_ACTIVE,
            coordinator.onStartRequested(needsConsentDialog = false, isAlreadyActive = true),
        )
        assertFalse(coordinator.hasPendingRequest)

        assertEquals(
            ChannelContract.VpnConsentCoordinator.StartAction.START_SERVICE_IMMEDIATELY,
            coordinator.onStartRequested(needsConsentDialog = false, isAlreadyActive = false),
        )
        assertFalse(coordinator.hasPendingRequest)

        assertEquals(
            ChannelContract.VpnConsentCoordinator.StartAction.LAUNCH_CONSENT_INTENT,
            coordinator.onStartRequested(needsConsentDialog = true, isAlreadyActive = false),
        )
        assertTrue(coordinator.hasPendingRequest)

        // Duplicate tap while consent dialog is open must be rejected cleanly
        assertEquals(
            ChannelContract.VpnConsentCoordinator.StartAction.REJECT_BUSY,
            coordinator.onStartRequested(needsConsentDialog = true, isAlreadyActive = false),
        )

        // Foreign request code must be ignored without clearing pending consent
        assertEquals(
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.IGNORE_FOREIGN_REQUEST,
            coordinator.onActivityResult(requestCode = 9999, isResultOk = true),
        )
        assertTrue(coordinator.hasPendingRequest)

        // Denying consent clears pending lock so user can retry
        assertEquals(
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.CONSENT_DENIED,
            coordinator.onActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_VPN_PREPARE,
                isResultOk = false,
            ),
        )
        assertFalse(coordinator.hasPendingRequest)

        // Retry and approve
        assertEquals(
            ChannelContract.VpnConsentCoordinator.StartAction.LAUNCH_CONSENT_INTENT,
            coordinator.onStartRequested(needsConsentDialog = true, isAlreadyActive = false),
        )
        assertEquals(
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.CONSENT_GRANTED_START_SERVICE,
            coordinator.onActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_VPN_PREPARE,
                isResultOk = true,
            ),
        )
        assertFalse(coordinator.hasPendingRequest)
    }

    @Test
    fun vpnConsentCoordinatorHandlesOpenVpnSettingsFlow() {
        val coordinator = ChannelContract.VpnConsentCoordinator()

        assertEquals(
            ChannelContract.VpnConsentCoordinator.SettingsAction.OPEN_SETTINGS_IMMEDIATELY,
            coordinator.onOpenVpnSettingsRequested(needsConsentDialog = false),
        )
        assertFalse(coordinator.hasPendingRequest)

        assertEquals(
            ChannelContract.VpnConsentCoordinator.SettingsAction.LAUNCH_CONSENT_INTENT,
            coordinator.onOpenVpnSettingsRequested(needsConsentDialog = true),
        )
        assertTrue(coordinator.hasPendingRequest)

        // Duplicate settings or start request while consent dialog is open must be rejected cleanly
        assertEquals(
            ChannelContract.VpnConsentCoordinator.SettingsAction.REJECT_BUSY,
            coordinator.onOpenVpnSettingsRequested(needsConsentDialog = true),
        )
        assertEquals(
            ChannelContract.VpnConsentCoordinator.StartAction.REJECT_BUSY,
            coordinator.onStartRequested(needsConsentDialog = false, isAlreadyActive = false),
        )

        // Foreign request code must be ignored without clearing pending consent
        assertEquals(
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.IGNORE_FOREIGN_REQUEST,
            coordinator.onActivityResult(requestCode = 9999, isResultOk = true),
        )
        assertTrue(coordinator.hasPendingRequest)

        // Denying consent clears pending lock so user can retry
        assertEquals(
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.CONSENT_DENIED,
            coordinator.onActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_VPN_PREPARE,
                isResultOk = false,
            ),
        )
        assertFalse(coordinator.hasPendingRequest)

        // Re-requesting and approving opens VPN settings without starting the VPN service
        assertEquals(
            ChannelContract.VpnConsentCoordinator.SettingsAction.LAUNCH_CONSENT_INTENT,
            coordinator.onOpenVpnSettingsRequested(needsConsentDialog = true),
        )
        assertEquals(
            ChannelContract.VpnConsentCoordinator.ActivityResultDecision.CONSENT_GRANTED_OPEN_SETTINGS,
            coordinator.onActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_VPN_PREPARE,
                isResultOk = true,
            ),
        )
        assertFalse(coordinator.hasPendingRequest)
    }

    @Test
    fun qrCameraCoordinatorHandlesPermissionsLiveScanAndSingleCapture() {
        val coordinator = ChannelContract.QrCameraCoordinator()

        assertEquals(
            ChannelContract.QrCameraCoordinator.PermissionAction.ALREADY_GRANTED,
            coordinator.onPermissionRequested(isAlreadyGranted = true),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.PermissionAction.LAUNCH_PERMISSION_REQUEST,
            coordinator.onPermissionRequested(isAlreadyGranted = false),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.PermissionAction.REJECT_BUSY,
            coordinator.onPermissionRequested(isAlreadyGranted = false),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.PermissionResultDecision.IGNORE_FOREIGN_REQUEST,
            coordinator.onPermissionResult(requestCode = 1, granted = true),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.PermissionResultDecision.DENIED,
            coordinator.onPermissionResult(
                requestCode = ChannelContract.REQUEST_CODE_CAMERA_PERMISSION,
                granted = false,
            ),
        )
        assertFalse(coordinator.hasPendingPermission)

        // Live scan when no camera
        assertEquals(
            ChannelContract.QrCameraCoordinator.LiveScanAction.REJECT_CAMERA_UNAVAILABLE,
            coordinator.onStartLiveScanRequested(cameraAvailable = false, hasPermission = true),
        )

        // Live scan with permission
        assertEquals(
            ChannelContract.QrCameraCoordinator.LiveScanAction.LAUNCH_LIVE_SCAN,
            coordinator.onStartLiveScanRequested(cameraAvailable = true, hasPermission = true),
        )
        assertTrue(coordinator.isLiveScanActive)
        assertEquals(
            ChannelContract.QrCameraCoordinator.CaptureAction.REJECT_BUSY,
            coordinator.onCaptureRequested(cameraAvailable = true, hasPermission = true),
        )
        coordinator.onLiveScanEnded()
        assertFalse(coordinator.isLiveScanActive)

        // Single-shot capture flow
        assertEquals(
            ChannelContract.QrCameraCoordinator.CaptureAction.LAUNCH_CAPTURE,
            coordinator.onCaptureRequested(cameraAvailable = true, hasPermission = true),
        )
        assertTrue(coordinator.hasPendingCapture)
        assertEquals(
            ChannelContract.QrCameraCoordinator.CaptureResultDecision.DELIVER_BYTES,
            coordinator.onCaptureActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_QR_CAPTURE,
                isResultOk = true,
                capturedBytes = byteArrayOf(1, 2, 3),
            ),
        )
        assertFalse(coordinator.hasPendingCapture)

        // Cancelled & empty bytes handling
        coordinator.onCaptureRequested(cameraAvailable = true, hasPermission = true)
        assertEquals(
            ChannelContract.QrCameraCoordinator.CaptureResultDecision.CANCELLED,
            coordinator.onCaptureActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_QR_CAPTURE,
                isResultOk = false,
                capturedBytes = null,
            ),
        )

        coordinator.onCaptureRequested(cameraAvailable = true, hasPermission = true)
        assertEquals(
            ChannelContract.QrCameraCoordinator.CaptureResultDecision.EMPTY_BYTES,
            coordinator.onCaptureActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_QR_CAPTURE,
                isResultOk = true,
                capturedBytes = ByteArray(0),
            ),
        )
        assertFalse(coordinator.hasPendingCapture)
    }

    @Test
    fun extra_restart_shield_and_metrics_channel_constants_are_stable() {
        assertEquals("com.adsinkdns.app/vpn_metrics", ChannelContract.VPN_METRICS_EVENT_CHANNEL)
        assertEquals("com.adsinkdns.app.EXTRA_RESTART_SHIELD", ChannelContract.EXTRA_RESTART_SHIELD)
        assertEquals("getPendingInterruptionCause", ChannelContract.METHOD_GET_PENDING_INTERRUPTION_CAUSE)
    }

    @Test
    fun qrCameraCoordinatorHandlesScanQrTextFlow() {
        val coordinator = ChannelContract.QrCameraCoordinator()

        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrAction.REJECT_CAMERA_UNAVAILABLE,
            coordinator.onScanQrRequested(cameraAvailable = false, hasPermission = true),
        )

        // Missing permission -> request permission -> denied clears lock
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrAction.REQUEST_PERMISSION_FIRST,
            coordinator.onScanQrRequested(cameraAvailable = true, hasPermission = false),
        )
        assertTrue(coordinator.hasPendingPermission)
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrAction.REJECT_BUSY,
            coordinator.onScanQrRequested(cameraAvailable = true, hasPermission = false),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.PermissionResultDecision.DENIED,
            coordinator.onPermissionResult(
                requestCode = ChannelContract.REQUEST_CODE_CAMERA_PERMISSION,
                granted = false,
            ),
        )
        assertFalse(coordinator.hasPendingPermission)

        // Retry permission -> granted -> launch scan
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrAction.REQUEST_PERMISSION_FIRST,
            coordinator.onScanQrRequested(cameraAvailable = true, hasPermission = false),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.PermissionResultDecision.GRANTED,
            coordinator.onPermissionResult(
                requestCode = ChannelContract.REQUEST_CODE_CAMERA_PERMISSION,
                granted = true,
            ),
        )
        coordinator.onPendingScanQrPermissionGranted()
        assertTrue(coordinator.hasPendingScanQr)

        // Double tap while scanner activity is open -> busy
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrAction.REJECT_BUSY,
            coordinator.onScanQrRequested(cameraAvailable = true, hasPermission = true),
        )

        // Foreign request code ignored without clearing lock
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.IGNORE_FOREIGN_REQUEST,
            coordinator.onScanQrActivityResult(requestCode = 9999, isResultOk = true, decodedText = "PS1:F=1"),
        )
        assertTrue(coordinator.hasPendingScanQr)

        // Valid QR text delivered
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.DELIVER_TEXT,
            coordinator.onScanQrActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_QR_SCAN,
                isResultOk = true,
                decodedText = "PS1:F=1,2;TH=DARK",
            ),
        )
        assertFalse(coordinator.hasPendingScanQr)

        // Cancelled & blank text handling
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrAction.LAUNCH_SCAN,
            coordinator.onScanQrRequested(cameraAvailable = true, hasPermission = true),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.CANCELLED,
            coordinator.onScanQrActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_QR_SCAN,
                isResultOk = false,
                decodedText = null,
            ),
        )

        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrAction.LAUNCH_SCAN,
            coordinator.onScanQrRequested(cameraAvailable = true, hasPermission = true),
        )
        assertEquals(
            ChannelContract.QrCameraCoordinator.ScanQrResultDecision.EMPTY_TEXT,
            coordinator.onScanQrActivityResult(
                requestCode = ChannelContract.REQUEST_CODE_QR_SCAN,
                isResultOk = true,
                decodedText = "   ",
            ),
        )
        assertFalse(coordinator.hasPendingScanQr)
    }
}
