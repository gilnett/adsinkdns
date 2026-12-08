package com.adsinkdns.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.SurfaceTexture
import android.graphics.YuvImage
import android.graphics.drawable.GradientDrawable
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.Image
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs

/**
 * Pure AOSP Camera2 QR capture activity (Zero-GMS, Zero-CameraX).
 * Streams luma-only NV21 -> JPEG (~640x480, quality 80) frames via
 * [QrCameraSessionBridge] for Rust `rqrr` decoding, or returns a single-shot frame.
 */
class QrCaptureActivity : Activity() {

    private lateinit var textureView: TextureView
    private lateinit var statusLabel: TextView
    private lateinit var captureButton: Button

    private var mode: String = ChannelContract.MODE_LIVE
    private var intervalMs: Int = ChannelContract.DEFAULT_FRAME_INTERVAL_MS

    private var cameraManager: CameraManager? = null
    private var cameraId: String? = null
    private var previewSize: Size = Size(640, 480)
    private var sensorOrientation: Int = 90

    private var backgroundThread: HandlerThread? = null
    private var backgroundHandler: Handler? = null
    private var encoderThread: HandlerThread? = null
    private var encoderHandler: Handler? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null

    private var lastFrameEmitMs: Long = 0L
    private val captureNowRequested = AtomicBoolean(false)
    private val isEncodingFrame = AtomicBoolean(false)
    private val completionDispatched = AtomicBoolean(false)
    private val closedByUser = AtomicBoolean(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        QrCameraSessionBridge.registerActiveActivity(this)

        mode = intent?.getStringExtra(ChannelContract.EXTRA_QR_MODE) ?: ChannelContract.MODE_LIVE
        intervalMs = ChannelContract.clampFrameIntervalMs(
            intent?.getIntExtra(ChannelContract.EXTRA_INTERVAL_MS, ChannelContract.DEFAULT_FRAME_INTERVAL_MS),
        )

        setupDarkViewfinderUi()
    }

    private fun setupDarkViewfinderUi() {
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0C0E11"))
        }

        textureView = TextureView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }
        root.addView(textureView)

        val overlay = ViewfinderOverlayView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }
        root.addView(overlay)

        val topPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(20), dp(36), dp(20), dp(12))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            )
        }

        val titleText = TextView(this).apply {
            text = "Scan PC Config QR"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            gravity = Gravity.CENTER
        }
        topPanel.addView(titleText)

        statusLabel = TextView(this).apply {
            text = if (mode == ChannelContract.MODE_LIVE) {
                "Point at the PC QR code — scanning automatically"
            } else {
                "Align PC QR code and tap Capture"
            }
            setTextColor(Color.parseColor("#A0AAB8"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            gravity = Gravity.CENTER
            setPadding(0, dp(6), 0, 0)
        }
        topPanel.addView(statusLabel)
        root.addView(topPanel)

        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(20), dp(16), dp(20), dp(32))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            )
        }

        val cancelButton = Button(this).apply {
            text = "Cancel"
            setTextColor(Color.WHITE)
            isAllCaps = false
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#181B20"))
                setStroke(dp(1), Color.parseColor("#343B46"))
                cornerRadius = dp(24).toFloat()
            }
            setPadding(dp(24), dp(12), dp(24), dp(12))
            setOnClickListener {
                cancelAndFinish()
            }
        }
        bottomBar.addView(
            cancelButton,
            LinearLayout.LayoutParams(
                0,
                LinearLayout.LayoutParams.WRAP_CONTENT,
                1f,
            ).apply {
                marginEnd = if (mode == ChannelContract.MODE_LIVE) 0 else dp(12)
            },
        )

        captureButton = Button(this).apply {
            text = "Capture"
            setTextColor(Color.parseColor("#0C0E11"))
            isAllCaps = false
            visibility = if (mode == ChannelContract.MODE_LIVE) View.GONE else View.VISIBLE
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#28C752"))
                cornerRadius = dp(24).toFloat()
            }
            setPadding(dp(24), dp(12), dp(24), dp(12))
            setOnClickListener {
                captureNowRequested.set(true)
            }
        }
        if (mode != ChannelContract.MODE_LIVE) {
            bottomBar.addView(
                captureButton,
                LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    1f,
                ),
            )
        }

        root.addView(bottomBar)
        setContentView(root)
    }

    override fun onResume() {
        super.onResume()
        startBackgroundThread()
        if (textureView.isAvailable) {
            openCamera(textureView.width, textureView.height)
        } else {
            textureView.surfaceTextureListener = surfaceTextureListener
        }
    }

    override fun onPause() {
        closeCamera()
        stopBackgroundThread()
        super.onPause()
    }

    override fun onDestroy() {
        QrCameraSessionBridge.unregisterActiveActivity(this)
        if (!completionDispatched.getAndSet(true)) {
            if (mode == ChannelContract.MODE_LIVE) {
                if (closedByUser.get()) {
                    QrCameraSessionBridge.emitCancelled()
                } else {
                    QrCameraSessionBridge.emitClosedSilently()
                }
            }
        }
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        cancelAndFinish()
    }

    private fun cancelAndFinish() {
        closedByUser.set(true)
        if (!completionDispatched.getAndSet(true)) {
            if (mode == ChannelContract.MODE_LIVE) {
                QrCameraSessionBridge.emitCancelled()
            } else {
                QrCameraSessionBridge.setSingleCaptureBytes(null)
            }
        }
        setResult(RESULT_CANCELED)
        finish()
    }

    private val surfaceTextureListener = object : TextureView.SurfaceTextureListener {
        override fun onSurfaceTextureAvailable(surface: SurfaceTexture, width: Int, height: Int) {
            openCamera(width, height)
        }

        override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, width: Int, height: Int) {
            configureTextureTransform(width, height)
        }

        override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean = true

        override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit
    }

    private fun startBackgroundThread() {
        val thread = HandlerThread("AdSinkDNSQrCamera").apply { start() }
        backgroundThread = thread
        backgroundHandler = Handler(thread.looper)

        val encThread = HandlerThread("AdSinkDNSQrEncoder").apply { start() }
        encoderThread = encThread
        encoderHandler = Handler(encThread.looper)
    }

    private fun stopBackgroundThread() {
        encoderThread?.quitSafely()
        try {
            encoderThread?.join(500)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        encoderThread = null
        encoderHandler = null

        backgroundThread?.quitSafely()
        try {
            backgroundThread?.join(500)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        backgroundThread = null
        backgroundHandler = null
    }

    @SuppressLint("MissingPermission")
    private fun openCamera(viewWidth: Int, viewHeight: Int) {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            reportCameraError("CAMERA_PERMISSION_DENIED", "Camera permission was not granted")
            return
        }

        val manager = getSystemService(Context.CAMERA_SERVICE) as? CameraManager
        if (manager == null) {
            reportCameraError("CAMERA_UNAVAILABLE", "CameraManager service unavailable")
            return
        }
        cameraManager = manager

        try {
            val selectedId = selectCameraId(manager)
            if (selectedId == null) {
                reportCameraError("CAMERA_UNAVAILABLE", "No usable camera found")
                return
            }
            cameraId = selectedId

            val characteristics = manager.getCameraCharacteristics(selectedId)
            sensorOrientation = characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
            val streamMap = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            val yuvSizes = streamMap?.getOutputSizes(ImageFormat.YUV_420_888) ?: emptyArray()
            previewSize = chooseOptimalQrSize(yuvSizes)

            configureTextureTransform(viewWidth, viewHeight)

            val reader = ImageReader.newInstance(
                previewSize.width,
                previewSize.height,
                ImageFormat.YUV_420_888,
                3,
            )
            reader.setOnImageAvailableListener(onImageAvailableListener, backgroundHandler)
            imageReader = reader

            manager.openCamera(selectedId, cameraStateCallback, backgroundHandler)
        } catch (e: CameraAccessException) {
            reportCameraError("CAMERA_ACCESS_ERROR", e.message ?: "Camera access failed")
        } catch (e: SecurityException) {
            reportCameraError("CAMERA_PERMISSION_DENIED", e.message ?: "Camera permission rejected")
        } catch (e: IllegalArgumentException) {
            reportCameraError("CAMERA_UNAVAILABLE", e.message ?: "Invalid camera configuration")
        }
    }

    private fun selectCameraId(manager: CameraManager): String? {
        val ids = manager.cameraIdList
        if (ids.isEmpty()) return null
        for (id in ids) {
            val facing = manager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING)
            if (facing == CameraCharacteristics.LENS_FACING_BACK) {
                return id
            }
        }
        return ids.firstOrNull()
    }

    private fun chooseOptimalQrSize(sizes: Array<Size>): Size {
        if (sizes.isEmpty()) return Size(1280, 720)
        val bounded = sizes.filter { it.width <= 1920 && it.height <= 1080 }
        val candidates = if (bounded.isNotEmpty()) bounded else sizes.toList()
        val atLeastHd = candidates.filter { it.width >= 960 && it.height >= 720 }
        if (atLeastHd.isNotEmpty()) {
            return atLeastHd.minByOrNull { abs(it.width * it.height - 1280 * 720) }
                ?: atLeastHd.first()
        }
        return candidates.maxByOrNull { it.width * it.height } ?: Size(1280, 720)
    }

    private val cameraStateCallback = object : CameraDevice.StateCallback() {
        override fun onOpened(camera: CameraDevice) {
            cameraDevice = camera
            createPreviewAndAnalysisSession(camera)
        }

        override fun onDisconnected(camera: CameraDevice) {
            camera.close()
            cameraDevice = null
        }

        override fun onError(camera: CameraDevice, error: Int) {
            camera.close()
            cameraDevice = null
            reportCameraError("CAMERA_DEVICE_ERROR", "CameraDevice error code $error")
        }
    }

    private fun createPreviewAndAnalysisSession(camera: CameraDevice) {
        val surfaceTexture = textureView.surfaceTexture ?: return
        val reader = imageReader ?: return
        surfaceTexture.setDefaultBufferSize(previewSize.width, previewSize.height)
        val previewSurface = Surface(surfaceTexture)
        val analysisSurface = reader.surface

        try {
            val requestBuilder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                addTarget(previewSurface)
                addTarget(analysisSurface)
                set(
                    CaptureRequest.CONTROL_AF_MODE,
                    CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE,
                )
                set(
                    CaptureRequest.CONTROL_AE_MODE,
                    CaptureRequest.CONTROL_AE_MODE_ON,
                )
            }

            @Suppress("DEPRECATION")
            camera.createCaptureSession(
                listOf(previewSurface, analysisSurface),
                object : CameraCaptureSession.StateCallback() {
                    override fun onConfigured(session: CameraCaptureSession) {
                        if (cameraDevice == null) return
                        captureSession = session
                        try {
                            session.setRepeatingRequest(
                                requestBuilder.build(),
                                null,
                                backgroundHandler,
                            )
                        } catch (e: CameraAccessException) {
                            reportCameraError("CAMERA_SESSION_ERROR", e.message ?: "Preview start failed")
                        } catch (e: IllegalStateException) {
                            reportCameraError("CAMERA_SESSION_ERROR", e.message ?: "Session closed")
                        }
                    }

                    override fun onConfigureFailed(session: CameraCaptureSession) {
                        reportCameraError("CAMERA_SESSION_ERROR", "Camera capture session configure failed")
                    }
                },
                backgroundHandler,
            )
        } catch (e: CameraAccessException) {
            reportCameraError("CAMERA_SESSION_ERROR", e.message ?: "Failed creating capture session")
        }
    }

    private val onImageAvailableListener = ImageReader.OnImageAvailableListener { reader ->
        val image = try {
            reader.acquireLatestImage()
        } catch (_: IllegalStateException) {
            null
        } ?: return@OnImageAvailableListener

        var nv21Buffer: ByteArray? = null
        val imgWidth = image.width
        val imgHeight = image.height
        try {
            val forceCapture = captureNowRequested.getAndSet(false)
            val nowMs = SystemClock.elapsedRealtime()
            val shouldProcess = if (mode == ChannelContract.MODE_SINGLE) {
                forceCapture
            } else {
                forceCapture || (nowMs - lastFrameEmitMs >= intervalMs)
            }
            if (!shouldProcess) {
                return@OnImageAvailableListener
            }
            if (!isEncodingFrame.compareAndSet(false, true)) {
                return@OnImageAvailableListener
            }
            lastFrameEmitMs = nowMs
            nv21Buffer = extractLumaNv21(image)
        } finally {
            // Always release the Camera2 Image buffer immediately so preview stays smooth.
            image.close()
        }

        val nv21 = nv21Buffer
        val handler = encoderHandler
        if (nv21 == null || handler == null) {
            isEncodingFrame.set(false)
            return@OnImageAvailableListener
        }

        handler.post {
            try {
                val jpegBytes = compressNv21ToJpeg(nv21, imgWidth, imgHeight, quality = 90)
                    ?: return@post
                if (mode == ChannelContract.MODE_SINGLE) {
                    if (!completionDispatched.getAndSet(true)) {
                        QrCameraSessionBridge.setSingleCaptureBytes(jpegBytes)
                        runOnUiThread {
                            setResult(RESULT_OK)
                            finish()
                        }
                    }
                } else {
                    QrCameraSessionBridge.emitFrame(jpegBytes, imgWidth, imgHeight)
                }
            } finally {
                isEncodingFrame.set(false)
            }
        }
    }

    /**
     * Copies luminance (Y plane) into an NV21 buffer with neutral chroma (`0x80`)
     * using fast row-wise `System.arraycopy` when `pixelStride == 1`.
     */
    private fun extractLumaNv21(image: Image): ByteArray? {
        val width = image.width
        val height = image.height
        if (width <= 0 || height <= 0 || image.planes.isEmpty()) return null

        val yPlane = image.planes[0]
        val yBuffer = yPlane.buffer
        val rowStride = yPlane.rowStride
        val pixelStride = yPlane.pixelStride

        val ySize = width * height
        val nv21 = ByteArray(ySize + ySize / 2)
        yBuffer.rewind()

        if (pixelStride == 1 && rowStride == width) {
            yBuffer.get(nv21, 0, minOf(ySize, yBuffer.remaining()))
        } else if (pixelStride == 1) {
            val rowBuffer = ByteArray(rowStride)
            var outIdx = 0
            for (row in 0 until height) {
                val remaining = yBuffer.remaining()
                if (remaining <= 0) break
                val toRead = minOf(rowStride, remaining)
                yBuffer.get(rowBuffer, 0, toRead)
                val copyLen = minOf(width, toRead)
                System.arraycopy(rowBuffer, 0, nv21, outIdx, copyLen)
                outIdx += width
            }
        } else {
            val rowBuffer = ByteArray(rowStride)
            var outIdx = 0
            for (row in 0 until height) {
                val remaining = yBuffer.remaining()
                if (remaining <= 0) break
                val toRead = minOf(rowStride, remaining)
                yBuffer.get(rowBuffer, 0, toRead)
                var colOffset = 0
                for (col in 0 until width) {
                    nv21[outIdx++] = if (colOffset < toRead) rowBuffer[colOffset] else 0
                    colOffset += pixelStride
                }
            }
        }

        // Fill UV chroma plane with neutral gray (128).
        java.util.Arrays.fill(nv21, ySize, nv21.size, 0x80.toByte())
        return nv21
    }

    private fun compressNv21ToJpeg(
        nv21: ByteArray,
        width: Int,
        height: Int,
        quality: Int,
    ): ByteArray? {
        val baos = ByteArrayOutputStream()
        val yuvImage = YuvImage(nv21, ImageFormat.NV21, width, height, null)
        val ok = yuvImage.compressToJpeg(Rect(0, 0, width, height), quality, baos)
        return if (ok) baos.toByteArray() else null
    }

    private fun configureTextureTransform(viewWidth: Int, viewHeight: Int) {
        if (viewWidth <= 0 || viewHeight <= 0) return
        val rotation = windowManager.defaultDisplay?.rotation ?: Surface.ROTATION_0
        val matrix = Matrix()
        val viewRect = RectF(0f, 0f, viewWidth.toFloat(), viewHeight.toFloat())
        val bufferRect = RectF(0f, 0f, previewSize.height.toFloat(), previewSize.width.toFloat())
        val centerX = viewRect.centerX()
        val centerY = viewRect.centerY()

        if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
            bufferRect.offset(centerX - bufferRect.centerX(), centerY - bufferRect.centerY())
            matrix.setRectToRect(viewRect, bufferRect, Matrix.ScaleToFit.FILL)
            val scale = maxOf(
                viewHeight.toFloat() / previewSize.height.toFloat(),
                viewWidth.toFloat() / previewSize.width.toFloat(),
            )
            matrix.postScale(scale, scale, centerX, centerY)
            matrix.postRotate((90 * (rotation - 2)).toFloat(), centerX, centerY)
        } else if (rotation == Surface.ROTATION_180) {
            matrix.postRotate(180f, centerX, centerY)
        } else if (sensorOrientation == 270) {
            matrix.postRotate(180f, centerX, centerY)
        }

        runOnUiThread {
            textureView.setTransform(matrix)
        }
    }

    private fun closeCamera() {
        try {
            captureSession?.close()
        } catch (_: IllegalStateException) {
        }
        captureSession = null

        try {
            cameraDevice?.close()
        } catch (_: IllegalStateException) {
        }
        cameraDevice = null

        imageReader?.close()
        imageReader = null
    }

    private fun reportCameraError(code: String, message: String) {
        if (!completionDispatched.getAndSet(true)) {
            if (mode == ChannelContract.MODE_LIVE) {
                QrCameraSessionBridge.emitError(code, message)
            } else {
                QrCameraSessionBridge.setSingleCaptureBytes(null)
            }
        }
        runOnUiThread {
            setResult(RESULT_CANCELED)
            finish()
        }
    }

    private fun dp(value: Int): Int {
        return TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics,
        ).toInt()
    }

    private class ViewfinderOverlayView(context: Context) : View(context) {
        private val scrimPaint = Paint().apply {
            color = Color.argb(160, 12, 14, 17)
            style = Paint.Style.FILL
        }
        private val bracketPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#28C752")
            style = Paint.Style.STROKE
            strokeWidth = 6f
            strokeCap = Paint.Cap.ROUND
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val w = width.toFloat()
            val h = height.toFloat()
            val boxSize = minOf(w, h) * 0.66f
            val left = (w - boxSize) / 2f
            val top = (h - boxSize) / 2f
            val right = left + boxSize
            val bottom = top + boxSize

            // Draw dark outer scrim around clear center square
            canvas.drawRect(0f, 0f, w, top, scrimPaint)
            canvas.drawRect(0f, bottom, w, h, scrimPaint)
            canvas.drawRect(0f, top, left, bottom, scrimPaint)
            canvas.drawRect(right, top, w, bottom, scrimPaint)

            val corner = boxSize * 0.14f
            // Top-left
            canvas.drawLine(left, top, left + corner, top, bracketPaint)
            canvas.drawLine(left, top, left, top + corner, bracketPaint)
            // Top-right
            canvas.drawLine(right - corner, top, right, top, bracketPaint)
            canvas.drawLine(right, top, right, top + corner, bracketPaint)
            // Bottom-left
            canvas.drawLine(left, bottom - corner, left, bottom, bracketPaint)
            canvas.drawLine(left, bottom, left + corner, bottom, bracketPaint)
            // Bottom-right
            canvas.drawLine(right - corner, bottom, right, bottom, bracketPaint)
            canvas.drawLine(right, bottom - corner, right, bottom, bracketPaint)
        }
    }
}
