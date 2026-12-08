package com.adsinkdns.app

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.Log
import android.util.Size
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import zxingcpp.BarcodeReader
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure open-source Jetpack CameraX + ZXing-C++ QR scanner activity (Zero-GMS).
 * Uses hardware-accelerated [PreviewView] (`PERFORMANCE` SurfaceView) decoupled
 * from [ImageAnalysis] (`STRATEGY_KEEP_ONLY_LATEST`) for smooth 60 fps preview
 * and instant automatic QR detection.
 */
class QrCaptureActivity : ComponentActivity() {

    private lateinit var previewView: PreviewView
    private lateinit var torchButton: Button

    private var camera: Camera? = null
    private var torchEnabled: Boolean = false
    private var analysisExecutor: ExecutorService? = null
    private val completionDispatched = AtomicBoolean(false)

    private val barcodeReader: BarcodeReader by lazy {
        BarcodeReader(
            BarcodeReader.Options(
                formats = setOf(BarcodeReader.Format.QR_CODE),
                tryHarder = true,
                tryRotate = true,
                maxNumberOfSymbols = 1,
            ),
        )
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        QrCameraSessionBridge.registerActiveActivity(this)
        setupDarkViewfinderUi()

        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            finishCancelled()
            return
        }

        analysisExecutor = Executors.newSingleThreadExecutor()
        startCameraX()
    }

    private fun setupDarkViewfinderUi() {
        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#0C0E11"))
        }

        previewView = PreviewView(this).apply {
            implementationMode = PreviewView.ImplementationMode.PERFORMANCE
            scaleType = PreviewView.ScaleType.FILL_CENTER
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }
        root.addView(previewView)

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
            setPadding(dp(20), dp(48), dp(20), dp(12))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            )
        }

        val titleText = TextView(this).apply {
            text = "Scan Admin QR Code"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
            gravity = Gravity.CENTER
        }
        topPanel.addView(titleText)

        val subtitleText = TextView(this).apply {
            text = "Align QR code inside the frame"
            setTextColor(Color.parseColor("#B5C0CF"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f)
            gravity = Gravity.CENTER
            setPadding(0, dp(6), 0, 0)
        }
        topPanel.addView(subtitleText)
        root.addView(topPanel)

        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(16), dp(24), dp(40))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            )
        }

        torchButton = Button(this).apply {
            text = "Flash"
            setTextColor(Color.WHITE)
            isAllCaps = false
            visibility = View.GONE
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#181B20"))
                setStroke(dp(1), Color.parseColor("#343B46"))
                cornerRadius = dp(24).toFloat()
            }
            setPadding(dp(22), dp(12), dp(22), dp(12))
            setOnClickListener {
                toggleTorch()
            }
        }
        bottomBar.addView(
            torchButton,
            LinearLayout.LayoutParams(
                0,
                LinearLayout.LayoutParams.WRAP_CONTENT,
                1f,
            ).apply {
                marginEnd = dp(12)
            },
        )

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
                finishCancelled()
            }
        }
        bottomBar.addView(
            cancelButton,
            LinearLayout.LayoutParams(
                0,
                LinearLayout.LayoutParams.WRAP_CONTENT,
                1f,
            ),
        )

        root.addView(bottomBar)
        setContentView(root)
    }

    private fun startCameraX() {
        val cameraProviderFuture = ProcessCameraProvider.getInstance(this)
        cameraProviderFuture.addListener(
            {
                try {
                    val cameraProvider = cameraProviderFuture.get()
                    val preview = Preview.Builder().build().also {
                        it.surfaceProvider = previewView.surfaceProvider
                    }

                    val resolutionSelector = ResolutionSelector.Builder()
                        .setResolutionStrategy(
                            ResolutionStrategy(
                                Size(1280, 720),
                                ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                            ),
                        )
                        .build()

                    val imageAnalysis = ImageAnalysis.Builder()
                        .setResolutionSelector(resolutionSelector)
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()

                    val executor = analysisExecutor ?: return@addListener
                    imageAnalysis.setAnalyzer(executor) { imageProxy ->
                        imageProxy.use { proxy ->
                            if (completionDispatched.get()) return@use
                            try {
                                val results = barcodeReader.read(proxy)
                                val decoded = results.firstOrNull { !it.text.isNullOrBlank() }?.text
                                if (!decoded.isNullOrBlank() && completionDispatched.compareAndSet(false, true)) {
                                    runOnUiThread {
                                        val data = Intent().putExtra(ChannelContract.EXTRA_QR_RESULT, decoded)
                                        setResult(RESULT_OK, data)
                                        finish()
                                    }
                                }
                            } catch (e: Exception) {
                                Log.w("AdSinkDNSQr", "ZXing-C++ frame decode skipped", e)
                            }
                        }
                    }

                    cameraProvider.unbindAll()
                    val boundCamera = cameraProvider.bindToLifecycle(
                        this,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        imageAnalysis,
                    )
                    camera = boundCamera
                    if (boundCamera.cameraInfo.hasFlashUnit()) {
                        torchButton.visibility = View.VISIBLE
                    }
                } catch (e: Exception) {
                    Log.e("AdSinkDNSQr", "CameraX bind failed", e)
                    finishCancelled()
                }
            },
            ContextCompat.getMainExecutor(this),
        )
    }

    private fun toggleTorch() {
        val cam = camera ?: return
        if (!cam.cameraInfo.hasFlashUnit()) return
        torchEnabled = !torchEnabled
        cam.cameraControl.enableTorch(torchEnabled)
        torchButton.text = if (torchEnabled) "Flash On" else "Flash"
    }

    private fun finishCancelled() {
        if (completionDispatched.compareAndSet(false, true)) {
            setResult(RESULT_CANCELED)
        }
        finish()
    }

    override fun onDestroy() {
        QrCameraSessionBridge.unregisterActiveActivity(this)
        analysisExecutor?.shutdownNow()
        analysisExecutor = null
        super.onDestroy()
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
            color = Color.argb(150, 12, 14, 17)
            style = Paint.Style.FILL
        }
        private val bracketPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#28C752")
            style = Paint.Style.STROKE
            strokeWidth = 7f
            strokeCap = Paint.Cap.ROUND
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val w = width.toFloat()
            val h = height.toFloat()
            val boxSize = minOf(w, h) * 0.68f
            val left = (w - boxSize) / 2f
            val top = (h - boxSize) / 2f
            val right = left + boxSize
            val bottom = top + boxSize

            canvas.drawRect(0f, 0f, w, top, scrimPaint)
            canvas.drawRect(0f, bottom, w, h, scrimPaint)
            canvas.drawRect(0f, top, left, bottom, scrimPaint)
            canvas.drawRect(right, top, w, bottom, scrimPaint)

            val corner = boxSize * 0.14f
            canvas.drawLine(left, top, left + corner, top, bracketPaint)
            canvas.drawLine(left, top, left, top + corner, bracketPaint)
            canvas.drawLine(right - corner, top, right, top, bracketPaint)
            canvas.drawLine(right, top, right, top + corner, bracketPaint)
            canvas.drawLine(left, bottom - corner, left, bottom, bracketPaint)
            canvas.drawLine(left, bottom, left + corner, bottom, bracketPaint)
            canvas.drawLine(right - corner, bottom, right, bottom, bracketPaint)
            canvas.drawLine(right, bottom, right, bottom - corner, bracketPaint)
        }
    }
}
