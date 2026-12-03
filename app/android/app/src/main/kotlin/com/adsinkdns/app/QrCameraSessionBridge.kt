package com.adsinkdns.app

import android.app.Activity
import android.os.Handler
import android.os.Looper
import io.flutter.plugin.common.EventChannel
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicReference

/**
 * In-process bridge between [QrCaptureActivity] and [MainActivity] so JPEG frame
 * buffers never cross Android Binder IPC (`TransactionTooLargeException`).
 */
object QrCameraSessionBridge {
    private val mainHandler = Handler(Looper.getMainLooper())
    private val eventSinkRef = AtomicReference<EventChannel.EventSink?>(null)
    private val singleCaptureBytes = AtomicReference<ByteArray?>(null)
    private val activeActivityRef = AtomicReference<WeakReference<Activity>?>(null)
    private val onLiveClosedCallback = AtomicReference<(() -> Unit)?>(null)

    fun setEventSink(sink: EventChannel.EventSink?) {
        eventSinkRef.set(sink)
    }

    fun setOnLiveClosedCallback(callback: (() -> Unit)?) {
        onLiveClosedCallback.set(callback)
    }

    fun registerActiveActivity(activity: Activity) {
        activeActivityRef.set(WeakReference(activity))
    }

    fun unregisterActiveActivity(activity: Activity) {
        val current = activeActivityRef.get()?.get()
        if (current === activity) {
            activeActivityRef.set(null)
        }
    }

    fun requestCloseActiveActivity(): Boolean {
        val activity = activeActivityRef.get()?.get() ?: return false
        mainHandler.post {
            if (!activity.isFinishing && !activity.isDestroyed) {
                activity.finish()
            }
        }
        return true
    }

    fun emitFrame(jpegBytes: ByteArray, width: Int, height: Int) {
        val payload = hashMapOf<String, Any>(
            ChannelContract.EVENT_KEY_EVENT to ChannelContract.EVENT_FRAME,
            ChannelContract.EVENT_KEY_BYTES to jpegBytes,
            ChannelContract.EVENT_KEY_WIDTH to width,
            ChannelContract.EVENT_KEY_HEIGHT to height,
        )
        mainHandler.post {
            eventSinkRef.get()?.success(payload)
        }
    }

    fun emitCancelled() {
        onLiveClosedCallback.get()?.invoke()
        val payload = hashMapOf<String, Any>(
            ChannelContract.EVENT_KEY_EVENT to ChannelContract.EVENT_CANCELLED,
        )
        mainHandler.post {
            eventSinkRef.get()?.success(payload)
        }
    }

    fun emitClosedSilently() {
        onLiveClosedCallback.get()?.invoke()
    }

    fun emitError(code: String, message: String) {
        onLiveClosedCallback.get()?.invoke()
        val payload = hashMapOf<String, Any>(
            ChannelContract.EVENT_KEY_EVENT to ChannelContract.EVENT_ERROR,
            ChannelContract.EVENT_KEY_CODE to code,
            ChannelContract.EVENT_KEY_MESSAGE to message,
        )
        mainHandler.post {
            eventSinkRef.get()?.success(payload)
        }
    }

    fun setSingleCaptureBytes(bytes: ByteArray?) {
        singleCaptureBytes.set(bytes)
    }

    fun consumeSingleCaptureBytes(): ByteArray? {
        return singleCaptureBytes.getAndSet(null)
    }
}
