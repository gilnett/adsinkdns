package com.adsinkdns.app

/**
 * JNI bridge for hosting the lightweight Rust DNS sinkhole directly inside the
 * isolated `:vpn` process (`AdSinkDnsVpnService`) without starting Flutter.
 */
object VpnRustBridge {
    @Volatile
    private var libraryLoaded = false

    @Volatile
    private var engineHandle: Long = 0L

    fun isEngineRunning(): Boolean = engineHandle > 0L && libraryLoaded

    private val lock = Any()

    private fun ensureLoaded(): Boolean {
        if (libraryLoaded) return true
        return try {
            System.loadLibrary("adsinkdns_bridge")
            libraryLoaded = true
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    fun start(dataDir: String, dnsPort: Int): Boolean {
        synchronized(lock) {
            if (!ensureLoaded()) return false
            if (engineHandle > 0L) return true
            val handle = try {
                nativeStartDnsEngine(dataDir, dnsPort)
            } catch (_: Throwable) {
                0L
            }
            engineHandle = handle
            return handle > 0L
        }
    }

    fun reload(dataDir: String, dnsPort: Int): Boolean {
        synchronized(lock) {
            if (!ensureLoaded()) return false
            val oldHandle = engineHandle
            engineHandle = 0L
            if (oldHandle > 0L) {
                try {
                    nativeStopDnsEngine(oldHandle)
                } catch (_: Throwable) {
                }
            }
            val newHandle = try {
                nativeStartDnsEngine(dataDir, dnsPort)
            } catch (_: Throwable) {
                0L
            }
            engineHandle = newHandle
            return newHandle > 0L
        }
    }

    fun stop() {
        synchronized(lock) {
            val handle = engineHandle
            engineHandle = 0L
            if (handle > 0L && libraryLoaded) {
                try {
                    nativeStopDnsEngine(handle)
                } catch (_: Throwable) {
                }
            }
        }
    }

    fun getMetricsJson(): String? {
        val handle = engineHandle
        if (handle <= 0L || !libraryLoaded) return null
        return try {
            nativeGetMetricsJson(handle)
        } catch (_: Throwable) {
            null
        }
    }

    @JvmStatic
    private external fun nativeStartDnsEngine(dataDir: String, dnsPort: Int): Long

    @JvmStatic
    private external fun nativeStopDnsEngine(handle: Long)

    @JvmStatic
    private external fun nativeGetMetricsJson(handle: Long): String
}
