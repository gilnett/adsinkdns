package com.adsinkdns.app

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Pure-JVM UDP/TCP DNS forwarder with automatic protected upstream fallback.
 * Zero `android.*` imports so JVM JUnit tests exercise real socket fallback behavior.
 */
object DnsForwarder {
    private const val PRIMARY_COOLDOWN_MS = 3000L
    private const val WEAK_WIFI_TIMEOUT_THRESHOLD = 4
    private const val WEAK_WIFI_TIMEOUT_WINDOW_MS = 8000L
    private val primaryDownUntilMs = AtomicLong(0L)
    private val primaryInCooldownNotified = AtomicBoolean(false)
    private val consecutiveTimeouts = AtomicInteger(0)
    private val firstTimeoutWindowMs = AtomicLong(0L)

    @Volatile
    var onPrimaryCooldownChanged: ((Boolean) -> Unit)? = null

    fun resetCircuitBreaker() {
        primaryDownUntilMs.set(0L)
        consecutiveTimeouts.set(0)
        firstTimeoutWindowMs.set(0L)
        if (primaryInCooldownNotified.compareAndSet(true, false)) {
            onPrimaryCooldownChanged?.invoke(false)
        }
    }

    fun isPrimaryInCooldown(): Boolean {
        return System.currentTimeMillis() < primaryDownUntilMs.get()
    }

    private fun recordTimeoutFailure() {
        val now = System.currentTimeMillis()
        val windowStart = firstTimeoutWindowMs.get()
        if (windowStart == 0L || now - windowStart > WEAK_WIFI_TIMEOUT_WINDOW_MS) {
            firstTimeoutWindowMs.set(now)
            consecutiveTimeouts.set(1)
            return
        }
        val count = consecutiveTimeouts.incrementAndGet()
        if (count >= WEAK_WIFI_TIMEOUT_THRESHOLD) {
            markPrimaryDown()
        }
    }

    private fun markPrimaryDown() {
        primaryDownUntilMs.set(System.currentTimeMillis() + PRIMARY_COOLDOWN_MS)
        if (primaryInCooldownNotified.compareAndSet(false, true)) {
            onPrimaryCooldownChanged?.invoke(true)
        }
    }

    private fun markPrimaryRecovered() {
        consecutiveTimeouts.set(0)
        firstTimeoutWindowMs.set(0L)
        if (primaryInCooldownNotified.compareAndSet(true, false)) {
            onPrimaryCooldownChanged?.invoke(false)
        }
    }

    fun forwardUdpSingle(
        dnsPayload: ByteArray,
        host: String,
        port: Int,
        timeoutMs: Int,
        protectSocket: (DatagramSocket) -> Unit = {},
    ): ByteArray? {
        DatagramSocket().use { socket ->
            protectSocket(socket)
            socket.soTimeout = timeoutMs
            val target = InetAddress.getByName(host)
            // Connecting the UDP socket enables immediate ICMP PortUnreachableException
            // (< 1 ms) when the local loopback DNS port is closed instead of waiting out soTimeout.
            socket.connect(target, port)
            val outPacket = DatagramPacket(dnsPayload, dnsPayload.size)
            socket.send(outPacket)

            val recvBuf = ByteArray(DnsVpnPacketCodec.MAX_DNS_PAYLOAD_BYTES)
            val inPacket = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(inPacket)

            if (inPacket.length < DnsVpnPacketCodec.MIN_DNS_HEADER_BYTES) {
                return null
            }
            return recvBuf.copyOfRange(0, inPacket.length)
        }
    }

    fun forwardUdpWithFallback(
        dnsPayload: ByteArray,
        primaryHost: String,
        primaryPort: Int,
        primaryTimeoutMs: Int,
        fallbackHost: String,
        fallbackPort: Int,
        fallbackTimeoutMs: Int,
        protectSocket: (DatagramSocket) -> Unit = {},
    ): ByteArray? {
        if (!isPrimaryInCooldown()) {
            try {
                val response = forwardUdpSingle(
                    dnsPayload,
                    primaryHost,
                    primaryPort,
                    primaryTimeoutMs,
                    protectSocket,
                )
                if (response != null) {
                    markPrimaryRecovered()
                    return response
                }
            } catch (_: SocketTimeoutException) {
                // Isolated UDP timeouts happen on weak/congested Wi-Fi; fall back for this query
                // without tripping the primary cooldown unless timeouts persist.
                recordTimeoutFailure()
            } catch (_: IOException) {
                markPrimaryDown()
            }
        }
        return try {
            forwardUdpSingle(
                dnsPayload,
                fallbackHost,
                fallbackPort,
                fallbackTimeoutMs,
                protectSocket,
            )
        } catch (_: IOException) {
            null
        }
    }

    fun forwardTcpSingle(
        dnsQuery: ByteArray,
        host: String,
        port: Int,
        connectTimeoutMs: Int = 1500,
        readTimeoutMs: Int = 2500,
        protectSocket: (Socket) -> Unit = {},
    ): ByteArray? {
        Socket().use { socket ->
            protectSocket(socket)
            socket.soTimeout = readTimeoutMs
            socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            val out = DataOutputStream(socket.getOutputStream())
            out.writeShort(dnsQuery.size)
            out.write(dnsQuery)
            out.flush()

            val input = DataInputStream(socket.getInputStream())
            val respLen = input.readUnsignedShort()
            if (respLen !in DnsVpnPacketCodec.MIN_DNS_HEADER_BYTES..DnsVpnPacketCodec.MAX_DNS_PAYLOAD_BYTES) {
                return null
            }
            val respBytes = ByteArray(respLen)
            input.readFully(respBytes)

            val framed = ByteArray(2 + respLen)
            DnsVpnPacketCodec.writeU16(framed, 0, respLen)
            System.arraycopy(respBytes, 0, framed, 2, respLen)
            return framed
        }
    }

    fun forwardTcpWithFallback(
        dnsQuery: ByteArray,
        primaryHost: String,
        primaryPort: Int,
        fallbackHost: String,
        fallbackPort: Int,
        connectTimeoutMs: Int = 1500,
        readTimeoutMs: Int = 2500,
        protectSocket: (Socket) -> Unit = {},
    ): ByteArray? {
        if (!isPrimaryInCooldown()) {
            try {
                val response = forwardTcpSingle(
                    dnsQuery = dnsQuery,
                    host = primaryHost,
                    port = primaryPort,
                    connectTimeoutMs = connectTimeoutMs,
                    readTimeoutMs = readTimeoutMs,
                    protectSocket = protectSocket,
                )
                if (response != null) {
                    markPrimaryRecovered()
                    return response
                }
            } catch (_: SocketTimeoutException) {
                // Isolated UDP timeouts happen on weak/congested Wi-Fi; fall back for this query
                // without tripping the primary cooldown unless timeouts persist.
                recordTimeoutFailure()
            } catch (_: IOException) {
                markPrimaryDown()
            }
        }
        return try {
            forwardTcpSingle(
                dnsQuery = dnsQuery,
                host = fallbackHost,
                port = fallbackPort,
                connectTimeoutMs = connectTimeoutMs,
                readTimeoutMs = readTimeoutMs,
                protectSocket = protectSocket,
            )
        } catch (_: IOException) {
            null
        }
    }
}
