package com.adsinkdns.app

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Pure-JVM UDP/TCP DNS forwarder with automatic protected upstream fallback.
 * Zero `android.*` imports so JVM JUnit tests exercise real socket fallback behavior.
 */
object DnsForwarder {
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
            val outPacket = DatagramPacket(dnsPayload, dnsPayload.size, target, port)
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
        return try {
            forwardUdpSingle(dnsPayload, primaryHost, primaryPort, primaryTimeoutMs, protectSocket)
        } catch (_: IOException) {
            try {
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
        return try {
            forwardTcpSingle(
                dnsQuery = dnsQuery,
                host = primaryHost,
                port = primaryPort,
                connectTimeoutMs = connectTimeoutMs,
                readTimeoutMs = readTimeoutMs,
                protectSocket = protectSocket,
            )
        } catch (_: IOException) {
            try {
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
}
