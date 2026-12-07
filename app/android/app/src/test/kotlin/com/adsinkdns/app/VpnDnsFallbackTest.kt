package com.adsinkdns.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class VpnDnsFallbackTest {
    @Before
    fun resetCircuitBreaker() {
        DnsForwarder.onPrimaryCooldownChanged = null
        DnsForwarder.resetCircuitBreaker()
    }

    private val sampleDnsQuery = byteArrayOf(
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x03, 0x77, 0x77, 0x77,
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
        0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01,
    )

    private val sampleDnsResponse = byteArrayOf(
        0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x03, 0x77, 0x77, 0x77,
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
        0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01,
        0xc0.toByte(), 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x3c, 0x00, 0x04, 93, 184.toByte(), 216.toByte(), 34,
    )

    @Test
    fun udp_primary_succeeds_without_fallback_and_protects_socket() {
        val primarySocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val primaryPort = primarySocket.localPort
        val ready = CountDownLatch(1)
        val worker = thread(start = true) {
            ready.countDown()
            val buf = ByteArray(512)
            val pkt = DatagramPacket(buf, buf.size)
            primarySocket.receive(pkt)
            val reply = DatagramPacket(sampleDnsResponse, sampleDnsResponse.size, pkt.address, pkt.port)
            primarySocket.send(reply)
            primarySocket.close()
        }
        assertTrue(ready.await(2, TimeUnit.SECONDS))

        var protectCalls = 0
        val resp = DnsForwarder.forwardUdpWithFallback(
            dnsPayload = sampleDnsQuery,
            primaryHost = "127.0.0.1",
            primaryPort = primaryPort,
            primaryTimeoutMs = 500,
            fallbackHost = "127.0.0.1",
            fallbackPort = 1,
            fallbackTimeoutMs = 300,
            protectSocket = { protectCalls++ },
        )
        worker.join(2000)
        assertNotNull(resp)
        assertArrayEquals(sampleDnsResponse, resp)
        assertEquals(1, protectCalls)
    }

    @Test
    fun udp_primary_timeout_triggers_fallback_upstream_and_protects_both() {
        // Silent primary socket that never replies -> forces timeout -> triggers fallback
        val silentPrimary = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val silentPort = silentPrimary.localPort

        val fallbackSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val fallbackPort = fallbackSocket.localPort
        val ready = CountDownLatch(1)
        val worker = thread(start = true) {
            ready.countDown()
            val buf = ByteArray(512)
            val pkt = DatagramPacket(buf, buf.size)
            fallbackSocket.receive(pkt)
            val reply = DatagramPacket(sampleDnsResponse, sampleDnsResponse.size, pkt.address, pkt.port)
            fallbackSocket.send(reply)
            fallbackSocket.close()
        }
        assertTrue(ready.await(2, TimeUnit.SECONDS))

        var protectCalls = 0
        val resp = DnsForwarder.forwardUdpWithFallback(
            dnsPayload = sampleDnsQuery,
            primaryHost = "127.0.0.1",
            primaryPort = silentPort,
            primaryTimeoutMs = 150,
            fallbackHost = "127.0.0.1",
            fallbackPort = fallbackPort,
            fallbackTimeoutMs = 1000,
            protectSocket = { protectCalls++ },
        )
        silentPrimary.close()
        worker.join(2000)

        assertNotNull(resp)
        assertArrayEquals(sampleDnsResponse, resp)
        assertEquals(2, protectCalls)
    }

    @Test
    fun tcp_primary_refused_triggers_fallback_and_returns_framed_dns() {
        // Bind & immediately close a TCP port so primary connection is refused immediately
        val closedServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val refusedPort = closedServer.localPort
        closedServer.close()

        val fallbackServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val fallbackPort = fallbackServer.localPort
        val ready = CountDownLatch(1)
        val worker = thread(start = true) {
            ready.countDown()
            fallbackServer.accept().use { client ->
                val input = DataInputStream(client.getInputStream())
                val len = input.readUnsignedShort()
                val req = ByteArray(len)
                input.readFully(req)
                val out = DataOutputStream(client.getOutputStream())
                out.writeShort(sampleDnsResponse.size)
                out.write(sampleDnsResponse)
                out.flush()
            }
            fallbackServer.close()
        }
        assertTrue(ready.await(2, TimeUnit.SECONDS))

        var protectCalls = 0
        val framed = DnsForwarder.forwardTcpWithFallback(
            dnsQuery = sampleDnsQuery,
            primaryHost = "127.0.0.1",
            primaryPort = refusedPort,
            fallbackHost = "127.0.0.1",
            fallbackPort = fallbackPort,
            connectTimeoutMs = 300,
            readTimeoutMs = 1000,
            protectSocket = { protectCalls++ },
        )
        worker.join(2000)

        assertNotNull(framed)
        assertEquals(2 + sampleDnsResponse.size, framed!!.size)
        assertArrayEquals(
            sampleDnsResponse,
            framed.copyOfRange(2, framed.size),
        )
        assertEquals(2, protectCalls)
    }

    @Test
    fun udp_closed_primary_fails_fast_and_circuit_breaker_skips_primary() {
        // Bind & immediately close a UDP port so ICMP Port Unreachable is returned immediately
        val closed = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val closedPort = closed.localPort
        closed.close()

        val fallbackSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val fallbackPort = fallbackSocket.localPort
        val ready = CountDownLatch(1)
        val worker = thread(start = true) {
            ready.countDown()
            repeat(2) {
                val buf = ByteArray(512)
                val pkt = DatagramPacket(buf, buf.size)
                fallbackSocket.receive(pkt)
                val reply = DatagramPacket(sampleDnsResponse, sampleDnsResponse.size, pkt.address, pkt.port)
                fallbackSocket.send(reply)
            }
            fallbackSocket.close()
        }
        assertTrue(ready.await(2, TimeUnit.SECONDS))

        var protectCallsFirst = 0
        val startMs = System.currentTimeMillis()
        val resp1 = DnsForwarder.forwardUdpWithFallback(
            dnsPayload = sampleDnsQuery,
            primaryHost = "127.0.0.1",
            primaryPort = closedPort,
            primaryTimeoutMs = 1500,
            fallbackHost = "127.0.0.1",
            fallbackPort = fallbackPort,
            fallbackTimeoutMs = 1000,
            protectSocket = { protectCallsFirst++ },
        )
        val elapsedMs = System.currentTimeMillis() - startMs

        // Second query during cooldown must bypass closed primary completely (only 1 protect call)
        var protectCallsSecond = 0
        val resp2 = DnsForwarder.forwardUdpWithFallback(
            dnsPayload = sampleDnsQuery,
            primaryHost = "127.0.0.1",
            primaryPort = closedPort,
            primaryTimeoutMs = 1500,
            fallbackHost = "127.0.0.1",
            fallbackPort = fallbackPort,
            fallbackTimeoutMs = 1000,
            protectSocket = { protectCallsSecond++ },
        )
        worker.join(2000)

        assertNotNull(resp1)
        assertNotNull(resp2)
        assertArrayEquals(sampleDnsResponse, resp1)
        assertArrayEquals(sampleDnsResponse, resp2)
        assertTrue("Expected fail-fast fallback (< 500ms), got ${elapsedMs}ms", elapsedMs < 500L)
        assertEquals(2, protectCallsFirst)
        assertEquals(1, protectCallsSecond)
    }

    @Test
    fun primary_cooldown_callback_fires_on_transitions_only() {
        val closed = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val closedPort = closed.localPort
        closed.close()

        val transitions = mutableListOf<Boolean>()
        DnsForwarder.onPrimaryCooldownChanged = { transitions.add(it) }
        try {
            DnsForwarder.forwardUdpWithFallback(
                dnsPayload = sampleDnsQuery,
                primaryHost = "127.0.0.1",
                primaryPort = closedPort,
                primaryTimeoutMs = 200,
                fallbackHost = "127.0.0.1",
                fallbackPort = closedPort,
                fallbackTimeoutMs = 200,
            )
            // Repeated call while already in cooldown should not re-emit true
            DnsForwarder.forwardUdpWithFallback(
                dnsPayload = sampleDnsQuery,
                primaryHost = "127.0.0.1",
                primaryPort = closedPort,
                primaryTimeoutMs = 200,
                fallbackHost = "127.0.0.1",
                fallbackPort = closedPort,
                fallbackTimeoutMs = 200,
            )
            DnsForwarder.resetCircuitBreaker()
            // Second reset should not re-emit false
            DnsForwarder.resetCircuitBreaker()

            assertEquals(listOf(true, false), transitions)
        } finally {
            DnsForwarder.onPrimaryCooldownChanged = null
        }
    }

    @Test
    fun isolated_weak_wifi_udp_timeout_does_not_mark_primary_down_or_alert() {
        val silentPrimary = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val silentPort = silentPrimary.localPort

        val fallbackSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val fallbackPort = fallbackSocket.localPort
        val ready = CountDownLatch(1)
        val worker = thread(start = true) {
            ready.countDown()
            val buf = ByteArray(512)
            val pkt = DatagramPacket(buf, buf.size)
            fallbackSocket.receive(pkt)
            val reply = DatagramPacket(sampleDnsResponse, sampleDnsResponse.size, pkt.address, pkt.port)
            fallbackSocket.send(reply)
            fallbackSocket.close()
        }
        assertTrue(ready.await(2, TimeUnit.SECONDS))

        val transitions = mutableListOf<Boolean>()
        DnsForwarder.onPrimaryCooldownChanged = { transitions.add(it) }
        try {
            val resp = DnsForwarder.forwardUdpWithFallback(
                dnsPayload = sampleDnsQuery,
                primaryHost = "127.0.0.1",
                primaryPort = silentPort,
                primaryTimeoutMs = 120,
                fallbackHost = "127.0.0.1",
                fallbackPort = fallbackPort,
                fallbackTimeoutMs = 1000,
            )
            silentPrimary.close()
            worker.join(2000)

            assertNotNull(resp)
            assertEquals(false, DnsForwarder.isPrimaryInCooldown())
            assertTrue("Isolated weak-WiFi timeout must not emit cooldown alert", transitions.isEmpty())
        } finally {
            DnsForwarder.onPrimaryCooldownChanged = null
        }
    }
}
