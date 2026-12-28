package com.adsinkdns.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

class R1AndroidSecurityAndBugsTest {

    @Test
    fun forwardUdpWithFallback_recovers_when_primary_returns_truncated_response() {
        val primarySocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val fallbackSocket = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        try {
            val validResp = ByteArray(16) { idx -> if (idx == 2) 0x81.toByte() else idx.toByte() }
            val primaryThread = Thread {
                val buf = ByteArray(64)
                val pkt = DatagramPacket(buf, buf.size)
                primarySocket.receive(pkt)
                // Send malformed <12 byte packet
                val shortPkt = DatagramPacket(byteArrayOf(1, 2, 3), 3, pkt.address, pkt.port)
                primarySocket.send(shortPkt)
            }
            val fallbackThread = Thread {
                val buf = ByteArray(64)
                val pkt = DatagramPacket(buf, buf.size)
                fallbackSocket.receive(pkt)
                val okPkt = DatagramPacket(validResp, validResp.size, pkt.address, pkt.port)
                fallbackSocket.send(okPkt)
            }
            primaryThread.start()
            fallbackThread.start()

            val query = ByteArray(16) { 0x11 }
            val result = DnsForwarder.forwardUdpWithFallback(
                dnsPayload = query,
                primaryHost = "127.0.0.1",
                primaryPort = primarySocket.localPort,
                primaryTimeoutMs = 500,
                fallbackHost = "127.0.0.1",
                fallbackPort = fallbackSocket.localPort,
                fallbackTimeoutMs = 500,
            )
            primaryThread.join(1000)
            fallbackThread.join(1000)
            assertNotNull(
                "forwardUdpWithFallback must try fallback when primary returns <12-byte packet",
                result,
            )
            assertEquals(16, result!!.size)
        } finally {
            primarySocket.close()
            fallbackSocket.close()
        }
    }

    @Test
    fun bootAutoStartHelper_updateState_preserves_concurrent_field_updates() {
        val tmpDir = Files.createTempDirectory("adsinkdns_r1_boot_race").toFile()
        val pool = Executors.newFixedThreadPool(2)
        try {
            repeat(20) {
                val latch = CountDownLatch(1)
                val f1 = pool.submit {
                    latch.await()
                    BootAutoStartHelper.updateState(tmpDir) { it.copy(launchAtStartup = true) }
                }
                val f2 = pool.submit {
                    latch.await()
                    BootAutoStartHelper.updateState(tmpDir) { it.copy(desiredShieldActive = true) }
                }
                latch.countDown()
                f1.get()
                f2.get()
            }
            val finalState = BootAutoStartHelper.readState(tmpDir)
            assertTrue("launchAtStartup must not be clobbered", finalState.launchAtStartup)
            assertTrue("desiredShieldActive must not be clobbered", finalState.desiredShieldActive)
        } finally {
            pool.shutdownNow()
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun android_security_config_invariants_proguard_ipv6_and_release_signing() {
        val proguard = File("proguard-rules.pro").readText()
        assertTrue(
            "proguard-rules.pro must keep VpnRustBridge JNI methods",
            proguard.contains("com.adsinkdns.app.VpnRustBridge"),
        )

        val vpnSrc = File("src/main/kotlin/com/adsinkdns/app/AdSinkDnsVpnService.kt").readText()
        assertTrue(
            "AdSinkDnsVpnService must configure an IPv6 TUN address/DNS to prevent IPv6 DNS leaks",
            vpnSrc.contains("fd00:ad51::"),
        )

        val gradle = File("build.gradle.kts").readText()
        assertFalse(
            "release buildType must not unconditionally hardcode debug signingConfig",
            gradle.contains("signingConfig = signingConfigs.getByName(\"debug\")"),
        )
    }
}
