package com.adsinkdns.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsVpnPacketCodecTest {

    private val clientIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 1)
    private val vpnDnsIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 2)
    private val otherIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 99)

    private fun sampleDnsQuery(queryId: Int = 0x1234, size: Int = 29): ByteArray {
        val dns = ByteArray(size)
        dns[0] = ((queryId ushr 8) and 0xFF).toByte()
        dns[1] = (queryId and 0xFF).toByte()
        dns[2] = 0x01 // RD=1
        dns[5] = 0x01 // QDCOUNT=1
        for (i in 12 until size) {
            dns[i] = ((i * 7) and 0x7F).toByte()
        }
        return dns
    }

    private fun buildIpv4UdpPacket(
        srcIp: ByteArray = clientIp,
        dstIp: ByteArray = vpnDnsIp,
        srcPort: Int = 51515,
        dstPort: Int = 53,
        payload: ByteArray = sampleDnsQuery(),
        ihlWords: Int = 5,
        flagsAndOffset: Int = 0x4000,
        protocol: Int = DnsVpnPacketCodec.PROTO_UDP,
        overrideIpTotalLen: Int? = null,
        overrideUdpLen: Int? = null,
    ): ByteArray {
        val ihlBytes = ihlWords * 4
        val udpLen = DnsVpnPacketCodec.UDP_HEADER_BYTES + payload.size
        val totalLen = ihlBytes + udpLen
        val packet = ByteArray(totalLen)
        packet[0] = ((4 shl 4) or (ihlWords and 0x0F)).toByte()
        DnsVpnPacketCodec.writeU16(packet, 2, overrideIpTotalLen ?: totalLen)
        DnsVpnPacketCodec.writeU16(packet, 4, 0x0001)
        DnsVpnPacketCodec.writeU16(packet, 6, flagsAndOffset)
        packet[8] = 64
        packet[9] = protocol.toByte()
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        DnsVpnPacketCodec.writeU16(packet, ihlBytes, srcPort)
        DnsVpnPacketCodec.writeU16(packet, ihlBytes + 2, dstPort)
        DnsVpnPacketCodec.writeU16(packet, ihlBytes + 4, overrideUdpLen ?: udpLen)
        System.arraycopy(payload, 0, packet, ihlBytes + DnsVpnPacketCodec.UDP_HEADER_BYTES, payload.size)
        return packet
    }

    private fun buildRawIpv4TcpPacket(
        srcIp: ByteArray = clientIp,
        dstIp: ByteArray = vpnDnsIp,
        srcPort: Int = 44123,
        dstPort: Int = 53,
        seqNum: Long = 1000L,
        ackNum: Long = 0L,
        flags: Int = DnsVpnPacketCodec.TCP_SYN,
        dataOffsetWords: Int = 5,
        payload: ByteArray = ByteArray(0),
    ): ByteArray {
        val ihlBytes = 20
        val tcpHeaderBytes = dataOffsetWords * 4
        val totalLen = ihlBytes + tcpHeaderBytes + payload.size
        val packet = ByteArray(totalLen)
        packet[0] = 0x45
        DnsVpnPacketCodec.writeU16(packet, 2, totalLen)
        DnsVpnPacketCodec.writeU16(packet, 6, 0x4000)
        packet[8] = 64
        packet[9] = DnsVpnPacketCodec.PROTO_TCP.toByte()
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        DnsVpnPacketCodec.writeU16(packet, ihlBytes, srcPort)
        DnsVpnPacketCodec.writeU16(packet, ihlBytes + 2, dstPort)
        DnsVpnPacketCodec.writeU32(packet, ihlBytes + 4, seqNum)
        DnsVpnPacketCodec.writeU32(packet, ihlBytes + 8, ackNum)
        packet[ihlBytes + 12] = ((dataOffsetWords and 0x0F) shl 4).toByte()
        packet[ihlBytes + 13] = (flags and 0x3F).toByte()
        DnsVpnPacketCodec.writeU16(packet, ihlBytes + 14, 65535)
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, ihlBytes + tcpHeaderBytes, payload.size)
        }
        return packet
    }

    @Test
    fun parseValidUdpDnsToVpnGateway() {
        val dns = sampleDnsQuery(queryId = 0x2468, size = 32)
        val packet = buildIpv4UdpPacket(srcPort = 54321, payload = dns)

        val parsed = DnsVpnPacketCodec.parseIpPacket(packet)
        assertTrue(parsed is DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery)
        val query = parsed as DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery
        assertArrayEquals(clientIp, query.srcIp)
        assertArrayEquals(vpnDnsIp, query.dstIp)
        assertEquals(54321, query.srcPort)
        assertEquals(53, query.dstPort)
        assertEquals(20, query.ihlBytes)
        assertEquals(0x2468, query.queryId)
        assertArrayEquals(dns, query.dnsPayload)
    }

    @Test
    fun parseUdpDnsWithIpv4OptionsIhlGreaterThan5() {
        val dns = sampleDnsQuery(queryId = 0x0102, size = 24)
        val packet = buildIpv4UdpPacket(ihlWords = 6, payload = dns)

        val parsed = DnsVpnPacketCodec.parseIpPacket(packet)
        assertTrue(parsed is DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery)
        val query = parsed as DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery
        assertEquals(24, query.ihlBytes)
        assertArrayEquals(dns, query.dnsPayload)
    }

    @Test
    fun parseWithLargerBackingBufferUsesIpTotalLength() {
        val dns = sampleDnsQuery(size = 17)
        val raw = buildIpv4UdpPacket(payload = dns)
        val tunBuffer = ByteArray(1500)
        System.arraycopy(raw, 0, tunBuffer, 0, raw.size)

        val parsed = DnsVpnPacketCodec.parseIpPacket(tunBuffer, raw.size)
        assertTrue(parsed is DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery)
        val query = parsed as DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery
        assertEquals(17, query.dnsPayload.size)
        assertArrayEquals(dns, query.dnsPayload)
    }

    @Test
    fun rejectNonIpv4Packet() {
        val ipv6 = ByteArray(40)
        ipv6[0] = 0x60 // version 6
        val parsed = DnsVpnPacketCodec.parseIpPacket(ipv6)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.NON_IPV4),
            parsed,
        )
    }

    @Test
    fun rejectTruncatedAndInvalidHeaderPackets() {
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.EMPTY_OR_TRUNCATED_IP),
            DnsVpnPacketCodec.parseIpPacket(ByteArray(0)),
        )
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.EMPTY_OR_TRUNCATED_IP),
            DnsVpnPacketCodec.parseIpPacket(ByteArray(19)),
        )

        val badIhl = buildIpv4UdpPacket()
        badIhl[0] = 0x44 // version=4, ihl=4 (<5)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.INVALID_IHL),
            DnsVpnPacketCodec.parseIpPacket(badIhl),
        )

        val badTotalLen = buildIpv4UdpPacket(overrideIpTotalLen = 10)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.TRUNCATED_IP_TOTAL_LENGTH),
            DnsVpnPacketCodec.parseIpPacket(badTotalLen),
        )

        val overTotalLen = buildIpv4UdpPacket(overrideIpTotalLen = 999)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.TRUNCATED_IP_TOTAL_LENGTH),
            DnsVpnPacketCodec.parseIpPacket(overTotalLen),
        )

        val truncatedUdp = ByteArray(24)
        truncatedUdp[0] = 0x45
        DnsVpnPacketCodec.writeU16(truncatedUdp, 2, 24)
        truncatedUdp[9] = DnsVpnPacketCodec.PROTO_UDP.toByte()
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.TRUNCATED_UDP),
            DnsVpnPacketCodec.parseIpPacket(truncatedUdp),
        )

        val invalidUdpLen = buildIpv4UdpPacket(overrideUdpLen = 4)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.INVALID_UDP_LENGTH),
            DnsVpnPacketCodec.parseIpPacket(invalidUdpLen),
        )
    }

    @Test
    fun rejectFragmentedIpv4ButAllowDontFragmentFlag() {
        val dfPacket = buildIpv4UdpPacket(flagsAndOffset = 0x4000)
        assertTrue(DnsVpnPacketCodec.parseIpPacket(dfPacket) is DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery)

        val moreFragments = buildIpv4UdpPacket(flagsAndOffset = 0x2000)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.FRAGMENTED_IP),
            DnsVpnPacketCodec.parseIpPacket(moreFragments),
        )

        val nonZeroOffset = buildIpv4UdpPacket(flagsAndOffset = 0x0008)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.FRAGMENTED_IP),
            DnsVpnPacketCodec.parseIpPacket(nonZeroOffset),
        )
    }

    @Test
    fun rejectWrongProtocolAndWrongDestination() {
        val icmp = buildIpv4UdpPacket(protocol = 1)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.UNSUPPORTED_PROTOCOL),
            DnsVpnPacketCodec.parseIpPacket(icmp),
        )

        val wrongIp = buildIpv4UdpPacket(dstIp = otherIp)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.WRONG_DESTINATION),
            DnsVpnPacketCodec.parseIpPacket(wrongIp),
        )

        val wrongPort = buildIpv4UdpPacket(dstPort = 5353)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.WRONG_DESTINATION),
            DnsVpnPacketCodec.parseIpPacket(wrongPort),
        )
    }

    @Test
    fun extractsHighBitQueryIdWithoutSignExtension() {
        val dns = sampleDnsQuery(queryId = 0xABCD, size = 20)
        val packet = buildIpv4UdpPacket(payload = dns)

        val query = DnsVpnPacketCodec.parseIpPacket(packet) as DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery
        assertEquals(0xABCD, query.queryId)
    }

    @Test
    fun rejectsTruncatedAndOversizedDnsPayloads() {
        val shortDns = buildIpv4UdpPacket(payload = ByteArray(11))
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.MALFORMED_OR_TRUNCATED_DNS),
            DnsVpnPacketCodec.parseIpPacket(shortDns),
        )

        val hugeDns = buildIpv4UdpPacket(payload = ByteArray(4097))
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.OVERSIZED_DNS),
            DnsVpnPacketCodec.parseIpPacket(hugeDns),
        )
    }

    @Test
    fun parsesTcpDnsAndRejectsMalformedTcp() {
        val framedQuery = byteArrayOf(0x00, 0x0C) + sampleDnsQuery(size = 12)
        val tcpPkt = buildRawIpv4TcpPacket(
            seqNum = 0x8000_0001L,
            ackNum = 0x1122_3344L,
            flags = DnsVpnPacketCodec.TCP_PSH or DnsVpnPacketCodec.TCP_ACK,
            dataOffsetWords = 6,
            payload = framedQuery,
        )

        val parsed = DnsVpnPacketCodec.parseIpPacket(tcpPkt)
        assertTrue(parsed is DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket)
        val tcp = parsed as DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket
        assertEquals(0x8000_0001L, tcp.seqNum)
        assertEquals(0x1122_3344L, tcp.ackNum)
        assertEquals(DnsVpnPacketCodec.TCP_PSH or DnsVpnPacketCodec.TCP_ACK, tcp.flags)
        assertArrayEquals(framedQuery, tcp.payload)

        val wrongPortTcp = buildRawIpv4TcpPacket(dstPort = 443)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.WRONG_DESTINATION),
            DnsVpnPacketCodec.parseIpPacket(wrongPortTcp),
        )

        val badOffsetTcp = buildRawIpv4TcpPacket(dataOffsetWords = 4, payload = ByteArray(4))
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(DnsVpnPacketCodec.PacketIgnoreReason.INVALID_TCP_DATA_OFFSET),
            DnsVpnPacketCodec.parseIpPacket(badOffsetTcp),
        )
    }

    @Test
    fun buildResponseSwapsEndpointsAndComputesValidChecksumsEvenAndOddPayload() {
        for (payloadSize in listOf(28, 33)) { // test both even and odd trailing-byte checksums
            val queryBytes = buildIpv4UdpPacket(srcPort = 61000, payload = sampleDnsQuery(size = 24))
            val query = DnsVpnPacketCodec.parseIpPacket(queryBytes) as DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery
            val dnsResp = sampleDnsQuery(queryId = query.queryId, size = payloadSize)

            val respPacket = DnsVpnPacketCodec.buildIpv4UdpResponse(query, dnsResp, ipId = 77)
            assertNotNull(respPacket)
            respPacket!!

            assertEquals(28 + payloadSize, respPacket.size)
            assertEquals(28 + payloadSize, DnsVpnPacketCodec.readU16(respPacket, 2))
            assertArrayEquals(vpnDnsIp, respPacket.copyOfRange(12, 16))
            assertArrayEquals(clientIp, respPacket.copyOfRange(16, 20))
            assertEquals(53, DnsVpnPacketCodec.readU16(respPacket, 20))
            assertEquals(61000, DnsVpnPacketCodec.readU16(respPacket, 22))
            assertEquals(8 + payloadSize, DnsVpnPacketCodec.readU16(respPacket, 24))
            assertArrayEquals(dnsResp, respPacket.copyOfRange(28, respPacket.size))

            assertTrue(DnsVpnPacketCodec.verifyIpv4HeaderChecksum(respPacket, 0, 20))
            assertTrue(
                DnsVpnPacketCodec.verifyTransportChecksum(
                    srcIp = vpnDnsIp,
                    dstIp = clientIp,
                    protocol = DnsVpnPacketCodec.PROTO_UDP,
                    segment = respPacket,
                    segmentOffset = 20,
                    segmentLength = 8 + payloadSize,
                ),
            )
        }
    }

    @Test
    fun udpChecksumZeroMapsToFfffPerRfc768() {
        // Craft deterministic 12-byte DNS payload so pseudo-header + UDP header + payload
        // sums to 0xFFFF in 16-bit one's complement (inverted checksum == 0x0000 -> 0xFFFF).
        val basePayload = ByteArray(12)
        val packetWithZeroPad = DnsVpnPacketCodec.buildIpv4UdpResponse(
            srcIp = vpnDnsIp,
            dstIp = clientIp,
            srcPort = 53,
            dstPort = 50000,
            dnsPayload = basePayload,
        )!!
        // Read current checksum on basePayload (all zeros), then set basePayload[10..11]
        // equal to current checksum's 16-bit value so sum increases by ~baseSum -> 0xFFFF.
        val currentChecksum = DnsVpnPacketCodec.readU16(packetWithZeroPad, 26)
        basePayload[10] = ((currentChecksum ushr 8) and 0xFF).toByte()
        basePayload[11] = (currentChecksum and 0xFF).toByte()

        val zeroChecksumPacket = DnsVpnPacketCodec.buildIpv4UdpResponse(
            srcIp = vpnDnsIp,
            dstIp = clientIp,
            srcPort = 53,
            dstPort = 50000,
            dnsPayload = basePayload,
        )!!

        val encodedChecksum = DnsVpnPacketCodec.readU16(zeroChecksumPacket, 26)
        assertEquals(0xFFFF, encodedChecksum)
        assertTrue(
            DnsVpnPacketCodec.verifyTransportChecksum(
                srcIp = vpnDnsIp,
                dstIp = clientIp,
                protocol = DnsVpnPacketCodec.PROTO_UDP,
                segment = zeroChecksumPacket,
                segmentOffset = 20,
                segmentLength = 20,
            ),
        )
    }

    @Test
    fun buildResponseRejectsMalformedAndOversizedPayloads() {
        assertNull(
            DnsVpnPacketCodec.buildIpv4UdpResponse(
                srcIp = vpnDnsIp,
                dstIp = clientIp,
                srcPort = 53,
                dstPort = 50000,
                dnsPayload = ByteArray(11),
            ),
        )
        assertNull(
            DnsVpnPacketCodec.buildIpv4UdpResponse(
                srcIp = vpnDnsIp,
                dstIp = clientIp,
                srcPort = 53,
                dstPort = 50000,
                dnsPayload = ByteArray(4097),
            ),
        )
    }

    @Test
    fun buildIpv4TcpPacketProducesValidHeadersAndChecksums() {
        val payload = byteArrayOf(0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05)
        val tcpPacket = DnsVpnPacketCodec.buildIpv4TcpPacket(
            srcIp = vpnDnsIp,
            dstIp = clientIp,
            srcPort = 53,
            dstPort = 44123,
            seqNum = 9001L,
            ackNum = 1001L,
            flags = DnsVpnPacketCodec.TCP_PSH or DnsVpnPacketCodec.TCP_ACK,
            payload = payload,
            ipId = 9,
        )
        assertNotNull(tcpPacket)
        tcpPacket!!

        assertEquals(40 + payload.size, tcpPacket.size)
        assertTrue(DnsVpnPacketCodec.verifyIpv4HeaderChecksum(tcpPacket, 0, 20))
        assertTrue(
            DnsVpnPacketCodec.verifyTransportChecksum(
                srcIp = vpnDnsIp,
                dstIp = clientIp,
                protocol = DnsVpnPacketCodec.PROTO_TCP,
                segment = tcpPacket,
                segmentOffset = 20,
                segmentLength = 20 + payload.size,
            ),
        )
    }

    @Test
    fun parseRejectsEmptyAndTruncatedIpv4Packets() {
        val empty = ByteArray(0)
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(
                DnsVpnPacketCodec.PacketIgnoreReason.EMPTY_OR_TRUNCATED_IP,
            ),
            DnsVpnPacketCodec.parseIpPacket(empty, 0, vpnDnsIp),
        )

        val tooShort = ByteArray(19)
        tooShort[0] = 0x45
        assertEquals(
            DnsVpnPacketCodec.ParsedVpnPacket.Ignored(
                DnsVpnPacketCodec.PacketIgnoreReason.EMPTY_OR_TRUNCATED_IP,
            ),
            DnsVpnPacketCodec.parseIpPacket(tooShort, tooShort.size, vpnDnsIp),
        )
    }
}
