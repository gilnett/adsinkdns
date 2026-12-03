package com.adsinkdns.app

/**
 * Pure-Kotlin IPv4 / UDP / TCP packet codec and RFC 1071 checksum engine for
 * local DNS VPN interception. Contains zero `android.*` imports so it can
 * be unit-tested directly on the JVM.
 */
object DnsVpnPacketCodec {
    const val VPN_CLIENT_ADDRESS = "10.215.173.1"
    const val VPN_CLIENT_PREFIX = 24
    const val VPN_DNS_ADDRESS = "10.215.173.2"
    val VPN_DNS_BYTES = byteArrayOf(10, 215.toByte(), 173.toByte(), 2)
    const val VPN_DNS_PORT = 53

    const val LOCAL_DNS_HOST = "127.0.0.1"
    const val DEFAULT_LOCAL_DNS_PORT = 15353

    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val MIN_IPV4_HEADER_BYTES = 20
    const val UDP_HEADER_BYTES = 8
    const val MIN_TCP_HEADER_BYTES = 20
    const val MIN_DNS_HEADER_BYTES = 12
    const val MAX_DNS_PAYLOAD_BYTES = 4096

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    enum class PacketIgnoreReason {
        EMPTY_OR_TRUNCATED_IP,
        NON_IPV4,
        INVALID_IHL,
        TRUNCATED_IP_TOTAL_LENGTH,
        FRAGMENTED_IP,
        UNSUPPORTED_PROTOCOL,
        WRONG_DESTINATION,
        TRUNCATED_UDP,
        INVALID_UDP_LENGTH,
        MALFORMED_OR_TRUNCATED_DNS,
        OVERSIZED_DNS,
        TRUNCATED_TCP,
        INVALID_TCP_DATA_OFFSET,
    }

    sealed interface ParsedVpnPacket {
        data class UdpDnsQuery(
            val srcIp: ByteArray,
            val dstIp: ByteArray,
            val srcPort: Int,
            val dstPort: Int,
            val ihlBytes: Int,
            val queryId: Int,
            val dnsPayload: ByteArray,
        ) : ParsedVpnPacket {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is UdpDnsQuery) return false
                return srcIp.contentEquals(other.srcIp) &&
                    dstIp.contentEquals(other.dstIp) &&
                    srcPort == other.srcPort &&
                    dstPort == other.dstPort &&
                    ihlBytes == other.ihlBytes &&
                    queryId == other.queryId &&
                    dnsPayload.contentEquals(other.dnsPayload)
            }

            override fun hashCode(): Int {
                var result = srcIp.contentHashCode()
                result = 31 * result + dstIp.contentHashCode()
                result = 31 * result + srcPort
                result = 31 * result + dstPort
                result = 31 * result + ihlBytes
                result = 31 * result + queryId
                result = 31 * result + dnsPayload.contentHashCode()
                return result
            }
        }

        data class TcpDnsPacket(
            val srcIp: ByteArray,
            val dstIp: ByteArray,
            val srcPort: Int,
            val dstPort: Int,
            val ihlBytes: Int,
            val seqNum: Long,
            val ackNum: Long,
            val flags: Int,
            val windowSize: Int,
            val payload: ByteArray,
        ) : ParsedVpnPacket {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is TcpDnsPacket) return false
                return srcIp.contentEquals(other.srcIp) &&
                    dstIp.contentEquals(other.dstIp) &&
                    srcPort == other.srcPort &&
                    dstPort == other.dstPort &&
                    ihlBytes == other.ihlBytes &&
                    seqNum == other.seqNum &&
                    ackNum == other.ackNum &&
                    flags == other.flags &&
                    windowSize == other.windowSize &&
                    payload.contentEquals(other.payload)
            }

            override fun hashCode(): Int {
                var result = srcIp.contentHashCode()
                result = 31 * result + dstIp.contentHashCode()
                result = 31 * result + srcPort
                result = 31 * result + dstPort
                result = 31 * result + ihlBytes
                result = 31 * result + seqNum.hashCode()
                result = 31 * result + ackNum.hashCode()
                result = 31 * result + flags
                result = 31 * result + windowSize
                result = 31 * result + payload.contentHashCode()
                return result
            }
        }

        data class Ignored(val reason: PacketIgnoreReason) : ParsedVpnPacket
    }

    fun parseIpPacket(
        packet: ByteArray,
        length: Int = packet.size,
        targetDnsIp: ByteArray = VPN_DNS_BYTES,
        targetDnsPort: Int = VPN_DNS_PORT,
    ): ParsedVpnPacket {
        if (length < MIN_IPV4_HEADER_BYTES || length > packet.size) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.EMPTY_OR_TRUNCATED_IP)
        }

        val versionIhl = packet[0].toInt() and 0xFF
        val version = (versionIhl ushr 4) and 0x0F
        if (version != 4) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.NON_IPV4)
        }

        val ihlWords = versionIhl and 0x0F
        val ihlBytes = ihlWords * 4
        if (ihlWords < 5 || ihlBytes > length) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.INVALID_IHL)
        }

        val totalLength = readU16(packet, 2)
        if (totalLength < ihlBytes || totalLength > length) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.TRUNCATED_IP_TOTAL_LENGTH)
        }

        val flagsAndOffset = readU16(packet, 6)
        if ((flagsAndOffset and 0x3FFF) != 0) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.FRAGMENTED_IP)
        }

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTO_UDP && protocol != PROTO_TCP) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.UNSUPPORTED_PROTOCOL)
        }

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        return if (protocol == PROTO_UDP) {
            parseUdpSegment(
                packet = packet,
                ihlBytes = ihlBytes,
                totalLength = totalLength,
                srcIp = srcIp,
                dstIp = dstIp,
                targetDnsIp = targetDnsIp,
                targetDnsPort = targetDnsPort,
            )
        } else {
            parseTcpSegment(
                packet = packet,
                ihlBytes = ihlBytes,
                totalLength = totalLength,
                srcIp = srcIp,
                dstIp = dstIp,
                targetDnsIp = targetDnsIp,
                targetDnsPort = targetDnsPort,
            )
        }
    }

    private fun parseUdpSegment(
        packet: ByteArray,
        ihlBytes: Int,
        totalLength: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        targetDnsIp: ByteArray,
        targetDnsPort: Int,
    ): ParsedVpnPacket {
        if (totalLength < ihlBytes + UDP_HEADER_BYTES) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.TRUNCATED_UDP)
        }

        val srcPort = readU16(packet, ihlBytes)
        val dstPort = readU16(packet, ihlBytes + 2)
        val udpLength = readU16(packet, ihlBytes + 4)

        if (udpLength < UDP_HEADER_BYTES || ihlBytes + udpLength > totalLength) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.INVALID_UDP_LENGTH)
        }

        if (!dstIp.contentEquals(targetDnsIp) || dstPort != targetDnsPort) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.WRONG_DESTINATION)
        }

        val dnsLength = udpLength - UDP_HEADER_BYTES
        if (dnsLength < MIN_DNS_HEADER_BYTES) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.MALFORMED_OR_TRUNCATED_DNS)
        }
        if (dnsLength > MAX_DNS_PAYLOAD_BYTES) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.OVERSIZED_DNS)
        }

        val dnsStart = ihlBytes + UDP_HEADER_BYTES
        val dnsPayload = packet.copyOfRange(dnsStart, dnsStart + dnsLength)
        val queryId = readU16(dnsPayload, 0)

        return ParsedVpnPacket.UdpDnsQuery(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            ihlBytes = ihlBytes,
            queryId = queryId,
            dnsPayload = dnsPayload,
        )
    }

    private fun parseTcpSegment(
        packet: ByteArray,
        ihlBytes: Int,
        totalLength: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        targetDnsIp: ByteArray,
        targetDnsPort: Int,
    ): ParsedVpnPacket {
        if (totalLength < ihlBytes + MIN_TCP_HEADER_BYTES) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.TRUNCATED_TCP)
        }

        val srcPort = readU16(packet, ihlBytes)
        val dstPort = readU16(packet, ihlBytes + 2)
        val dataOffsetWords = (packet[ihlBytes + 12].toInt() ushr 4) and 0x0F
        val dataOffsetBytes = dataOffsetWords * 4

        if (dataOffsetBytes < MIN_TCP_HEADER_BYTES || ihlBytes + dataOffsetBytes > totalLength) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.INVALID_TCP_DATA_OFFSET)
        }

        if (!dstIp.contentEquals(targetDnsIp) || dstPort != targetDnsPort) {
            return ParsedVpnPacket.Ignored(PacketIgnoreReason.WRONG_DESTINATION)
        }

        val seqNum = readU32(packet, ihlBytes + 4)
        val ackNum = readU32(packet, ihlBytes + 8)
        val flags = packet[ihlBytes + 13].toInt() and 0x3F
        val windowSize = readU16(packet, ihlBytes + 14)
        val payloadStart = ihlBytes + dataOffsetBytes
        val payload = if (payloadStart < totalLength) {
            packet.copyOfRange(payloadStart, totalLength)
        } else {
            ByteArray(0)
        }

        return ParsedVpnPacket.TcpDnsPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            ihlBytes = ihlBytes,
            seqNum = seqNum,
            ackNum = ackNum,
            flags = flags,
            windowSize = windowSize,
            payload = payload,
        )
    }

    fun buildIpv4UdpResponse(
        query: ParsedVpnPacket.UdpDnsQuery,
        dnsResponse: ByteArray,
        ipId: Int = 0,
    ): ByteArray? {
        return buildIpv4UdpResponse(
            srcIp = query.dstIp,
            dstIp = query.srcIp,
            srcPort = query.dstPort,
            dstPort = query.srcPort,
            dnsPayload = dnsResponse,
            ipId = ipId,
        )
    }

    fun buildIpv4UdpResponse(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        dnsPayload: ByteArray,
        ipId: Int = 0,
    ): ByteArray? {
        if (srcIp.size != 4 || dstIp.size != 4) return null
        if (dnsPayload.size < MIN_DNS_HEADER_BYTES || dnsPayload.size > MAX_DNS_PAYLOAD_BYTES) {
            return null
        }

        val udpLength = UDP_HEADER_BYTES + dnsPayload.size
        val totalLength = MIN_IPV4_HEADER_BYTES + udpLength
        if (totalLength > 65535) return null

        val packet = ByteArray(totalLength)
        writeIpv4Header(
            packet = packet,
            totalLength = totalLength,
            ipId = ipId,
            protocol = PROTO_UDP,
            srcIp = srcIp,
            dstIp = dstIp,
        )

        val udpOffset = MIN_IPV4_HEADER_BYTES
        writeU16(packet, udpOffset, srcPort)
        writeU16(packet, udpOffset + 2, dstPort)
        writeU16(packet, udpOffset + 4, udpLength)
        writeU16(packet, udpOffset + 6, 0)
        System.arraycopy(dnsPayload, 0, packet, udpOffset + UDP_HEADER_BYTES, dnsPayload.size)

        val udpChecksum = computeUdpChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            udpSegment = packet,
            segmentOffset = udpOffset,
            udpLength = udpLength,
        )
        writeU16(packet, udpOffset + 6, udpChecksum)
        return packet
    }

    fun buildIpv4TcpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = ByteArray(0),
        ipId: Int = 0,
    ): ByteArray? {
        if (srcIp.size != 4 || dstIp.size != 4) return null
        val tcpLength = MIN_TCP_HEADER_BYTES + payload.size
        val totalLength = MIN_IPV4_HEADER_BYTES + tcpLength
        if (totalLength > 65535) return null

        val packet = ByteArray(totalLength)
        writeIpv4Header(
            packet = packet,
            totalLength = totalLength,
            ipId = ipId,
            protocol = PROTO_TCP,
            srcIp = srcIp,
            dstIp = dstIp,
        )

        val tcpOffset = MIN_IPV4_HEADER_BYTES
        writeU16(packet, tcpOffset, srcPort)
        writeU16(packet, tcpOffset + 2, dstPort)
        writeU32(packet, tcpOffset + 4, seqNum)
        writeU32(packet, tcpOffset + 8, ackNum)
        packet[tcpOffset + 12] = 0x50.toByte() // 5 * 4 = 20 bytes TCP header
        packet[tcpOffset + 13] = (flags and 0x3F).toByte()
        writeU16(packet, tcpOffset + 14, windowSize)
        writeU16(packet, tcpOffset + 16, 0) // checksum placeholder
        writeU16(packet, tcpOffset + 18, 0) // urgent pointer

        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, tcpOffset + MIN_TCP_HEADER_BYTES, payload.size)
        }

        val tcpChecksum = computeTcpChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            tcpSegment = packet,
            segmentOffset = tcpOffset,
            tcpLength = tcpLength,
        )
        writeU16(packet, tcpOffset + 16, tcpChecksum)
        return packet
    }

    fun computeIpv4HeaderChecksum(
        packet: ByteArray,
        offset: Int = 0,
        ihlBytes: Int = MIN_IPV4_HEADER_BYTES,
    ): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < ihlBytes) {
            if (i != 10) {
                sum += readU16(packet, offset + i).toLong()
            }
            i += 2
        }
        return foldAndInvert(sum)
    }

    fun computeUdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        segmentOffset: Int = 0,
        udpLength: Int = udpSegment.size - segmentOffset,
    ): Int {
        val checksum = computeTransportChecksumRaw(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PROTO_UDP,
            segment = udpSegment,
            segmentOffset = segmentOffset,
            segmentLength = udpLength,
            checksumFieldRelativeOffset = 6,
        )
        return if (checksum == 0) 0xFFFF else checksum
    }

    fun computeTcpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        tcpSegment: ByteArray,
        segmentOffset: Int = 0,
        tcpLength: Int = tcpSegment.size - segmentOffset,
    ): Int {
        return computeTransportChecksumRaw(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = PROTO_TCP,
            segment = tcpSegment,
            segmentOffset = segmentOffset,
            segmentLength = tcpLength,
            checksumFieldRelativeOffset = 16,
        )
    }

    /**
     * Verifies an IPv4 header's RFC 1071 checksum (full header including checksum field sums to 0xFFFF).
     */
    fun verifyIpv4HeaderChecksum(
        packet: ByteArray,
        offset: Int = 0,
        ihlBytes: Int = MIN_IPV4_HEADER_BYTES,
    ): Boolean {
        if (offset < 0 || ihlBytes < MIN_IPV4_HEADER_BYTES || offset + ihlBytes > packet.size) {
            return false
        }
        var sum = 0L
        var i = 0
        while (i + 1 < ihlBytes) {
            sum += readU16(packet, offset + i).toLong()
            i += 2
        }
        return foldAndInvert(sum) == 0
    }

    /**
     * Verifies a UDP or TCP segment's RFC 1071 checksum over pseudo-header + full segment.
     */
    fun verifyTransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        segment: ByteArray,
        segmentOffset: Int = 0,
        segmentLength: Int = segment.size - segmentOffset,
    ): Boolean {
        if (srcIp.size != 4 || dstIp.size != 4) return false
        if (segmentOffset < 0 || segmentLength < 0 || segmentOffset + segmentLength > segment.size) {
            return false
        }
        val result = computeTransportChecksumRaw(
            srcIp = srcIp,
            dstIp = dstIp,
            protocol = protocol,
            segment = segment,
            segmentOffset = segmentOffset,
            segmentLength = segmentLength,
            checksumFieldRelativeOffset = -1, // include checksum field in verification
        )
        return result == 0
    }

    private fun computeTransportChecksumRaw(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        segment: ByteArray,
        segmentOffset: Int,
        segmentLength: Int,
        checksumFieldRelativeOffset: Int,
    ): Int {
        var sum = 0L
        sum += readU16(srcIp, 0).toLong()
        sum += readU16(srcIp, 2).toLong()
        sum += readU16(dstIp, 0).toLong()
        sum += readU16(dstIp, 2).toLong()
        sum += (protocol and 0xFF).toLong()
        sum += (segmentLength and 0xFFFF).toLong()

        var i = 0
        while (i + 1 < segmentLength) {
            if (i != checksumFieldRelativeOffset) {
                sum += readU16(segment, segmentOffset + i).toLong()
            }
            i += 2
        }
        if (i < segmentLength) {
            val oddByte = segment[segmentOffset + i].toInt() and 0xFF
            sum += (oddByte shl 8).toLong()
        }
        return foldAndInvert(sum)
    }

    private fun foldAndInvert(initialSum: Long): Int {
        var sum = initialSum
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv().toInt()) and 0xFFFF
    }

    private fun writeIpv4Header(
        packet: ByteArray,
        totalLength: Int,
        ipId: Int,
        protocol: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
    ) {
        packet[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        packet[1] = 0x00
        writeU16(packet, 2, totalLength)
        writeU16(packet, 4, ipId)
        writeU16(packet, 6, 0x4000) // Don't Fragment
        packet[8] = 64.toByte() // TTL
        packet[9] = (protocol and 0xFF).toByte()
        writeU16(packet, 10, 0)
        System.arraycopy(srcIp, 0, packet, 12, 4)
        System.arraycopy(dstIp, 0, packet, 16, 4)
        val ipChecksum = computeIpv4HeaderChecksum(packet, 0, MIN_IPV4_HEADER_BYTES)
        writeU16(packet, 10, ipChecksum)
    }

    fun readU16(bytes: ByteArray, offset: Int): Int {
        return ((bytes[offset].toInt() and 0xFF) shl 8) or
            (bytes[offset + 1].toInt() and 0xFF)
    }

    fun readU32(bytes: ByteArray, offset: Int): Long {
        return ((bytes[offset].toLong() and 0xFFL) shl 24) or
            ((bytes[offset + 1].toLong() and 0xFFL) shl 16) or
            ((bytes[offset + 2].toLong() and 0xFFL) shl 8) or
            (bytes[offset + 3].toLong() and 0xFFL)
    }

    fun writeU16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = ((value ushr 8) and 0xFF).toByte()
        bytes[offset + 1] = (value and 0xFF).toByte()
    }

    fun writeU32(bytes: ByteArray, offset: Int, value: Long) {
        bytes[offset] = ((value ushr 24) and 0xFFL).toByte()
        bytes[offset + 1] = ((value ushr 16) and 0xFFL).toByte()
        bytes[offset + 2] = ((value ushr 8) and 0xFFL).toByte()
        bytes[offset + 3] = (value and 0xFFL).toByte()
    }
}
