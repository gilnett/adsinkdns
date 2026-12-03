package com.adsinkdns.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.widget.RemoteViews
import com.adsinkdns.app.adsinkdns_app.MainActivity
import com.adsinkdns.app.adsinkdns_app.R
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Local-only Android VpnService that establishes a split-route TUN interface
 * (`10.215.173.1/24`, DNS `10.215.173.2/32`) and forwards UDP/TCP DNS queries
 * to the in-process Rust DNS proxy on `127.0.0.1:15353`.
 */
class AdSinkDnsVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.adsinkdns.app.VPN_START"
        const val ACTION_STOP = "com.adsinkdns.app.VPN_STOP"
        const val ACTION_SET_NOTIFICATIONS = "com.adsinkdns.app.SET_NOTIFICATIONS"
        const val EXTRA_DNS_PORT = "dns_port"
        const val EXTRA_NOTIFICATIONS_ENABLED = "notifications_enabled"

        private const val NOTIFICATION_ID = 41001
        private const val NOTIFICATION_CHANNEL_ID = "adsinkdns_local_dns_vpn"
        private const val TUN_READ_BUFFER_SIZE = 4096
        private const val UDP_TIMEOUT_MS = 2000
        private const val TCP_TIMEOUT_MS = 5000
        private const val TCP_IDLE_TIMEOUT_MS = 5000L
        private const val MAX_TCP_SESSIONS = 64
        private const val MAX_TCP_SEGMENT_PAYLOAD = 1400

        val isRunning = AtomicBoolean(false)
    }

    private data class TcpFlowKey(
        val srcIpInt: Int,
        val srcPort: Int,
        val dstIpInt: Int,
        val dstPort: Int,
    )

    private enum class TcpState {
        SYN_RECEIVED,
        ESTABLISHED,
        CLOSED,
    }

    private class TcpDnsSession(
        val key: TcpFlowKey,
        val clientIp: ByteArray,
        val clientPort: Int,
        val serverIp: ByteArray,
        val serverPort: Int,
        var clientNextSeq: Long,
        var serverSeq: Long,
        var state: TcpState,
        var lastActivityMs: Long,
    ) {
        val incomingBuffer = ByteArrayOutputStream()
        var forwarded = false
    }

    private val writeLock = Any()
    private val ipIdGenerator = AtomicInteger(1)
    private val tcpSessions = ConcurrentHashMap<TcpFlowKey, TcpDnsSession>()
    private val totalQueriesCount = AtomicLong(0L)
    private val blockedQueriesCount = AtomicLong(0L)
    private val lastNotificationUpdateMs = AtomicLong(0L)

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var tunOutput: FileOutputStream? = null

    @Volatile
    private var readerThread: Thread? = null

    @Volatile
    private var workerPool: ThreadPoolExecutor? = null

    @Volatile
    private var activeDnsPort: Int = DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT

    @Volatile
    private var notificationsEnabled: Boolean = true

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP) {
            clearVpnActiveMarker()
            stopVpn()
            return START_NOT_STICKY
        }
        if (action == ACTION_SET_NOTIFICATIONS) {
            notificationsEnabled = intent.getBooleanExtra(EXTRA_NOTIFICATIONS_ENABLED, true)
            if (isRunning.get()) {
                startForegroundWithNotification()
            }
            return START_STICKY
        }

        if (intent != null && intent.hasExtra(EXTRA_NOTIFICATIONS_ENABLED)) {
            notificationsEnabled = intent.getBooleanExtra(EXTRA_NOTIFICATIONS_ENABLED, true)
        }

        startForegroundWithNotification()

        val requestedPort = intent?.getIntExtra(
            EXTRA_DNS_PORT,
            DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT,
        ) ?: DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
        val validPort = if (requestedPort in 1..65535) {
            requestedPort
        } else {
            DnsVpnPacketCodec.DEFAULT_LOCAL_DNS_PORT
        }

        if (isRunning.get() && tunInterface != null && activeDnsPort == validPort) {
            return START_STICKY
        }

        startTunnel(validPort)
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Keep the isolated :vpn service alive when the UI task is swiped away or autocleaned.
    }

    override fun onRevoke() {
        clearVpnActiveMarker()
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startForegroundWithNotification() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "AdSinkDNS Local DNS",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Silent VPN and DNS blocker status"
                setShowBadge(false)
                enableVibration(false)
                setSound(null, null)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }

        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val blocked = blockedQueriesCount.get()
        val total = totalQueriesCount.get()
        val statusText = if (notificationsEnabled) {
            "Blocked: $blocked · Queries: $total"
        } else {
            "VPN & DNS Blocker: Silent"
        }

        val stopIntent = Intent(this, AdSinkDnsVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val metricViews = RemoteViews(packageName, R.layout.notification_metric_vpn).apply {
            setTextViewText(R.id.metric_blocked_value, blocked.toString())
            setTextViewText(R.id.metric_queries_value, total.toString())
            setTextViewText(
                R.id.metric_status_value,
                if (notificationsEnabled) "Active" else "Silent",
            )
        }

        builder
            .setContentTitle("AdSinkDNS")
            .setContentText(statusText)
            .setSubText("Local DNS")
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            builder
                .setStyle(Notification.DecoratedCustomViewStyle())
                .setCustomBigContentView(metricViews)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            @Suppress("DEPRECATION")
            builder.addAction(
                Notification.Action.Builder(
                    null,
                    "Stop",
                    stopPendingIntent,
                ).build(),
            )
        }

        return builder.build()
    }

    @Synchronized
    private fun startTunnel(localDnsPort: Int) {
        teardownTunnelResources()

        val builder = Builder()
            .setSession("AdSinkDNS Local DNS")
            .addAddress(DnsVpnPacketCodec.VPN_CLIENT_ADDRESS, DnsVpnPacketCodec.VPN_CLIENT_PREFIX)
            .addRoute(DnsVpnPacketCodec.VPN_DNS_ADDRESS, 32)
            .addDnsServer(DnsVpnPacketCodec.VPN_DNS_ADDRESS)
            .setMtu(1500)
            .setUnderlyingNetworks(null)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: PackageManager.NameNotFoundException) {
            // Package lookup should always succeed for own package; ignore defensively.
        }

        val established = try {
            builder.establish()
        } catch (_: SecurityException) {
            null
        } catch (_: IllegalStateException) {
            null
        }

        if (established == null) {
            stopVpn()
            return
        }

        tunInterface = established
        tunOutput = FileOutputStream(established.fileDescriptor)
        activeDnsPort = localDnsPort
        isRunning.set(true)
        writeVpnActiveMarker()

        val executor = ThreadPoolExecutor(
            4,
            32,
            30L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(256),
            ThreadPoolExecutor.DiscardPolicy(),
        )
        workerPool = executor

        val thread = Thread(
            { runTunReadLoop(established, localDnsPort, executor) },
            "AdSinkDNSVpnTunReader",
        )
        readerThread = thread
        thread.start()
    }

    private fun runTunReadLoop(
        pfd: ParcelFileDescriptor,
        localDnsPort: Int,
        executor: ThreadPoolExecutor,
    ) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buffer = ByteArray(TUN_READ_BUFFER_SIZE)

        while (isRunning.get() && !Thread.currentThread().isInterrupted) {
            val bytesRead = try {
                input.read(buffer)
            } catch (_: IOException) {
                break
            }
            if (bytesRead <= 0) {
                if (bytesRead < 0) break
                continue
            }

            when (val parsed = DnsVpnPacketCodec.parseIpPacket(buffer, bytesRead)) {
                is DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery -> {
                    executor.execute {
                        handleUdpDnsQuery(parsed, localDnsPort)
                    }
                }
                is DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket -> {
                    executor.execute {
                        handleTcpDnsPacket(parsed, localDnsPort)
                    }
                }
                is DnsVpnPacketCodec.ParsedVpnPacket.Ignored -> {
                    // Non-DNS or malformed/fragmented traffic ignored cleanly.
                }
            }
        }
    }

    private fun forwardUdpSingle(
        dnsPayload: ByteArray,
        host: String,
        port: Int,
        timeoutMs: Int,
    ): ByteArray? {
        DatagramSocket().use { socket ->
            protect(socket)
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

    private fun handleUdpDnsQuery(
        query: DnsVpnPacketCodec.ParsedVpnPacket.UdpDnsQuery,
        localDnsPort: Int,
    ) {
        if (!isRunning.get()) return
        val dnsResp = try {
            forwardUdpSingle(
                query.dnsPayload,
                DnsVpnPacketCodec.LOCAL_DNS_HOST,
                localDnsPort,
                1200,
            )
        } catch (_: IOException) {
            // Fallback to protected upstream if local loopback proxy is unavailable/frozen.
            try {
                forwardUdpSingle(query.dnsPayload, "1.1.1.1", 53, UDP_TIMEOUT_MS)
            } catch (_: IOException) {
                null
            }
        } ?: return

        val ipResp = DnsVpnPacketCodec.buildIpv4UdpResponse(
            query = query,
            dnsResponse = dnsResp,
            ipId = nextIpId(),
        ) ?: return
        writeTunPacket(ipResp)
        recordDnsResponseAndMaybeNotify(dnsResp)
    }

    private fun handleTcpDnsPacket(
        pkt: DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket,
        localDnsPort: Int,
    ) {
        if (!isRunning.get()) return
        pruneExpiredTcpSessions()

        val key = TcpFlowKey(
            srcIpInt = ipBytesToInt(pkt.srcIp),
            srcPort = pkt.srcPort,
            dstIpInt = ipBytesToInt(pkt.dstIp),
            dstPort = pkt.dstPort,
        )

        if ((pkt.flags and DnsVpnPacketCodec.TCP_RST) != 0) {
            tcpSessions.remove(key)
            return
        }

        val isSyn = (pkt.flags and DnsVpnPacketCodec.TCP_SYN) != 0
        val isAck = (pkt.flags and DnsVpnPacketCodec.TCP_ACK) != 0
        val isFin = (pkt.flags and DnsVpnPacketCodec.TCP_FIN) != 0

        if (isSyn && !isAck) {
            if (tcpSessions.size >= MAX_TCP_SESSIONS) {
                emitTcpRst(pkt)
                return
            }
            val initialServerSeq = (System.nanoTime() and 0x7FFF_FFFFL)
            val nextClientSeq = (pkt.seqNum + 1L) and 0xFFFF_FFFFL
            val session = TcpDnsSession(
                key = key,
                clientIp = pkt.srcIp,
                clientPort = pkt.srcPort,
                serverIp = pkt.dstIp,
                serverPort = pkt.dstPort,
                clientNextSeq = nextClientSeq,
                serverSeq = initialServerSeq,
                state = TcpState.SYN_RECEIVED,
                lastActivityMs = System.currentTimeMillis(),
            )
            synchronized(session) {
                tcpSessions[key] = session
                val synAck = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_SYN or DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                session.serverSeq = (session.serverSeq + 1L) and 0xFFFF_FFFFL
                if (synAck != null) {
                    writeTunPacket(synAck)
                }
            }
            return
        }

        val session = tcpSessions[key]
        if (session == null) {
            if (isAck || pkt.payload.isNotEmpty() || isFin) {
                emitTcpRst(pkt)
            }
            return
        }

        var queryToForward: ByteArray? = null
        synchronized(session) {
            session.lastActivityMs = System.currentTimeMillis()
            if (session.state == TcpState.CLOSED) {
                tcpSessions.remove(key)
                emitTcpRst(pkt)
                return
            }

            if (session.state == TcpState.SYN_RECEIVED && isAck && pkt.ackNum == session.serverSeq) {
                session.state = TcpState.ESTABLISHED
            }

            if (pkt.payload.isNotEmpty()) {
                if (pkt.seqNum != session.clientNextSeq ||
                    session.incomingBuffer.size() + pkt.payload.size > DnsVpnPacketCodec.MAX_DNS_PAYLOAD_BYTES + 2
                ) {
                    session.state = TcpState.CLOSED
                    tcpSessions.remove(key)
                    emitTcpRst(pkt)
                    return
                }
                session.incomingBuffer.write(pkt.payload)
                session.clientNextSeq = (session.clientNextSeq + pkt.payload.size) and 0xFFFF_FFFFL

                val ackPacket = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                if (ackPacket != null) {
                    writeTunPacket(ackPacket)
                }

                if (!session.forwarded && session.incomingBuffer.size() >= 2) {
                    val buffered = session.incomingBuffer.toByteArray()
                    val expectedLen = DnsVpnPacketCodec.readU16(buffered, 0)
                    if (expectedLen !in 1..DnsVpnPacketCodec.MAX_DNS_PAYLOAD_BYTES) {
                        session.state = TcpState.CLOSED
                        tcpSessions.remove(key)
                        emitTcpRst(pkt)
                        return
                    }
                    if (buffered.size >= 2 + expectedLen) {
                        session.forwarded = true
                        queryToForward = buffered.copyOfRange(2, 2 + expectedLen)
                    }
                }
            } else if (isFin) {
                session.clientNextSeq = (pkt.seqNum + 1L) and 0xFFFF_FFFFL
                val finAck = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                if (finAck != null) {
                    writeTunPacket(finAck)
                }
                session.state = TcpState.CLOSED
                tcpSessions.remove(key)
                return
            }
        }

        val dnsQuery = queryToForward ?: return
        val framedResponse = forwardTcpDnsToLoopback(dnsQuery, localDnsPort)
        if (framedResponse != null && framedResponse.size > 2) {
            recordDnsResponseAndMaybeNotify(framedResponse.copyOfRange(2, framedResponse.size))
        }
        synchronized(session) {
            if (framedResponse == null) {
                session.state = TcpState.CLOSED
                tcpSessions.remove(key)
                val rst = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = DnsVpnPacketCodec.TCP_RST or DnsVpnPacketCodec.TCP_ACK,
                    ipId = nextIpId(),
                )
                if (rst != null) {
                    writeTunPacket(rst)
                }
                return
            }

            var offset = 0
            while (offset < framedResponse.size) {
                val chunkEnd = minOf(offset + MAX_TCP_SEGMENT_PAYLOAD, framedResponse.size)
                val chunk = framedResponse.copyOfRange(offset, chunkEnd)
                val isLast = chunkEnd == framedResponse.size
                val flagsOut = if (isLast) {
                    DnsVpnPacketCodec.TCP_PSH or DnsVpnPacketCodec.TCP_ACK
                } else {
                    DnsVpnPacketCodec.TCP_ACK
                }
                val seg = DnsVpnPacketCodec.buildIpv4TcpPacket(
                    srcIp = session.serverIp,
                    dstIp = session.clientIp,
                    srcPort = session.serverPort,
                    dstPort = session.clientPort,
                    seqNum = session.serverSeq,
                    ackNum = session.clientNextSeq,
                    flags = flagsOut,
                    payload = chunk,
                    ipId = nextIpId(),
                )
                session.serverSeq = (session.serverSeq + chunk.size) and 0xFFFF_FFFFL
                if (seg != null) {
                    writeTunPacket(seg)
                }
                offset = chunkEnd
            }

            val finPacket = DnsVpnPacketCodec.buildIpv4TcpPacket(
                srcIp = session.serverIp,
                dstIp = session.clientIp,
                srcPort = session.serverPort,
                dstPort = session.clientPort,
                seqNum = session.serverSeq,
                ackNum = session.clientNextSeq,
                flags = DnsVpnPacketCodec.TCP_FIN or DnsVpnPacketCodec.TCP_ACK,
                ipId = nextIpId(),
            )
            session.serverSeq = (session.serverSeq + 1L) and 0xFFFF_FFFFL
            if (finPacket != null) {
                writeTunPacket(finPacket)
            }
            session.state = TcpState.CLOSED
            tcpSessions.remove(key)
        }
    }

    private fun forwardTcpSingle(
        dnsQuery: ByteArray,
        host: String,
        port: Int,
    ): ByteArray? {
        Socket().use { socket ->
            protect(socket)
            socket.soTimeout = TCP_TIMEOUT_MS
            socket.connect(InetSocketAddress(host, port), 1500)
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

    private fun forwardTcpDnsToLoopback(
        dnsQuery: ByteArray,
        localDnsPort: Int,
    ): ByteArray? {
        return try {
            forwardTcpSingle(dnsQuery, DnsVpnPacketCodec.LOCAL_DNS_HOST, localDnsPort)
        } catch (_: IOException) {
            try {
                forwardTcpSingle(dnsQuery, "1.1.1.1", 53)
            } catch (_: IOException) {
                null
            }
        }
    }

    private fun emitTcpRst(pkt: DnsVpnPacketCodec.ParsedVpnPacket.TcpDnsPacket) {
        val ackForClient = if ((pkt.flags and DnsVpnPacketCodec.TCP_SYN) != 0 ||
            (pkt.flags and DnsVpnPacketCodec.TCP_FIN) != 0
        ) {
            (pkt.seqNum + pkt.payload.size + 1L) and 0xFFFF_FFFFL
        } else {
            (pkt.seqNum + pkt.payload.size) and 0xFFFF_FFFFL
        }
        val rst = DnsVpnPacketCodec.buildIpv4TcpPacket(
            srcIp = pkt.dstIp,
            dstIp = pkt.srcIp,
            srcPort = pkt.dstPort,
            dstPort = pkt.srcPort,
            seqNum = pkt.ackNum,
            ackNum = ackForClient,
            flags = DnsVpnPacketCodec.TCP_RST or DnsVpnPacketCodec.TCP_ACK,
            ipId = nextIpId(),
        )
        if (rst != null) {
            writeTunPacket(rst)
        }
    }

    private fun pruneExpiredTcpSessions() {
        val now = System.currentTimeMillis()
        val iterator = tcpSessions.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (now - entry.value.lastActivityMs > TCP_IDLE_TIMEOUT_MS) {
                iterator.remove()
            }
        }
    }

    private fun writeTunPacket(packet: ByteArray) {
        synchronized(writeLock) {
            if (!isRunning.get()) return
            try {
                tunOutput?.write(packet)
            } catch (_: IOException) {
                // Tunnel closed during shutdown.
            }
        }
    }

    @Synchronized
    private fun teardownTunnelResources() {
        isRunning.set(false)
        tcpSessions.clear()
        readerThread?.interrupt()
        readerThread = null
        workerPool?.shutdownNow()
        workerPool = null
        synchronized(writeLock) {
            try {
                tunOutput?.close()
            } catch (_: IOException) {
            }
            tunOutput = null
            try {
                tunInterface?.close()
            } catch (_: IOException) {
            }
            tunInterface = null
        }
    }

    @Synchronized
    private fun stopVpn() {
        teardownTunnelResources()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun recordDnsResponseAndMaybeNotify(dnsResp: ByteArray) {
        totalQueriesCount.incrementAndGet()
        if (isSinkholedResponse(dnsResp)) {
            blockedQueriesCount.incrementAndGet()
        }
        if (!notificationsEnabled) return
        val now = System.currentTimeMillis()
        val prev = lastNotificationUpdateMs.get()
        if (now - prev >= 1500L && lastNotificationUpdateMs.compareAndSet(prev, now)) {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(NOTIFICATION_ID, buildNotification())
        }
    }

    private fun isSinkholedResponse(dnsResp: ByteArray): Boolean {
        if (dnsResp.size < 12) return false
        val rcode = dnsResp[3].toInt() and 0x0F
        if (rcode == 3) return true
        val ancount = ((dnsResp[6].toInt() and 0xFF) shl 8) or (dnsResp[7].toInt() and 0xFF)
        if (ancount <= 0) return false
        val n = dnsResp.size
        return n >= 16 &&
            dnsResp[n - 1] == 0.toByte() &&
            dnsResp[n - 2] == 0.toByte() &&
            dnsResp[n - 3] == 0.toByte() &&
            dnsResp[n - 4] == 0.toByte()
    }

    private fun writeVpnActiveMarker() {
        try {
            File(filesDir, "vpn_active.flag").writeText("1")
        } catch (_: IOException) {
        }
    }

    private fun clearVpnActiveMarker() {
        try {
            File(filesDir, "vpn_active.flag").delete()
        } catch (_: SecurityException) {
        }
    }

    private fun nextIpId(): Int {
        return ipIdGenerator.getAndIncrement() and 0xFFFF
    }

    private fun ipBytesToInt(ip: ByteArray): Int {
        return ((ip[0].toInt() and 0xFF) shl 24) or
            ((ip[1].toInt() and 0xFF) shl 16) or
            ((ip[2].toInt() and 0xFF) shl 8) or
            (ip[3].toInt() and 0xFF)
    }
}
