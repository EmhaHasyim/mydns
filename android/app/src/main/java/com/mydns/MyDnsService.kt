package com.mydns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * DNS-only VPN service plus the minimal TUN forwarder that makes the
 * advertised DNS address reachable on Android.
 *
 * The TUN interface uses unique-local `fd00::2/128` while advertising
 * `fd00::3/128` as the DNS server (Android rejects loopback in
 * `VpnService.Builder`, and packets targeting the interface's own address
 * bypass the TUN). DNS packets to `fd00::3:53` are forwarded to the Rust
 * core on `[::1]:15353`, and responses are written back to the TUN. All
 * other traffic stays on the physical route (`protect()` unused).
 */
class MyDnsService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private val udpSessions = ConcurrentHashMap<UdpKey, UdpSession>()
    private var packetExecutor: ExecutorService? = null
    private val lifecycleExecutor = Executors.newSingleThreadExecutor()
    private var tunThread: Thread? = null
    private var tunOutput: FileOutputStream? = null
    private val outputLock = Any()

    companion object {
        private const val TAG = "MyDnsService"
        private const val CHANNEL_ID = "mydns"
        private const val NOTIFICATION_ID = 1
        const val EXTRA_CONFIG_PATH = "com.mydns.extra.CONFIG_PATH"
        const val ACTION_STOP = "com.mydns.action.STOP"
        private const val CORE_HOST = "::1"
        private const val CORE_PORT = 15353
        private const val TUN_HOST = "fd00::2"
        private const val DNS_HOST = "fd00::3"
        private const val DNS_PORT = 53
        private const val MAX_PACKET = 65535
        private const val UDP_SESSION_IDLE_MS = 60_000
        private const val TCP_WINDOW = 65535

        @JvmStatic
        @Volatile
        var lastStartupFailure: String? = null

        init {
            System.loadLibrary("mydns_android")
        }

        @JvmStatic external fun nativeState(): String
        @JvmStatic external fun nativeLastError(): String
        @JvmStatic external fun nativeStats(): String
        @JvmStatic external fun nativeLogs(): String
        @JvmStatic external fun nativeParseDns(input: String): String
        @JvmStatic external fun nativeDnsProfiles(configPath: String): String
        @JvmStatic external fun nativeSaveDnsSelection(
            configPath: String,
            rawLines: String,
            selectedIndex: Int,
        ): String
    }

    private data class UdpKey(val sourceIp: ByteArray, val sourcePort: Int) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is UdpKey) return false
            return sourcePort == other.sourcePort && sourceIp.contentEquals(other.sourceIp)
        }

        override fun hashCode(): Int = 31 * sourceIp.contentHashCode() + sourcePort
    }

    private class UdpSession(
        val key: UdpKey,
        val sourceIp: ByteArray,
        val sourcePort: Int,
        val socket: DatagramSocket,
    ) {
        @Volatile var closed: Boolean = false
    }

    private external fun nativeStart(configPath: String): Boolean
    private external fun nativeStop()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Log.i(TAG, "stop requested from notification/UI")
            teardown()
            stopSelf()
            return START_NOT_STICKY
        }

        val configPath = intent?.getStringExtra(EXTRA_CONFIG_PATH)
            ?: filesDir.absolutePath + "/config.toml"
        lastStartupFailure = null

        // Foreground notification must go up promptly before blocking startup.
        startForegroundCompat()

        if (running.get()) {
            return START_STICKY
        }

        // Run nativeStart + TUN setup off the main thread so slow bootstrap
        // never triggers an ANR and MainActivity can display STARTING state.
        lifecycleExecutor.execute { startWorker(configPath) }
        return START_STICKY
    }

    private fun startWorker(configPath: String) {
        if (running.get()) return

        if (!nativeStart(configPath)) {
            Log.e(TAG, "core failed to start with config=$configPath")
            stopForegroundCompat()
            stopSelf()
            return
        }

        val builder = Builder()
            .addAddress(TUN_HOST, 128)
            .addRoute(DNS_HOST, 128)
            .addDnsServer(DNS_HOST)
            .setSession("MyDns")
            .setBlocking(false)

        val established = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "establish failed", e)
            null
        }

        if (established == null) {
            Log.e(TAG, "TUN establish returned null — stopping core")
            lastStartupFailure = "VPN interface could not be opened — check VPN permissions"
            nativeStop()
            stopForegroundCompat()
            stopSelf()
            return
        }

        tun = established
        packetExecutor = Executors.newFixedThreadPool(4)
        running.set(true)
        startForwarder()
        Log.i(
            TAG,
            "running: DNS-only TUN up; forwarding $DNS_HOST:53 -> $CORE_HOST:$CORE_PORT",
        )
    }

    private fun startForwarder() {
        val descriptor = tun ?: return
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        tunOutput = output
        tunThread = thread(name = "mydns-tun", isDaemon = true) {
            val buffer = ByteArray(MAX_PACKET)
            try {
                while (running.get()) {
                    val count = try {
                        input.read(buffer)
                    } catch (e: Exception) {
                        // ponytail: a transient read error must not kill the
                        // forwarder while running — drop this read and retry.
                        // Upgrade: count consecutive failures and give up.
                        if (running.get()) Log.e(TAG, "TUN read failed (continuing)", e) else break
                    }
                    if (count <= 0) {
                        if (count < 0) break
                        continue
                    }
                    val packet = buffer.copyOf(count)
                    try {
                        packetExecutor?.execute { handlePacket(packet) }
                    } catch (e: Exception) {
                        if (running.get()) Log.e(TAG, "TUN packet dispatch failed", e)
                    }
                }
            } finally {
                closeQuietly(input)
                closeQuietly(output)
            }
        }
    }

    private fun handlePacket(packet: ByteArray) {
        if (packet.isEmpty() || (packet[0].toInt() ushr 4) != 6) return

        val payloadLength = unsignedShort(packet, 4)
        val nextHeader = packet[6].toInt() and 0xff
        if (packet.size < 40 + payloadLength) return

        val sourceIp = packet.copyOfRange(8, 24)
        val destinationIp = packet.copyOfRange(24, 40)
        if (!destinationIp.contentEquals(dnsIpv6())) return

        when (nextHeader) {
            17 -> handleUdp(packet, 40, sourceIp)
            6 -> handleTcp(packet, 40, sourceIp)
            else -> Unit
        }
    }

    private fun handleUdp(packet: ByteArray, headerLength: Int, sourceIp: ByteArray) {
        val udpStart = headerLength
        if (packet.size < udpStart + 8) return
        val sourcePort = unsignedShort(packet, udpStart)
        val destinationPort = unsignedShort(packet, udpStart + 2)
        val udpLength = unsignedShort(packet, udpStart + 4)
        if (destinationPort != DNS_PORT || udpLength < 8 || packet.size < udpStart + udpLength) return

        val payload = packet.copyOfRange(udpStart + 8, udpStart + udpLength)
        val key = UdpKey(sourceIp.copyOf(), sourcePort)
        var session = udpSessions.computeIfAbsent(key) { createUdpSession(key, sourceIp, sourcePort) }
        if (session.closed) {
            removeUdpSession(key, session)
            session = udpSessions.computeIfAbsent(key) { createUdpSession(key, sourceIp, sourcePort) }
        }

        val corePacket = DatagramPacket(payload, payload.size)
        corePacket.address = InetAddress.getByName(CORE_HOST)
        corePacket.port = CORE_PORT
        try {
            session.socket.send(corePacket)
        } catch (e: Exception) {
            if (!session.closed) Log.e(TAG, "UDP forward to core failed", e)
            removeUdpSession(key, session)
        }
    }

    private fun createUdpSession(key: UdpKey, sourceIp: ByteArray, sourcePort: Int): UdpSession {
        val socket = DatagramSocket(null)
        socket.bind(InetSocketAddress(InetAddress.getByName(CORE_HOST), 0))
        socket.soTimeout = UDP_SESSION_IDLE_MS
        val session = UdpSession(key, sourceIp.copyOf(), sourcePort, socket)
        thread(name = "mydns-udp-${session.socket.localPort}", isDaemon = true) {
            val buffer = ByteArray(MAX_PACKET)
            try {
                while (running.get() && !session.closed) {
                    val response = DatagramPacket(buffer, buffer.size)
                    try {
                        socket.receive(response)
                    } catch (_: java.net.SocketTimeoutException) {
                        // Reclaim idle per-source UDP sockets/threads cleanly.
                        break
                    }
                    val payload = response.data.copyOf(response.length)
                    writeUdpResponse(session.sourceIp, session.sourcePort, payload)
                }
            } catch (e: Exception) {
                if (running.get() && !session.closed) {
                    Log.e(TAG, "UDP core response failed", e)
                }
            } finally {
                removeUdpSession(key, session)
            }
        }
        return session
    }

    private fun handleTcp(packet: ByteArray, headerLength: Int, sourceIp: ByteArray) {
        val tcpStart = headerLength
        if (packet.size < tcpStart + 20) return
        val sourcePort = unsignedShort(packet, tcpStart)
        val destinationPort = unsignedShort(packet, tcpStart + 2)
        val dataOffset = ((packet[tcpStart + 12].toInt() and 0xf0) shr 4) * 4
        if (destinationPort != DNS_PORT || dataOffset < 20 || packet.size < tcpStart + dataOffset) return

        val flags = packet[tcpStart + 13].toInt() and 0xff
        val isRst = flags and 0x04 != 0
        if (isRst) return
        val isSyn = flags and 0x02 != 0
        val isAck = flags and 0x10 != 0
        val isFin = flags and 0x01 != 0
        val payload = packet.copyOfRange(tcpStart + dataOffset, packet.size)
        if (!isSyn && !isFin && payload.isEmpty()) return

        val sequence = unsignedInt(packet, tcpStart + 4)
        val acknowledgement = unsignedInt(packet, tcpStart + 8)
        val connection = TcpConnection(sourceIp.copyOf(), sourcePort, sequence, acknowledgement)
        try {
            packetExecutor?.execute {
                when {
                    isSyn && !isAck -> writeTcpControl(connection, 0x12, 1L, (sequence + 1L) and 0xffff_ffffL)
                    payload.isNotEmpty() -> forwardTcp(connection, payload, isFin)
                    isFin -> writeTcpControl(
                        connection,
                        0x10,
                        acknowledgement,
                        (sequence + 1L) and 0xffff_ffffL,
                    )
                }
            }
        } catch (e: Exception) {
            if (running.get()) Log.e(TAG, "TCP packet dispatch failed", e)
        }
    }

    private data class TcpConnection(
        val sourceIp: ByteArray,
        val sourcePort: Int,
        val sequence: Long,
        val acknowledgement: Long,
    )

    private fun forwardTcp(connection: TcpConnection, payload: ByteArray, clientFin: Boolean) {
        var socket: Socket? = null
        try {
            if (payload.size < 2) return
            socket = Socket()
            socket.connect(InetSocketAddress(InetAddress.getByName(CORE_HOST), CORE_PORT), 5000)
            socket.soTimeout = 5000
            val input = socket.getInputStream()
            val output = socket.getOutputStream()
            output.write(payload)
            output.flush()

            val lengthPrefix = ByteArray(2)
            readFully(input, lengthPrefix)
            val length = unsignedShort(lengthPrefix, 0)
            val response = ByteArray(length)
            readFully(input, response)
            writeTcpResponse(connection, payload.size, clientFin, response)
        } catch (e: Exception) {
            if (running.get()) Log.e(TAG, "TCP forward to core failed", e)
        } finally {
            closeQuietly(socket)
        }
    }

    private fun readFully(input: java.io.InputStream, target: ByteArray) {
        var offset = 0
        while (offset < target.size) {
            val count = input.read(target, offset, target.size - offset)
            if (count < 0) throw java.io.EOFException("TCP core connection closed")
            offset += count
        }
    }

    private fun writeUdpResponse(destinationIp: ByteArray, destinationPort: Int, payload: ByteArray) {
        val totalLength = 48 + payload.size
        if (totalLength > MAX_PACKET) return
        val packet = ByteArray(totalLength)
        writeIpv6Header(packet, 17, destinationIp, 8 + payload.size)
        val udpStart = 40
        putShort(packet, udpStart, DNS_PORT)
        putShort(packet, udpStart + 2, destinationPort)
        putShort(packet, udpStart + 4, 8 + payload.size)
        payload.copyInto(packet, udpStart + 8)
        putShort(packet, udpStart + 6, transportChecksum(packet, 17, udpStart, 8 + payload.size))
        writeToTun(packet)
    }

    private fun writeTcpControl(connection: TcpConnection, flags: Int, seq: Long, ack: Long) {
        val tcpHeaderLength = 20
        val totalLength = 40 + tcpHeaderLength
        val packet = ByteArray(totalLength)
        writeIpv6Header(packet, 6, connection.sourceIp, tcpHeaderLength)
        val tcpStart = 40
        putShort(packet, tcpStart, DNS_PORT)
        putShort(packet, tcpStart + 2, connection.sourcePort)
        putInt(packet, tcpStart + 4, seq)
        putInt(packet, tcpStart + 8, ack)
        packet[tcpStart + 12] = (tcpHeaderLength / 4 shl 4).toByte()
        packet[tcpStart + 13] = flags.toByte()
        putShort(packet, tcpStart + 14, TCP_WINDOW)
        putShort(packet, tcpStart + 16, transportChecksum(packet, 6, tcpStart, tcpHeaderLength))
        writeToTun(packet)
    }

    private fun writeTcpResponse(
        connection: TcpConnection,
        requestLen: Int,
        clientFin: Boolean,
        payload: ByteArray,
    ) {
        val framed = ByteArray(payload.size + 2)
        putShort(framed, 0, payload.size)
        payload.copyInto(framed, 2)
        val tcpHeaderLength = 20
        val totalLength = 40 + tcpHeaderLength + framed.size
        if (totalLength > MAX_PACKET) return
        val packet = ByteArray(totalLength)
        writeIpv6Header(packet, 6, connection.sourceIp, tcpHeaderLength + framed.size)
        val tcpStart = 40
        val ack = (connection.sequence + requestLen.toLong() + if (clientFin) 1L else 0L) and 0xffff_ffffL
        putShort(packet, tcpStart, DNS_PORT)
        putShort(packet, tcpStart + 2, connection.sourcePort)
        putInt(packet, tcpStart + 4, connection.acknowledgement)
        putInt(packet, tcpStart + 8, ack)
        packet[tcpStart + 12] = (tcpHeaderLength / 4 shl 4).toByte()
        packet[tcpStart + 13] = 0x18 // PSH + ACK
        putShort(packet, tcpStart + 14, TCP_WINDOW)
        framed.copyInto(packet, tcpStart + tcpHeaderLength)
        putShort(
            packet,
            tcpStart + 16,
            transportChecksum(packet, 6, tcpStart, tcpHeaderLength + framed.size),
        )
        writeToTun(packet)
        if (!clientFin) {
            writeTcpControl(
                connection,
                0x11, // FIN + ACK
                (connection.acknowledgement + framed.size.toLong()) and 0xffff_ffffL,
                ack,
            )
        }
    }

    private fun writeIpv6Header(
        packet: ByteArray,
        nextHeader: Int,
        destinationIp: ByteArray,
        payloadLength: Int,
    ) {
        packet[0] = 0x60
        putShort(packet, 4, payloadLength)
        packet[6] = nextHeader.toByte()
        packet[7] = 64
        dnsIpv6().copyInto(packet, 8)
        destinationIp.copyInto(packet, 24)
    }

    private fun transportChecksum(packet: ByteArray, protocol: Int, start: Int, length: Int): Int {
        var sum = 0
        for (offset in intArrayOf(8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38)) {
            sum += unsignedShort(packet, offset)
        }
        sum += protocol
        sum += length
        var offset = start
        while (offset + 1 < start + length) {
            sum += unsignedShort(packet, offset)
            offset += 2
        }
        if (offset < start + length) {
            sum += (packet[offset].toInt() and 0xff) shl 8
        }
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv() and 0xffff
    }

    private fun writeToTun(packet: ByteArray) {
        val output = tunOutput ?: return
        synchronized(outputLock) {
            try {
                output.write(packet)
                output.flush()
            } catch (e: Exception) {
                if (running.get()) Log.e(TAG, "write to TUN failed", e)
            }
        }
    }

    private fun removeUdpSession(key: UdpKey, session: UdpSession) {
        if (udpSessions.remove(key, session)) {
            session.closed = true
            closeQuietly(session.socket)
        }
    }

    private fun startForegroundCompat() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "MyDns", NotificationManager.IMPORTANCE_LOW)
        )
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, MyDnsService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopAction = Notification.Action.Builder(null, "Stop", stopIntent).build()
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("MyDns Active")
            .setContentText("PQC-only encrypted DNS protection running")
            .setSmallIcon(R.drawable.ic_stat_mydns)
            .setColor(resources.getColor(R.color.mydns_accent, theme))
            .setContentIntent(openIntent)
            .addAction(stopAction)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        Log.i(TAG, "revoked by system — stopping")
        teardown()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        teardown()
        lifecycleExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun teardown() {
        running.set(false)
        for ((key, session) in udpSessions.entries.toList()) {
            removeUdpSession(key, session)
        }
        udpSessions.clear()
        packetExecutor?.shutdownNow()
        packetExecutor = null
        try {
            tunThread?.interrupt()
        } catch (t: Throwable) {
            Log.e(TAG, "TUN thread interrupt failed", t)
        }
        try {
            tun?.close()
        } catch (t: Throwable) {
            Log.e(TAG, "tun close failed", t)
        }
        tunOutput = null
        tunThread = null
        tun = null
        try {
            nativeStop()
        } catch (t: Throwable) {
            Log.e(TAG, "nativeStop failed", t)
        }
        stopForegroundCompat()
    }

    private fun dnsIpv6(): ByteArray {
        val bytes = ByteArray(16)
        bytes[0] = 0xfd.toByte()
        bytes[15] = 3
        return bytes
    }

    private fun unsignedShort(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xff) shl 8) or (bytes[offset + 1].toInt() and 0xff)

    private fun unsignedInt(bytes: ByteArray, offset: Int): Long =
        ((bytes[offset].toLong() and 0xff) shl 24) or
            ((bytes[offset + 1].toLong() and 0xff) shl 16) or
            ((bytes[offset + 2].toLong() and 0xff) shl 8) or
            (bytes[offset + 3].toLong() and 0xff)

    private fun putShort(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value ushr 8).toByte()
        bytes[offset + 1] = value.toByte()
    }

    private fun putInt(bytes: ByteArray, offset: Int, value: Long) {
        bytes[offset] = (value ushr 24).toByte()
        bytes[offset + 1] = (value ushr 16).toByte()
        bytes[offset + 2] = (value ushr 8).toByte()
        bytes[offset + 3] = value.toByte()
    }

    private fun closeQuietly(closeable: java.io.Closeable?) {
        try {
            closeable?.close()
        } catch (_: Exception) {
        }
    }

    private fun closeQuietly(socket: Socket?) {
        try {
            socket?.close()
        } catch (_: Exception) {
        }
    }
}
