package com.mydns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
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
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * DNS-only VPN service plus the smallest TUN forwarder that makes the
 * advertised DNS address reachable on Android.
 *
 * Android resolvers always send queries to the advertised DNS address
 * on port 53. A normal app cannot bind port 53, and Android's
 * VpnService.Builder rejects every loopback address ("Bad address"
 * from addAddress), so the TUN interface uses the unique-local
 * fd00::2, while the advertised DNS address is a different
 * unique-local fd00::3: a packet addressed to the interface's own
 * address is delivered locally and never enters the TUN, so the
 * DNS address must not be the interface address. The resolver sends
 * to fd00::3:53, this service forwards through the TUN to the Rust
 * core listening on ::1:15353, and writes responses back sourced
 * from fd00::3. Traffic outside that single destination is dropped,
 * never routed onward.
 *
 * Upstream sockets opened by the Rust core use the physical route and
 * never enter this TUN, so `protect()` is not needed for them.
 */
class MyDnsService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private val udpSessions = ConcurrentHashMap<UdpKey, UdpSession>()
    private val packetExecutor = Executors.newFixedThreadPool(4)
    private var tunThread: Thread? = null
    private var tunOutput: FileOutputStream? = null
    private val outputLock = Any()

    companion object {
        private const val TAG = "MyDnsService"
        private const val CHANNEL_ID = "mydns"
        private const val NOTIFICATION_ID = 1
        const val EXTRA_CONFIG_PATH = "com.mydns.extra.CONFIG_PATH"
        private const val CORE_HOST = "::1"
        private const val CORE_PORT = 15353
        // TUN interface address. Android refuses loopback here, so a
        // unique-local address stands in for the loopback role; it
        // appears nowhere off-device.
        private const val TUN_HOST = "fd00::2"
        // Advertised DNS address. Must differ from TUN_HOST: traffic
        // to the interface's own address never enters the TUN.
        private const val DNS_HOST = "fd00::3"
        private const val DNS_PORT = 53
        private const val MAX_PACKET = 65535

        init {
            System.loadLibrary("mydns_android")
        }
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

    // Rust JNI (crates/mydns-android). nativeStart returns false on any
    // config/bind failure — stop the service honestly instead of pretending.
    private external fun nativeStart(configPath: String): Boolean
    private external fun nativeStop()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val configPath = intent?.getStringExtra(EXTRA_CONFIG_PATH)
            ?: filesDir.absolutePath + "/config.toml"

        // startForegroundService (from MainActivity) requires this
        // promptly on Android 12+, before any slow native start.
        startForegroundCompat()

        if (!nativeStart(configPath)) {
            Log.e(TAG, "core failed to start with config=$configPath")
            stopSelf()
            return START_NOT_STICKY
        }

        val builder = Builder()
            // DNS-only: route only the DNS address into the TUN and
            // advertise it as DNS. Everything else keeps the
            // physical route, so no non-DNS traffic leaks in.
            .addAddress(TUN_HOST, 128)
            .addRoute(DNS_HOST, 128)
            .addDnsServer(DNS_HOST)
            .setSession("MyDns")
            .setBlocking(false)

        tun = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "establish failed", e)
            null
        }

        if (tun == null) {
            Log.e(TAG, "TUN establish returned null — stopping core")
            nativeStop()
            stopSelf()
            return START_NOT_STICKY
        }

        running.set(true)
        startForwarder()
        Log.i(
            TAG,
            "running: DNS-only TUN up; forwarding $DNS_HOST:53 -> $CORE_HOST:$CORE_PORT",
        )
        return START_STICKY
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
                        if (running.get()) Log.e(TAG, "TUN read failed", e)
                        break
                    }
                    if (count <= 0) {
                        if (count < 0) break
                        continue
                    }
                    val packet = buffer.copyOf(count)

                    try {
                        packetExecutor.execute { handlePacket(packet) }
                    } catch (e: Exception) {
                        Log.e(TAG, "TUN packet dispatch failed", e)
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
        val session = udpSessions.computeIfAbsent(key) { createUdpSession(key, sourceIp, sourcePort) }
            ?: return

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
        val session = UdpSession(key, sourceIp.copyOf(), sourcePort, socket)
        thread(name = "mydns-udp-${session.socket.localPort}", isDaemon = true) {
            val buffer = ByteArray(MAX_PACKET)
            try {
                while (running.get() && !session.closed) {
                    val response = DatagramPacket(buffer, buffer.size)
                    socket.receive(response)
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
        val isSyn = flags and 0x02 != 0
        val payload = packet.copyOfRange(tcpStart + dataOffset, packet.size)
        if (!isSyn && payload.isEmpty()) return

        val sequence = unsignedInt(packet, tcpStart + 4)
        val acknowledgement = unsignedInt(packet, tcpStart + 8)
        val connection = TcpConnection(sourceIp.copyOf(), sourcePort, sequence, acknowledgement)
        packetExecutor.execute { forwardTcp(connection, isSyn, payload) }
    }

    private data class TcpConnection(
        val sourceIp: ByteArray,
        val sourcePort: Int,
        val sequence: Long,
        val acknowledgement: Long,
    )

    private fun forwardTcp(connection: TcpConnection, isSyn: Boolean, payload: ByteArray) {
        var socket: Socket? = null
        try {
            if (isSyn) return // A bare SYN has no DNS length prefix; real data follows.
            if (payload.size < 2) return
            socket = Socket()
            socket.connect(InetSocketAddress(InetAddress.getByName(CORE_HOST), CORE_PORT), 5000)
            val input = socket.getInputStream()
            val output = socket.getOutputStream()
            output.write(payload)
            output.flush()

            val lengthPrefix = ByteArray(2)
            readFully(input, lengthPrefix)
            val length = unsignedShort(lengthPrefix, 0)
            val response = ByteArray(length)
            readFully(input, response)
            writeTcpResponse(connection, response)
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
        putShort(packet, udpStart + 6, transportChecksum(packet, 17, udpStart, 8 + payload.size))
        packet.copyInto(packet, udpStart + 8, 0, payload.size)
        writeToTun(packet)
    }

    private fun writeTcpResponse(connection: TcpConnection, payload: ByteArray) {
        val framed = ByteArray(payload.size + 2)
        putShort(framed, 0, payload.size)
        payload.copyInto(framed, 2)
        val tcpHeaderLength = 20
        val totalLength = 40 + tcpHeaderLength + framed.size
        if (totalLength > MAX_PACKET) return
        val packet = ByteArray(totalLength)
        writeIpv6Header(packet, 6, connection.sourceIp, tcpHeaderLength + framed.size)
        val tcpStart = 40
        putShort(packet, tcpStart, DNS_PORT)
        putShort(packet, tcpStart + 2, connection.sourcePort)
        putInt(packet, tcpStart + 4, connection.acknowledgement)
        putInt(packet, tcpStart + 8, connection.sequence + framed.size.toLong())
        packet[tcpStart + 12] = (tcpHeaderLength / 4 shl 4).toByte()
        packet[tcpStart + 13] = 0x18 // PSH + ACK
        framed.copyInto(packet, tcpStart + tcpHeaderLength)
        putShort(
            packet,
            tcpStart + 16,
            transportChecksum(packet, 6, tcpStart, tcpHeaderLength + framed.size),
        )
        writeToTun(packet)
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
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "MyDns", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("MyDns berjalan")
            .setContentText("DNS lokal aktif — semua query lewat upstream terenkripsi (PQC)")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    override fun onRevoke() {
        Log.i(TAG, "revoked by system — stopping")
        teardown()
        super.onRevoke()
    }

    override fun onDestroy() {
        teardown()
        super.onDestroy()
    }

    private fun teardown() {
        running.set(false)
        for ((key, session) in udpSessions.entries.toList()) {
            removeUdpSession(key, session)
        }
        udpSessions.clear()
        packetExecutor.shutdownNow()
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
    }

    private fun dnsIpv6(): ByteArray {
        // fd00::3 — see DNS_HOST.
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
            // Teardown already reports the failure that matters.
        }
    }

    private fun closeQuietly(socket: Socket?) {
        try {
            socket?.close()
        } catch (_: Exception) {
            // Teardown already reports the failure that matters.
        }
    }
}
