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

/**
 * MyDns DNS-only VPN service (plan Task 8).
 *
 * Design (v1): the TUN interface exists ONLY so the system routes DNS
 * queries to 127.0.0.1, where the Rust core listens on a normal UDP/TCP
 * socket. The TUN fd is established but NEVER read — packets the kernel
 * delivers to the TUN that nobody reads are dropped by the kernel.
 * The core's upstream sockets go out the physical route (no protect()
 * needed — they never enter the TUN).
 *
 * ponytail ceiling: "never read the TUN" is a plan assumption that MUST be
 * verified on a real device/emulator. If Android requires draining the fd
 * (some OEMs block otherwise), the fallback is a read-and-discard loop —
 * cost recorded, not silent. See docs/research Task 8 note.
 */
class MyDnsService : VpnService() {

    private var tun: ParcelFileDescriptor? = null

    companion object {
        private const val TAG = "MyDnsService"
        private const val CHANNEL_ID = "mydns"
        private const val NOTIFICATION_ID = 1
        const val EXTRA_CONFIG_PATH = "com.mydns.extra.CONFIG_PATH"

        init {
            System.loadLibrary("mydns_android")
        }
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
            // DNS-only: route the whole 127/8 into the TUN, advertise
            // 127.0.0.1 as the DNS server. No other traffic is captured.
            .addRoute("127.0.0.0", 8)
            .addDnsServer("127.0.0.1")
            .setSession("MyDns")
            .setBlocking(false)

        tun = try {
            builder.establish()
        } catch (e: SecurityException) {
            Log.e(TAG, "establish failed (consent missing?)", e)
            null
        }

        if (tun == null) {
            Log.e(TAG, "TUN establish returned null — stopping core")
            nativeStop()
            stopSelf()
            return START_NOT_STICKY
        }
        // ponytail: TUN fd deliberately never read (see class docs). The fd
        // is kept open for the lifetime of the service; closing it would
        // tear down the route.
        Log.i(TAG, "running: DNS-only TUN up, core on 127.0.0.1 (fd not read)")
        return START_STICKY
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
        try {
            nativeStop()
        } catch (t: Throwable) {
            Log.e(TAG, "nativeStop failed", t)
        }
        try {
            tun?.close()
        } catch (t: Throwable) {
            Log.e(TAG, "tun close failed", t)
        }
        tun = null
    }
}
