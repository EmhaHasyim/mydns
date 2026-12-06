package com.mydns

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.Gravity
import android.widget.*

/**
 * Minimal launcher UI (phase 2 scaffold): status, Start/Stop, and an
 * editable multiline list of upstreams backed by `mydns-dns.txt`
 * (same one-URL-per-line format as Windows; `#` comments ignored).
 *
 * First launch writes a valid default `config.toml` (DoH 1.1.1.1),
 * because `MyDnsService` passes exactly that path to the Rust core.
 * When `mydns-dns.txt` exists and is non-empty it overrides the TOML
 * upstream list in the core; edits here are saved to that file.
 *
 * ponytail: framework widgets, no Compose/AndroidX — smallest APK that
 * proves the consent + service + edit loop on a real device.
 */
class MainActivity : Activity() {

    private lateinit var statusView: TextView
    private lateinit var toggleButton: Button
    private lateinit var upstreamEdit: EditText
    private lateinit var serviceRunning: Boolean

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(48, 64, 48, 48)
        }

        val title = TextView(this).apply {
            text = "MyDns"
            textSize = 28f
            gravity = Gravity.CENTER
        }
        statusView = TextView(this).apply {
            textSize = 16f
            gravity = Gravity.CENTER
            setPadding(0, 24, 0, 24)
        }
        toggleButton = Button(this).apply {
            setOnClickListener { onToggle() }
        }
        val label = TextView(this).apply {
            text = "Upstreams — satu per baris (quic://…, doh.…:443, tls://…?sni=…)"
            setPadding(0, 48, 0, 8)
        }
        upstreamEdit = EditText(this).apply {
            hint = "doh.tiar.app"
            gravity = Gravity.TOP
            minLines = 4
        }
        val saveButton = Button(this).apply {
            text = "Simpan daftar"
            setOnClickListener { saveUpstreams() }
        }
        val note = TextView(this).apply {
            text = "Perubahan saat berjalan berlaku pada Start berikutnya."
            setPadding(0, 16, 0, 0)
        }

        root.addView(title)
        root.addView(statusView)
        root.addView(toggleButton)
        root.addView(label)
        root.addView(upstreamEdit)
        root.addView(saveButton)
        root.addView(note)
        setContentView(root)

        ensureDefaultConfig()
        loadUpstreamsIntoEditor()
        refreshState()
    }

    override fun onResume() {
        super.onResume()
        refreshState()
        loadUpstreamsIntoEditor()
    }

    private fun onToggle() {
        if (serviceRunning) {
            stopService(Intent(this, MyDnsService::class.java))
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                startActivityForResult(prepare, REQUEST_VPN_PERMISSION)
            } else {
                startServiceNow()
            }
        }
        refreshState()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN_PERMISSION && resultCode == RESULT_OK) {
            startServiceNow()
        }
        refreshState()
    }

    private fun startServiceNow() {
        val intent = Intent(this, MyDnsService::class.java).apply {
            putExtra(MyDnsService.EXTRA_CONFIG_PATH, configFile().absolutePath)
        }
        // Foreground-service start (Android 12+ requires the type call
        // when the service declares foregroundServiceType in manifest).
        startForegroundService(intent)
    }

    private fun refreshState() {
        serviceRunning = isServiceRunning()
        statusView.text = if (serviceRunning) "● RUNNING" else "■ STOPPED"
        toggleButton.text = if (serviceRunning) "Berhenti" else "Mulai"
    }

    /** Best-effort only: deprecated on new APIs, correct enough for a scaffold status dot. */
    @Suppress("DEPRECATION")
    private fun isServiceRunning(): Boolean {
        val manager = getSystemService(ACTIVITY_SERVICE) as android.app.ActivityManager
        return manager.getRunningServices(Int.MAX_VALUE).any {
            it.service.className == MyDnsService::class.java.name
        }
    }

    private fun configFile() = java.io.File(filesDir, "config.toml")

    private fun dnsListFile() = java.io.File(filesDir, "mydns-dns.txt")

    private fun ensureDefaultConfig() {
        val f = configFile()
        if (!f.exists()) {
            f.writeText(DEFAULT_CONFIG)
        }
    }

    private fun loadUpstreamsIntoEditor() {
        val txt = dnsListFile()
        if (txt.exists()) {
            upstreamEdit.setText(txt.readText().trim())
        } else {
            upstreamEdit.setText(DEFAULT_UPSTREAM)
        }
    }

    private fun saveUpstreams() {
        val lines = upstreamEdit.text.toString().lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toList()
        dnsListFile().writeText(lines.joinToString("\n") + if (lines.isEmpty()) "" else "\n")
        Toast.makeText(this, "Tersimpan (${lines.size} upstream)", Toast.LENGTH_SHORT).show()
    }

    companion object {
        private const val REQUEST_VPN_PERMISSION = 1
        private const val DEFAULT_UPSTREAM = "quic://doh.tiar.app"

        // Written once on first launch so nativeStart always has a valid
        // config. mydns-dns.txt (edited above) overrides the list at
        // Start time inside the core when present and non-empty.
        private const val DEFAULT_CONFIG = """
[[upstreams]]
protocol = "doh"
host = "1.1.1.1"
sni = "cloudflare-dns.com"
port = 443

[server]
bind = "127.0.0.1:53"
"""
    }
}
