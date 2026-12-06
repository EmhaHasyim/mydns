package com.mydns

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.Gravity
import android.view.View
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
 * Visual identity (shared with the Windows TUI, tokens in
 * `res/values/colors.xml`): dark only — background #0B0F0E, panel
 * #121815, text #E8F0EC, muted #8AA39A, accent teal #32D6A5.
 * Inter for UI text, JetBrains Mono for hosts/URLs.
 */
class MainActivity : Activity() {

    private lateinit var statusView: TextView
    private lateinit var toggleButton: Button
    private lateinit var upstreamEdit: EditText
    private var serviceRunning: Boolean = false

    private fun color(resId: Int): Int =
        resources.getColor(resId, theme)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val accent = color(R.color.mydns_accent)
        val errorColor = color(R.color.mydns_error)
        val muted = color(R.color.mydns_muted)
        val bg = color(R.color.mydns_bg)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setBackgroundColor(bg)
            setPadding(dp(24), dp(40), dp(24), dp(24))
        }

        val title = TextView(this).apply {
            text = "MyDns"
            setTextAppearance(R.style.TextAppearance_MyDns_Title)
            gravity = Gravity.CENTER
        }
        statusView = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Status)
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, dp(20))
        }
        toggleButton = Button(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
            background = resources.getDrawable(R.drawable.bg_primary_button, theme)
            setTextColor(color(R.color.mydns_bg))
            isAllCaps = false
            minHeight = dp(52)
            setOnClickListener { onToggle() }
        }

        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = resources.getDrawable(R.drawable.bg_panel, theme)
            setPadding(dp(16), dp(16), dp(16), dp(16))
        }
        val label = TextView(this).apply {
            text = "Upstreams — satu per baris (quic://…, doh.…:443, tls://…?sni=…)"
            setTextAppearance(R.style.TextAppearance_MyDns_Muted)
            setPadding(0, 0, 0, dp(8))
        }
        upstreamEdit = EditText(this).apply {
            hint = "doh.tiar.app"
            setTextAppearance(R.style.TextAppearance_MyDns_Mono)
            setTextColor(color(R.color.mydns_text))
            setHintTextColor(muted)
            gravity = Gravity.TOP
            minLines = 4
            background = resources.getDrawable(R.drawable.bg_input, theme)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        val saveButton = Button(this).apply {
            text = "Simpan daftar"
            setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
            setTextColor(accent)
            background = resources.getDrawable(R.drawable.bg_secondary_button, theme)
            isAllCaps = false
            minHeight = dp(48)
            setOnClickListener { saveUpstreams() }
        }
        (saveButton.layoutParams as? LinearLayout.LayoutParams)?.let {}
        val saveParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(12) }
        saveButton.layoutParams = saveParams

        panel.addView(label)
        panel.addView(upstreamEdit)
        panel.addView(saveButton)

        val note = TextView(this).apply {
            text = "Perubahan saat berjalan berlaku pada Start berikutnya."
            setTextAppearance(R.style.TextAppearance_MyDns_Muted)
            setPadding(0, dp(16), 0, 0)
        }

        root.addView(title)
        root.addView(statusView)
        root.addView(toggleButton)
        val panelParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = dp(24) }
        panel.layoutParams = panelParams
        root.addView(panel)
        root.addView(note)
        setContentView(root)

        ensureDefaultConfig()
        loadUpstreamsIntoEditor()
        refreshState()
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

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
        val accent = color(R.color.mydns_accent)
        val errorColor = color(R.color.mydns_error)
        statusView.setTextColor(if (serviceRunning) accent else errorColor)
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
