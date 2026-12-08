package com.mydns

import android.Manifest
import android.app.Activity
import android.app.Dialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.File

/**
 * MyDns Android control and diagnostics UI.
 *
 * Framework Views + XML resources only (no AndroidX/Compose), using the
 * dark-teal operator identity (`DESIGN.md`), custom vector brand emblem
 * (`ic_mydns_logo`), and Lucide ISC vector icon pack (`ic_*`).
 */
class MainActivity : Activity() {

    internal data class UpstreamItem(
        val proto: String,
        val host: String,
        val port: Int,
        val path: String,
        val sni: String,
        val canonical: String,
    )

    internal data class StatItem(
        val label: String,
        val attempts: Long,
        val successes: Long,
        val failures: Long,
        val unresolved: Boolean,
        val cooldown: Boolean,
        val pqGroup: String,
    )

    private lateinit var heroCard: LinearLayout
    private lateinit var heroBadgeBg: LinearLayout
    private lateinit var heroBadgeIcon: ImageView
    private lateinit var heroTitle: TextView
    private lateinit var heroSubtitle: TextView
    private lateinit var statusPill: LinearLayout
    private lateinit var statusDot: View
    private lateinit var statusText: TextView
    private lateinit var telemetryRow: LinearLayout
    private lateinit var okStatText: TextView
    private lateinit var failStatIcon: ImageView
    private lateinit var failStatText: TextView
    private lateinit var errorBanner: TextView
    private lateinit var toggleButton: LinearLayout
    private lateinit var toggleIcon: ImageView
    private lateinit var toggleText: TextView

    private lateinit var countBadge: TextView
    private lateinit var pendingBanner: LinearLayout
    private lateinit var pendingBannerText: TextView
    private lateinit var upstreamListContainer: LinearLayout
    internal lateinit var logDot: View

    internal var activeLogDialog: Dialog? = null
    internal var activeLogScroll: ScrollView? = null
    internal var activeLogText: TextView? = null
    internal var activeLogCopyBtn: TextView? = null

    internal val items = mutableListOf<UpstreamItem>()
    internal var selectedIndex: Int = 0
    private var pendingRestart: Boolean = false
    private var activeRunningHost: String? = null
    private var profileLoadError: String? = null
    internal var acknowledgedErrorLogs: String = ""
    private var lastState: String = "STOPPED"
    private var lastRenderedTelemetryKey: String = ""
    private var lastRenderedListKey: String = ""
    internal var lastRenderedLogText: String = ""

    private val handler = Handler(Looper.getMainLooper())
    private val pollTask = object : Runnable {
        override fun run() {
            val state = refreshTelemetry()
            if (state != "STOPPED") {
                handler.postDelayed(this, 500L)
            }
        }
    }

    private fun schedulePollingIfActive(state: String) {
        handler.removeCallbacks(pollTask)
        if (state != "STOPPED") {
            handler.postDelayed(pollTask, 500L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val bg = color(R.color.mydns_bg)
        val panel = color(R.color.mydns_panel)
        val border = color(R.color.mydns_panel_border)

        val scroll = ScrollView(this).apply {
            setBackgroundColor(bg)
            isFillViewport = true
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bg)
            setPadding(dp(20), dp(16), dp(20), dp(24))
        }

        // Respect status & navigation bar insets cleanly across Android versions.
        root.setOnApplyWindowInsetsListener { v, insets ->
            val (topInset, bottomInset) = if (Build.VERSION.SDK_INT >= 30) {
                val sb = insets.getInsets(WindowInsets.Type.systemBars())
                sb.top to sb.bottom
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetTop to insets.systemWindowInsetBottom
            }
            v.setPadding(dp(20), topInset + dp(14), dp(20), bottomInset + dp(20))
            insets
        }

        upstreamListContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBox(panel, border, 1, 16)
            setPadding(dp(6), dp(6), dp(6), dp(6))
        }

        root.addView(buildTopBar())
        root.addView(buildHeroCard())
        root.addView(buildUpstreamsHeader())
        root.addView(buildPendingBanner())
        root.addView(upstreamListContainer)
        scroll.addView(root)
        setContentView(scroll)
        applyDarkSystemBars(bg)

        ensureDefaultConfig()
        loadEffectiveUpstreams()
        val state = refreshTelemetry()
        schedulePollingIfActive(state)
    }

    private fun buildTopBar(): LinearLayout {
        val panel = color(R.color.mydns_panel)
        val border = color(R.color.mydns_panel_border)
        val accent = color(R.color.mydns_accent)
        val error = color(R.color.mydns_error)
        val textCol = color(R.color.mydns_text)

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(18) }
        }
        val logoView = ImageView(this).apply {
            setImageDrawable(resources.getDrawable(R.drawable.ic_mydns_logo, theme))
            layoutParams = LinearLayout.LayoutParams(dp(30), dp(30)).apply {
                marginEnd = dp(10)
            }
        }
        val brandText = TextView(this).apply {
            text = "MyDns"
            setTextAppearance(R.style.TextAppearance_MyDns_Title)
        }
        val pqcTag = TextView(this).apply {
            text = "PQC-ONLY"
            setTextAppearance(R.style.TextAppearance_MyDns_Status)
            setTextColor(accent)
            background = alphaBox(accent, 26, 90, 999)
            setPadding(dp(9), dp(3), dp(9), dp(3))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(10) }
        }
        val spacer = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, 0, 1f)
        }

        val logBtnWrap = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(48))
            background = rippleBox(panel, border, 1, 12)
            isClickable = true
            isFocusable = true
            contentDescription = "Diagnostics Log"
            setOnClickListener { showLogsDialog() }
        }
        val logIcon = ImageView(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_terminal, textCol))
            layoutParams = FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER)
        }
        logDot = View(this).apply {
            background = roundedBox(error, null, 0, 999)
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(dp(7), dp(7), Gravity.TOP or Gravity.END).apply {
                topMargin = dp(9)
                marginEnd = dp(9)
            }
        }
        logBtnWrap.addView(logIcon)
        logBtnWrap.addView(logDot)

        topBar.addView(logoView)
        topBar.addView(brandText)
        topBar.addView(pqcTag)
        topBar.addView(spacer)
        topBar.addView(logBtnWrap)
        return topBar
    }

    private fun buildHeroCard(): LinearLayout {
        val panel = color(R.color.mydns_panel)
        val border = color(R.color.mydns_panel_border)
        val accent = color(R.color.mydns_accent)
        val error = color(R.color.mydns_error)
        val muted = color(R.color.mydns_muted)

        heroCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBox(panel, border, 1, 18)
            setPadding(dp(18), dp(18), dp(18), dp(18))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
        }

        val heroTop = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        heroBadgeBg = LinearLayout(this).apply {
            gravity = Gravity.CENTER
            background = roundedBox(subtleSurfaceColor(), border, 1, 999)
            layoutParams = LinearLayout.LayoutParams(dp(46), dp(46)).apply {
                marginEnd = dp(14)
            }
        }
        heroBadgeIcon = ImageView(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(22), dp(22))
        }
        heroBadgeBg.addView(heroBadgeIcon)

        val heroTitles = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(10)
            }
        }
        heroTitle = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Hero)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        heroSubtitle = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Caption)
            textSize = 12.5f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setPadding(0, dp(2), 0, 0)
        }
        heroTitles.addView(heroTitle)
        heroTitles.addView(heroSubtitle)

        statusPill = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(10), dp(5), dp(10), dp(5))
        }
        statusDot = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(7), dp(7)).apply {
                marginEnd = dp(6)
            }
        }
        statusText = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Status)
        }
        statusPill.addView(statusDot)
        statusPill.addView(statusText)
        heroTop.addView(heroBadgeBg)
        heroTop.addView(heroTitles)
        heroTop.addView(statusPill)

        telemetryRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(14) }
        }
        val okPill = statChip(R.drawable.ic_circle_check, accent).also { okStatText = it.second }
        val failPill = statChip(R.drawable.ic_circle_x, muted).also {
            failStatText = it.second
            failStatIcon = it.third
        }
        (okPill.first.layoutParams as LinearLayout.LayoutParams).marginEnd = dp(8)
        telemetryRow.addView(okPill.first)
        telemetryRow.addView(failPill.first)

        errorBanner = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Caption)
            setTextColor(error)
            background = alphaBox(error, 26, 110, 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(12) }
        }

        toggleButton = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            isClickable = true
            isFocusable = true
            minimumHeight = dp(52)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(16) }
            setOnClickListener { onToggle() }
        }
        toggleIcon = ImageView(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply {
                marginEnd = dp(8)
            }
        }
        toggleText = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
        }
        toggleButton.addView(toggleIcon)
        toggleButton.addView(toggleText)

        heroCard.addView(heroTop)
        heroCard.addView(telemetryRow)
        heroCard.addView(errorBanner)
        heroCard.addView(toggleButton)
        return heroCard
    }

    private fun buildUpstreamsHeader(): LinearLayout {
        val panel = color(R.color.mydns_panel)
        val border = color(R.color.mydns_panel_border)
        val accent = color(R.color.mydns_accent)
        val muted = color(R.color.mydns_muted)
        val textCol = color(R.color.mydns_text)

        val upHeader = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = dp(22)
                bottomMargin = dp(10)
            }
        }
        val upIcon = ImageView(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_server, muted))
            layoutParams = LinearLayout.LayoutParams(dp(15), dp(15)).apply {
                marginEnd = dp(6)
            }
        }
        val upLabel = TextView(this).apply {
            text = "DNS SERVERS"
            setTextAppearance(R.style.TextAppearance_MyDns_Status)
            textSize = 12f
            letterSpacing = 0.08f
            setTextColor(muted)
        }
        countBadge = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Status)
            setTextColor(textCol)
            background = roundedBox(panel, border, 1, 999)
            setPadding(dp(8), dp(2), dp(8), dp(2))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(8) }
        }
        val upSpacer = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(0, 0, 1f)
        }
        val addOpenBtn = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            background = rippleBox(
                Color.argb(26, Color.red(accent), Color.green(accent), Color.blue(accent)),
                Color.argb(120, Color.red(accent), Color.green(accent), Color.blue(accent)),
                1,
                999,
            )
            setPadding(dp(14), dp(10), dp(16), dp(10))
            minimumHeight = dp(48)
            isClickable = true
            isFocusable = true
            setOnClickListener { showAddUpstreamDialog() }
        }
        val addBtnIcon = ImageView(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_plus, accent))
            layoutParams = LinearLayout.LayoutParams(dp(16), dp(16)).apply {
                marginEnd = dp(6)
            }
        }
        val addBtnLabel = TextView(this).apply {
            text = "Add"
            setTextAppearance(R.style.TextAppearance_MyDns_Status)
            textSize = 13f
            setTextColor(accent)
        }
        addOpenBtn.addView(addBtnIcon)
        addOpenBtn.addView(addBtnLabel)

        upHeader.addView(upIcon)
        upHeader.addView(upLabel)
        upHeader.addView(countBadge)
        upHeader.addView(upSpacer)
        upHeader.addView(addOpenBtn)
        return upHeader
    }

    private fun buildPendingBanner(): LinearLayout {
        val warn = color(R.color.mydns_warn)
        pendingBanner = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = alphaBox(warn, 24, 100, 12)
            setPadding(dp(14), dp(10), dp(14), dp(10))
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(10) }
        }
        val pendingIcon = ImageView(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_alert_triangle, warn))
            layoutParams = LinearLayout.LayoutParams(dp(15), dp(15)).apply { marginEnd = dp(8) }
        }
        pendingBannerText = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Caption)
            setTextColor(warn)
            text = "Selection changed — reconnect to apply."
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        pendingBanner.addView(pendingIcon)
        pendingBanner.addView(pendingBannerText)
        return pendingBanner
    }

    override fun onResume() {
        super.onResume()
        loadEffectiveUpstreams()
        val state = refreshTelemetry()
        schedulePollingIfActive(state)
    }

    override fun onPause() {
        handler.removeCallbacks(pollTask)
        super.onPause()
    }

    override fun onDestroy() {
        activeLogDialog?.dismiss()
        activeLogDialog = null
        activeLogScroll = null
        activeLogText = null
        activeLogCopyBtn = null
        super.onDestroy()
    }

    internal fun configFile(): File = File(filesDir, "config.toml")

    private fun ensureDefaultConfig() {
        val f = configFile()
        if (!f.exists()) {
            f.writeText(DEFAULT_CONFIG)
        }
    }

    private fun loadEffectiveUpstreams() {
        val raw = MyDnsService.nativeDnsProfiles(configFile().absolutePath)
        val lines = raw.lineSequence().toList()
        if (lines.firstOrNull() == "OK") {
            profileLoadError = null
            items.clear()
            selectedIndex = lines.getOrNull(1)?.toIntOrNull() ?: 0
            for (line in lines.drop(2)) {
                val p = line.split('|')
                if (p.size >= 6) {
                    items.add(
                        UpstreamItem(
                            proto = p[0],
                            host = p[1],
                            port = p[2].toIntOrNull() ?: 443,
                            path = p[3],
                            sni = p[4],
                            canonical = p[5],
                        )
                    )
                }
            }
            if (items.isEmpty()) {
                selectedIndex = -1
            } else {
                selectedIndex = selectedIndex.coerceIn(0, items.lastIndex)
            }
            lastRenderedListKey = ""
        } else if (lines.firstOrNull()?.startsWith("ERR|") == true) {
            profileLoadError = lines[0].removePrefix("ERR|")
        }
    }

    private fun onToggle() {
        when (MyDnsService.nativeState()) {
            "RUNNING" -> {
                startService(Intent(this, MyDnsService::class.java).apply {
                    action = MyDnsService.ACTION_STOP
                })
            }
            "STARTING" -> Unit
            else -> {
                requestNotificationsIfNeeded()
                val prepare = VpnService.prepare(this)
                if (prepare != null) {
                    startActivityForResult(prepare, REQUEST_VPN_PERMISSION)
                } else {
                    startServiceNow()
                }
            }
        }
        val state = refreshTelemetry()
        schedulePollingIfActive(state)
    }

    private fun requestNotificationsIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFY_PERMISSION)
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN_PERMISSION && resultCode == RESULT_OK) {
            startServiceNow()
        }
        val state = refreshTelemetry()
        schedulePollingIfActive(state)
    }

    private fun startServiceNow() {
        pendingRestart = false
        MyDnsService.lastStartupFailure = null
        val intent = Intent(this, MyDnsService::class.java).apply {
            putExtra(MyDnsService.EXTRA_CONFIG_PATH, configFile().absolutePath)
        }
        startForegroundService(intent)
        handler.removeCallbacks(pollTask)
        handler.postDelayed(pollTask, 250L)
    }

    internal fun selectUpstream(index: Int) {
        if (index !in items.indices || index == selectedIndex) return
        persistSelection(items.toList(), index)
    }

    internal fun removeUpstream(index: Int) {
        if (index !in items.indices || items.size <= 1) return
        val next = items.toMutableList()
        next.removeAt(index)
        val nextSelected = when {
            index < selectedIndex -> selectedIndex - 1
            index == selectedIndex -> 0
            else -> selectedIndex
        }
        persistSelection(next, nextSelected)
    }

    internal fun persistSelection(next: List<UpstreamItem>, nextSelected: Int): Boolean {
        val oldActiveCanonical = items.getOrNull(selectedIndex)?.canonical
        val payload = next.joinToString("\n") { it.canonical }
        val res = MyDnsService.nativeSaveDnsSelection(
            configFile().absolutePath,
            payload,
            nextSelected,
        )
        if (res.startsWith("ERR|")) {
            Toast.makeText(this, res.removePrefix("ERR|"), Toast.LENGTH_LONG).show()
            return false
        }
        val parts = res.split('|')
        val savedSelected = parts.getOrNull(2)?.toIntOrNull() ?: if (next.isEmpty()) -1 else 0
        items.clear()
        items.addAll(next)
        selectedIndex = savedSelected

        val newActiveCanonical = items.getOrNull(selectedIndex)?.canonical
        if (lastState != "STOPPED" && oldActiveCanonical != newActiveCanonical) {
            pendingRestart = true
        }
        lastRenderedListKey = ""
        refreshTelemetry()
        return true
    }

    internal fun parseStats(raw: String): List<StatItem> {
        if (raw.isBlank()) return emptyList()
        return raw.lineSequence().mapNotNull { line ->
            val p = line.split('|')
            if (p.size < 7) null else StatItem(
                label = p[0],
                attempts = p[1].toLongOrNull() ?: 0L,
                successes = p[2].toLongOrNull() ?: 0L,
                failures = p[3].toLongOrNull() ?: 0L,
                unresolved = p[4] == "true",
                cooldown = p[5] == "true",
                pqGroup = p[6].removePrefix("tls:"),
            )
        }.toList()
    }

    internal fun refreshTelemetry(): String {
        val state = MyDnsService.nativeState()
        val stats = if (state == "RUNNING") parseStats(MyDnsService.nativeStats()) else emptyList()
        val lastErr = MyDnsService.nativeLastError()

        if (state == "RUNNING" && lastState != "RUNNING") {
            pendingRestart = false
            loadEffectiveUpstreams()
            activeRunningHost = items.getOrNull(selectedIndex)?.host
        }
        if (state == "STOPPED") {
            pendingRestart = false
            activeRunningHost = null
        }
        lastState = state

        val okSum = stats.sumOf { it.successes }
        val failSum = stats.sumOf { it.failures }
        val pq = stats.firstOrNull { it.pqGroup.isNotEmpty() }?.pqGroup ?: ""
        val selectedHost = items.getOrNull(selectedIndex)?.host ?: "none"
        val showPending = pendingRestart && state != "STOPPED"
        val combinedErr = profileLoadError
            ?: MyDnsService.lastStartupFailure
            ?: lastErr.takeIf { it.isNotEmpty() }?.let { "Start failed: $it" }
        val telemetryKey = "$state|$selectedIndex|$selectedHost|$activeRunningHost|$okSum|$failSum|$pq|${combinedErr.orEmpty()}|$showPending|${items.size}"

        if (telemetryKey != lastRenderedTelemetryKey) {
            lastRenderedTelemetryKey = telemetryKey
            val bg = color(R.color.mydns_bg)
            val panel = color(R.color.mydns_panel)
            val border = color(R.color.mydns_panel_border)
            val accent = color(R.color.mydns_accent)
            val warn = color(R.color.mydns_warn)
            val error = color(R.color.mydns_error)
            val muted = color(R.color.mydns_muted)
            val textCol = color(R.color.mydns_text)

            countBadge.text = items.size.toString()

            when (state) {
                "RUNNING" -> {
                    heroCard.background = roundedBox(panel, Color.argb(120, 50, 214, 165), 1, 18)
                    heroBadgeBg.background = alphaBox(accent, 34, 110, 999)
                    heroBadgeIcon.setImageDrawable(tintedIcon(R.drawable.ic_shield_check, accent))
                    heroTitle.text = "Protected"
                    heroTitle.setTextColor(accent)
                    heroSubtitle.text = if (showPending) {
                        "Active: ${activeRunningHost ?: selectedHost} · Pending switch"
                    } else if (pq.isNotEmpty()) {
                        "$selectedHost · $pq"
                    } else {
                        "$selectedHost · PQC active"
                    }
                    heroSubtitle.setTextColor(if (showPending) warn else textCol)

                    statusDot.background = roundedBox(accent, null, 0, 999)
                    statusText.text = "LIVE"
                    statusText.setTextColor(accent)
                    statusPill.background = alphaBox(accent, 30, 120, 999)

                    telemetryRow.visibility = View.VISIBLE
                    okStatText.text = "$okSum resolved"
                    failStatText.text = "$failSum failed"
                    val failCol = if (failSum > 0L) error else muted
                    failStatIcon.setImageDrawable(tintedIcon(R.drawable.ic_circle_x, failCol))
                    failStatText.setTextColor(if (failSum > 0L) error else textCol)

                    toggleButton.background = rippleBox(
                        color(R.color.mydns_input_bg),
                        Color.argb(255, 46, 82, 69),
                        1,
                        12,
                    )
                    toggleIcon.setImageDrawable(tintedIcon(R.drawable.ic_power, textCol))
                    toggleText.text = "Disconnect"
                    toggleText.setTextColor(textCol)
                    toggleButton.isEnabled = true
                    toggleButton.alpha = 1f
                }
                "STARTING" -> {
                    heroCard.background = roundedBox(panel, Color.argb(120, 232, 184, 75), 1, 18)
                    heroBadgeBg.background = alphaBox(warn, 34, 110, 999)
                    heroBadgeIcon.setImageDrawable(tintedIcon(R.drawable.ic_key_round, warn))
                    heroTitle.text = "Connecting…"
                    heroTitle.setTextColor(warn)
                    heroSubtitle.text = "Connecting to $selectedHost…"
                    heroSubtitle.setTextColor(muted)

                    statusDot.background = roundedBox(warn, null, 0, 999)
                    statusText.text = "SYNC"
                    statusText.setTextColor(warn)
                    statusPill.background = alphaBox(warn, 30, 120, 999)

                    telemetryRow.visibility = View.GONE

                    toggleButton.background = roundedBox(color(R.color.mydns_input_bg), border, 1, 12)
                    toggleIcon.setImageDrawable(tintedIcon(R.drawable.ic_power, warn))
                    toggleText.text = "Starting…"
                    toggleText.setTextColor(warn)
                    toggleButton.isEnabled = false
                    toggleButton.alpha = 0.75f
                }
                else -> {
                    heroCard.background = roundedBox(panel, border, 1, 18)
                    heroBadgeBg.background = roundedBox(subtleSurfaceColor(), border, 1, 999)
                    heroBadgeIcon.setImageDrawable(
                        tintedIcon(R.drawable.ic_shield_off, Color.argb(255, 166, 186, 179)),
                    )
                    heroTitle.text = "Protection Off"
                    heroTitle.setTextColor(textCol)
                    heroSubtitle.text = if (selectedHost != "none") {
                        "$selectedHost · Hybrid ML-KEM-768"
                    } else {
                        "Hybrid ML-KEM-768 ready"
                    }
                    heroSubtitle.setTextColor(muted)

                    statusDot.background = GradientDrawable().apply {
                        shape = GradientDrawable.OVAL
                        setColor(Color.TRANSPARENT)
                        setStroke(dp(2), muted)
                    }
                    statusText.text = "OFF"
                    statusText.setTextColor(muted)
                    statusPill.background = roundedBox(color(R.color.mydns_input_bg), border, 1, 999)

                    telemetryRow.visibility = View.GONE

                    toggleButton.background = resources.getDrawable(R.drawable.bg_primary_button, theme)
                    toggleIcon.setImageDrawable(tintedIcon(R.drawable.ic_power, bg))
                    toggleText.text = "Start Protection"
                    toggleText.setTextColor(bg)
                    toggleButton.isEnabled = true
                    toggleButton.alpha = 1f
                }
            }

            if (combinedErr != null) {
                errorBanner.text = combinedErr
                errorBanner.visibility = View.VISIBLE
            } else {
                errorBanner.visibility = View.GONE
            }

            if (showPending) {
                pendingBannerText.text = "Selection changed — reconnect to use $selectedHost"
                pendingBanner.visibility = View.VISIBLE
            } else {
                pendingBanner.visibility = View.GONE
            }
        }

        renderUpstreamRows(state == "RUNNING" && !pendingRestart, stats)
        renderLogsIntoModal(scrollToBottom = false)
        return state
    }

    private fun renderUpstreamRows(joinStats: Boolean, stats: List<StatItem>) {
        val key = buildString {
            append(items.joinToString(";") { it.canonical })
            append("#sel=")
            append(selectedIndex)
            append('#')
            append(joinStats)
            if (joinStats) {
                append('#')
                append(stats.joinToString(";") {
                    "${it.attempts},${it.successes},${it.failures},${it.unresolved},${it.cooldown},${it.pqGroup}"
                })
            }
        }
        if (key == lastRenderedListKey) return
        lastRenderedListKey = key

        upstreamListContainer.removeAllViews()
        if (items.isEmpty()) {
            upstreamListContainer.addView(TextView(this).apply {
                text = "No DNS servers saved. Tap + Add to add one."
                setTextAppearance(R.style.TextAppearance_MyDns_Muted)
                setPadding(dp(12), dp(14), dp(12), dp(14))
            })
            return
        }

        val bg = color(R.color.mydns_bg)
        val accent = color(R.color.mydns_accent)
        val warn = color(R.color.mydns_warn)
        val error = color(R.color.mydns_error)
        val muted = color(R.color.mydns_muted)
        val textCol = color(R.color.mydns_text)
        val dimText = Color.argb(255, 194, 209, 203)
        val radioUnselected = Color.argb(255, 120, 146, 137)
        val dividerCol = color(R.color.mydns_panel_border)
        val canRemove = items.size > 1

        items.forEachIndexed { idx, item ->
            val isSelected = idx == selectedIndex
            if (idx > 0 && !isSelected && (idx - 1) != selectedIndex) {
                upstreamListContainer.addView(View(this).apply {
                    setBackgroundColor(dividerCol)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        dp(1),
                    ).apply {
                        marginStart = dp(12)
                        marginEnd = dp(12)
                    }
                })
            }

            // Active pool has only the 1 selected entry (no fallback).
            val st = if (joinStats && isSelected) stats.firstOrNull() else null
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                isClickable = true
                isFocusable = true
                contentDescription = "${item.proto} ${item.host}:${item.port}, ${if (isSelected) "selected" else "not selected"}"
                setPadding(dp(12), dp(4), dp(2), dp(4))
                background = if (isSelected) {
                    // Borderless tonal fill avoids nested box-in-box clutter.
                    rippleBox(selectedRowBgColor(), null, 0, 12)
                } else {
                    rippleBox(Color.TRANSPARENT, null, 0, 12)
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply {
                    if (idx > 0 && (isSelected || (idx - 1) == selectedIndex)) {
                        topMargin = dp(4)
                    }
                }
                setOnClickListener { selectUpstream(idx) }
            }

            val textColumn = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, dp(10), dp(4), dp(10))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }

            // Line 1: [Radio] [PROTO] host:port
            val line1 = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val radioIndicator: View = if (isSelected) {
                FrameLayout(this).apply {
                    background = roundedBox(accent, null, 0, 999)
                    layoutParams = LinearLayout.LayoutParams(dp(20), dp(20)).apply {
                        marginEnd = dp(10)
                    }
                    addView(ImageView(this@MainActivity).apply {
                        setImageDrawable(tintedIcon(R.drawable.ic_check, bg))
                        layoutParams = FrameLayout.LayoutParams(dp(13), dp(13), Gravity.CENTER)
                    })
                }
            } else {
                View(this).apply {
                    background = GradientDrawable().apply {
                        shape = GradientDrawable.OVAL
                        setColor(Color.TRANSPARENT)
                        setStroke(dp(2), radioUnselected)
                    }
                    layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply {
                        marginStart = dp(1)
                        marginEnd = dp(11)
                    }
                }
            }
            val protoChip = TextView(this).apply {
                text = item.proto
                setTextAppearance(R.style.TextAppearance_MyDns_Status)
                if (isSelected) {
                    setTextColor(accent)
                    background = alphaBox(accent, 26, 85, 6)
                } else {
                    setTextColor(muted)
                    background = roundedBox(subtleSurfaceColor(), dividerCol, 1, 6)
                }
                setPadding(dp(7), dp(2), dp(7), dp(2))
            }
            val hostLabel = TextView(this).apply {
                text = "${item.host}:${item.port}"
                setTextAppearance(R.style.TextAppearance_MyDns_Mono)
                setTextColor(if (isSelected) textCol else dimText)
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
                setPadding(dp(9), 0, dp(4), 0)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            line1.addView(radioIndicator)
            line1.addView(protoChip)
            line1.addView(hostLabel)

            // Line 2: metadata left (indented past radio) · selection/status right
            val line2 = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dp(30), dp(5), 0, 0)
            }
            val metaLeft = buildString {
                if (!item.sni.equals(item.host, ignoreCase = true)) {
                    append("SNI ${item.sni}")
                    if ((item.proto == "DOH" || item.proto == "DOH3") && item.path != "/dns-query") {
                        append(" · ${item.path}")
                    }
                } else if (item.proto == "DOH" || item.proto == "DOH3") {
                    append("Path ${item.path}")
                } else {
                    append("TLS SNI ${item.sni}")
                }
            }
            val leftMetaView = TextView(this).apply {
                text = metaLeft
                setTextAppearance(R.style.TextAppearance_MyDns_Caption)
                setTextColor(muted)
                isSingleLine = true
                ellipsize = TextUtils.TruncateAt.END
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(8)
                }
            }

            val statusRight = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val statusIcon = ImageView(this).apply {
                layoutParams = LinearLayout.LayoutParams(dp(12), dp(12)).apply { marginEnd = dp(4) }
            }
            val statusLabel = TextView(this).apply {
                setTextAppearance(R.style.TextAppearance_MyDns_Status)
                textSize = 11.5f
                isSingleLine = true
            }
            when {
                !isSelected -> {
                    statusIcon.visibility = View.GONE
                    statusLabel.text = "Not selected"
                    statusLabel.setTextColor(muted)
                }
                st == null -> {
                    statusIcon.visibility = View.GONE
                    statusLabel.text = "Selected"
                    statusLabel.setTextColor(accent)
                }
                st.unresolved -> {
                    statusIcon.setImageDrawable(tintedIcon(R.drawable.ic_circle_x, error))
                    statusIcon.visibility = View.VISIBLE
                    statusLabel.text = "Unresolved"
                    statusLabel.setTextColor(error)
                }
                st.cooldown -> {
                    statusIcon.setImageDrawable(tintedIcon(R.drawable.ic_alert_triangle, warn))
                    statusIcon.visibility = View.VISIBLE
                    statusLabel.text = "Cooldown"
                    statusLabel.setTextColor(warn)
                }
                st.attempts > 0 -> {
                    statusIcon.setImageDrawable(tintedIcon(R.drawable.ic_circle_check, accent))
                    statusIcon.visibility = View.VISIBLE
                    statusLabel.text = "${st.successes} ok"
                    statusLabel.setTextColor(accent)
                }
                else -> {
                    statusIcon.visibility = View.GONE
                    statusLabel.text = "Ready"
                    statusLabel.setTextColor(accent)
                }
            }
            statusRight.addView(statusIcon)
            statusRight.addView(statusLabel)
            line2.addView(leftMetaView)
            line2.addView(statusRight)

            textColumn.addView(line1)
            textColumn.addView(line2)

            val delBtn = rowIconBtn(
                R.drawable.ic_trash,
                muted,
                canRemove,
                if (canRemove) "Remove ${item.host}:${item.port}" else "At least one DNS server is required",
            ) {
                showRemoveUpstreamDialog(idx)
            }
            row.addView(textColumn)
            row.addView(delBtn)
            upstreamListContainer.addView(row)
        }
    }

    companion object {
        private const val REQUEST_VPN_PERMISSION = 1
        private const val REQUEST_NOTIFY_PERMISSION = 2

        private const val DEFAULT_CONFIG = """
[[upstreams]]
protocol = "doh"
host = "1.1.1.1"
sni = "cloudflare-dns.com"
port = 443
path = "/dns-query"

[[upstreams]]
protocol = "dot"
host = "8.8.8.8"
sni = "dns.google"
port = 853

[keepalive]
interval_secs = 30

[server]
bind = "127.0.0.1:53"
"""
    }
}
