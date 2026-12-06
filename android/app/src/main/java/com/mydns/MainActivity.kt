package com.mydns

import android.Manifest
import android.app.Activity
import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextUtils
import android.text.TextWatcher
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.Window
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageButton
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

    private data class UpstreamItem(
        val proto: String,
        val host: String,
        val port: Int,
        val path: String,
        val sni: String,
        val canonical: String,
    )

    private data class StatItem(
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
    private lateinit var logDot: View

    private var activeLogDialog: Dialog? = null
    private var activeLogScroll: ScrollView? = null
    private var activeLogText: TextView? = null
    private var activeLogCopyBtn: TextView? = null

    private val items = mutableListOf<UpstreamItem>()
    private var selectedIndex: Int = 0
    private var pendingRestart: Boolean = false
    private var activeRunningHost: String? = null
    private var profileLoadError: String? = null
    private var acknowledgedErrorLogs: String = ""
    private var lastState: String = "STOPPED"
    private var lastRenderedTelemetryKey: String = ""
    private var lastRenderedListKey: String = ""
    private var lastRenderedLogText: String = ""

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

    private fun color(resId: Int): Int = resources.getColor(resId, theme)

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun tintedIcon(resId: Int, tint: Int): Drawable {
        return resources.getDrawable(resId, theme).mutate().apply {
            setTint(tint)
        }
    }

    private fun roundedBox(
        fill: Int,
        stroke: Int? = null,
        strokeDp: Int = 1,
        radiusDp: Int = 14,
    ): GradientDrawable = GradientDrawable().apply {
        setColor(fill)
        if (stroke != null) {
            setStroke(dp(strokeDp), stroke)
        }
        cornerRadius = dp(radiusDp).toFloat()
    }

    private fun alphaBox(baseColor: Int, bgAlpha: Int, borderAlpha: Int, radiusDp: Int): GradientDrawable {
        val r = Color.red(baseColor)
        val g = Color.green(baseColor)
        val b = Color.blue(baseColor)
        return GradientDrawable().apply {
            setColor(Color.argb(bgAlpha, r, g, b))
            setStroke(dp(1), Color.argb(borderAlpha, r, g, b))
            cornerRadius = dp(radiusDp).toFloat()
        }
    }

    private fun rippleBox(
        fill: Int,
        stroke: Int? = null,
        strokeDp: Int = 1,
        radiusDp: Int = 12,
        rippleTint: Int = Color.argb(52, 50, 214, 165),
    ): Drawable {
        val content = roundedBox(fill, stroke, strokeDp, radiusDp)
        val mask = roundedBox(Color.WHITE, null, 0, radiusDp)
        return RippleDrawable(ColorStateList.valueOf(rippleTint), content, mask)
    }

    private fun modalWidthPx(maxDp: Int = 440): Int =
        minOf((resources.displayMetrics.widthPixels * 0.92).toInt(), dp(maxDp))

    private fun applyDarkSystemBars(bg: Int) {
        window.decorView.setBackgroundColor(bg)
        if (Build.VERSION.SDK_INT >= 29) {
            window.isNavigationBarContrastEnforced = false
            window.isStatusBarContrastEnforced = false
        }
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            window.insetsController?.setSystemBarsAppearance(
                0,
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
            )
        }
        @Suppress("DEPRECATION")
        run {
            window.statusBarColor = if (Build.VERSION.SDK_INT >= 35) Color.TRANSPARENT else bg
            window.navigationBarColor = if (Build.VERSION.SDK_INT >= 35) Color.TRANSPARENT else bg
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val bg = color(R.color.mydns_bg)
        val panel = color(R.color.mydns_panel)
        val border = color(R.color.mydns_panel_border)
        val accent = color(R.color.mydns_accent)
        val warn = color(R.color.mydns_warn)
        val error = color(R.color.mydns_error)
        val muted = color(R.color.mydns_muted)
        val textCol = color(R.color.mydns_text)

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

        // --- 1. Top App Bar (Logo + Wordmark + PQC badge + Logs Button) ---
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
            val lp = FrameLayout.LayoutParams(dp(20), dp(20), Gravity.CENTER)
            layoutParams = lp
        }
        logDot = View(this).apply {
            background = roundedBox(error, null, 0, 999)
            visibility = View.GONE
            val lp = FrameLayout.LayoutParams(dp(7), dp(7), Gravity.TOP or Gravity.END).apply {
                topMargin = dp(9)
                marginEnd = dp(9)
            }
            layoutParams = lp
        }
        logBtnWrap.addView(logIcon)
        logBtnWrap.addView(logDot)

        topBar.addView(logoView)
        topBar.addView(brandText)
        topBar.addView(pqcTag)
        topBar.addView(spacer)
        topBar.addView(logBtnWrap)

        // --- 2. Hero Protection Card ---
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
            background = roundedBox(Color.argb(255, 24, 33, 30), border, 1, 999)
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

        // --- 3. Upstreams Section Header (directly on canvas) ---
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

        // --- 4. Single Tonal Server Selector Container ---
        upstreamListContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBox(panel, border, 1, 16)
            setPadding(dp(6), dp(6), dp(6), dp(6))
        }

        root.addView(topBar)
        root.addView(heroCard)
        root.addView(upHeader)
        root.addView(pendingBanner)
        root.addView(upstreamListContainer)
        scroll.addView(root)
        setContentView(scroll)
        applyDarkSystemBars(bg)

        ensureDefaultConfig()
        loadEffectiveUpstreams()
        val state = refreshTelemetry()
        schedulePollingIfActive(state)
    }

    private fun statChip(iconRes: Int, iconTint: Int): Triple<LinearLayout, TextView, ImageView> {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBox(color(R.color.mydns_input_bg), color(R.color.mydns_panel_border), 1, 10)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val icon = ImageView(this).apply {
            setImageDrawable(tintedIcon(iconRes, iconTint))
            layoutParams = LinearLayout.LayoutParams(dp(14), dp(14)).apply {
                marginEnd = dp(6)
            }
        }
        val label = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Caption)
            setTextColor(color(R.color.mydns_text))
        }
        box.addView(icon)
        box.addView(label)
        return Triple(box, label, icon)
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

    private fun configFile(): File = File(filesDir, "config.toml")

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

    // --- Modal: Add Upstream ---
    private fun showAddUpstreamDialog() {
        val bg = color(R.color.mydns_bg)
        val panelFill = Color.argb(255, 21, 29, 26)
        val inputBg = color(R.color.mydns_input_bg)
        val border = color(R.color.mydns_panel_border)
        val modalBorder = Color.argb(255, 44, 64, 56)
        val accent = color(R.color.mydns_accent)
        val errorCol = color(R.color.mydns_error)
        val muted = color(R.color.mydns_muted)
        val textCol = color(R.color.mydns_text)

        val dialog = Dialog(this)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.76f)
            setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            clipChildren = false
            clipToPadding = false
            elevation = dp(16).toFloat()
            background = roundedBox(panelFill, modalBorder, 1, 18)
            setPadding(dp(20), dp(16), dp(20), dp(20))
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) }
        }
        val titleIcon = ImageView(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_plus, accent))
            layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(8) }
        }
        val titleText = TextView(this).apply {
            text = "Add Upstream"
            setTextAppearance(R.style.TextAppearance_MyDns_Section)
            textSize = 17f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val closeBtn = ImageButton(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_close, muted))
            background = rippleBox(Color.TRANSPARENT, null, 0, 999)
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            setPadding(dp(20), dp(14), dp(8), dp(14))
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(48))
            contentDescription = "Close"
            setOnClickListener { dialog.dismiss() }
        }
        header.addView(titleIcon)
        header.addView(titleText)
        header.addView(closeBtn)

        val input = EditText(this).apply {
            hint = "doh.tiar.app or https://1.1.1.1"
            setTextAppearance(R.style.TextAppearance_MyDns_Mono)
            setTextColor(textCol)
            setHintTextColor(Color.argb(170, Color.red(muted), Color.green(muted), Color.blue(muted)))
            isSingleLine = true
            minHeight = dp(48)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            imeOptions = EditorInfo.IME_ACTION_DONE
            background = roundedBox(inputBg, border, 1, 10)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setOnFocusChangeListener { v, hasFocus ->
                v.background = roundedBox(inputBg, if (hasFocus) accent else border, 1, 10)
            }
        }

        // Quick scheme prefix chips in monospace so mobile users don't type symbols manually.
        val chipsScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(10) }
        }
        val chipsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val chipViews = mutableListOf<Pair<String, TextView>>()
        fun updateSchemeHighlight(raw: String) {
            val lower = raw.trim().lowercase()
            for ((scheme, tv) in chipViews) {
                val active = lower.startsWith(scheme)
                if (active) {
                    tv.setTextColor(accent)
                    tv.background = rippleBox(
                        Color.argb(34, Color.red(accent), Color.green(accent), Color.blue(accent)),
                        accent,
                        1,
                        6,
                    )
                } else {
                    tv.setTextColor(textCol)
                    tv.background = rippleBox(inputBg, border, 1, 6)
                }
            }
        }
        for (scheme in listOf("https://", "tls://", "quic://", "h3://")) {
            val chip = TextView(this).apply {
                text = scheme
                setTextAppearance(R.style.TextAppearance_MyDns_MonoSmall)
                gravity = Gravity.CENTER
                minimumHeight = dp(44)
                setPadding(dp(12), dp(10), dp(12), dp(10))
                isClickable = true
                isFocusable = true
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { marginEnd = dp(8) }
                setOnClickListener {
                    val cur = input.text.toString()
                    val stripped = cur.substringAfter("://", cur)
                    val next = "$scheme$stripped"
                    input.setText(next)
                    input.setSelection(next.length)
                }
            }
            chipViews.add(scheme to chip)
            chipsRow.addView(chip)
        }
        chipsScroll.addView(chipsRow)
        updateSchemeHighlight("")

        val previewRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                topMargin = dp(10)
                bottomMargin = dp(16)
            }
        }
        val previewIcon = ImageView(this).apply {
            visibility = View.GONE
            layoutParams = LinearLayout.LayoutParams(dp(14), dp(14)).apply { marginEnd = dp(6) }
        }
        val previewText = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_Caption)
            text = "Schemes: https://, tls://, quic://, h3:// or host"
            setTextColor(muted)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        previewRow.addView(previewIcon)
        previewRow.addView(previewText)

        lateinit var saveBtn: Button
        fun setSaveEnabled(enabled: Boolean) {
            saveBtn.isEnabled = enabled
            if (enabled) {
                saveBtn.setTextColor(bg)
                saveBtn.background = rippleBox(accent, null, 0, 12, Color.argb(64, 11, 15, 14))
            } else {
                saveBtn.setTextColor(Color.argb(255, 118, 144, 135))
                saveBtn.background = roundedBox(Color.argb(255, 24, 34, 30), border, 1, 12)
            }
        }

        fun evaluateInput(raw: String): UpstreamItem? {
            updateSchemeHighlight(raw)
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) {
                previewIcon.visibility = View.GONE
                previewText.text = "Schemes: https://, tls://, quic://, h3:// or host"
                previewText.setTextColor(muted)
                setSaveEnabled(false)
                return null
            }
            val res = MyDnsService.nativeParseDns(trimmed)
            if (res.startsWith("ERR|")) {
                previewIcon.setImageDrawable(tintedIcon(R.drawable.ic_circle_x, errorCol))
                previewIcon.visibility = View.VISIBLE
                previewText.text = res.removePrefix("ERR|")
                previewText.setTextColor(errorCol)
                setSaveEnabled(false)
                return null
            }
            val p = res.split('|')
            if (p.size < 8) {
                setSaveEnabled(false)
                return null
            }
            val candidate = UpstreamItem(
                proto = p[1],
                host = p[2],
                port = p[3].toIntOrNull() ?: 443,
                path = p[4],
                sni = p[5],
                canonical = p[6],
            )
            val isDup = items.any {
                it.proto == candidate.proto &&
                    it.host == candidate.host &&
                    it.port == candidate.port &&
                    it.sni.equals(candidate.sni, ignoreCase = true) &&
                    (!(candidate.proto == "DOH" || candidate.proto == "DOH3") || it.path == candidate.path)
            }
            if (isDup) {
                previewIcon.setImageDrawable(tintedIcon(R.drawable.ic_circle_x, errorCol))
                previewIcon.visibility = View.VISIBLE
                previewText.text = "Already configured (duplicate)"
                previewText.setTextColor(errorCol)
                setSaveEnabled(false)
                return null
            }
            val summary = if (candidate.proto == "DOH" || candidate.proto == "DOH3") {
                "${candidate.proto} · ${candidate.port} · ${candidate.path} · SNI ${candidate.sni}"
            } else {
                "${candidate.proto} · ${candidate.port} · SNI ${candidate.sni}"
            }
            val warnings = p[7]
            previewIcon.setImageDrawable(tintedIcon(R.drawable.ic_circle_check, accent))
            previewIcon.visibility = View.VISIBLE
            previewText.text = if (warnings.isNotEmpty()) "$summary  ($warnings)" else summary
            previewText.setTextColor(accent)
            setSaveEnabled(true)
            return candidate
        }

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        val cancelBtn = Button(this).apply {
            text = "Cancel"
            setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
            setTextColor(muted)
            background = rippleBox(Color.TRANSPARENT, border, 1, 12)
            isAllCaps = false
            minHeight = dp(48)
            setPadding(dp(18), 0, dp(18), 0)
            setOnClickListener { dialog.dismiss() }
        }
        saveBtn = Button(this).apply {
            text = "Save Upstream"
            setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
            isAllCaps = false
            minHeight = dp(48)
            setPadding(dp(18), 0, dp(18), 0)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(10) }
        }
        setSaveEnabled(false)

        fun trySave() {
            val candidate = evaluateInput(input.text.toString()) ?: return
            val next = items.toMutableList().apply { add(candidate) }
            val nextSelected = if (items.isEmpty()) 0 else selectedIndex
            if (persistSelection(next, nextSelected)) {
                Toast.makeText(this, "Added ${candidate.host}:${candidate.port}", Toast.LENGTH_SHORT).show()
                dialog.dismiss()
            }
        }
        saveBtn.setOnClickListener { trySave() }

        input.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                evaluateInput(s?.toString().orEmpty())
            }
        })

        input.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                trySave()
                true
            } else {
                false
            }
        }

        btnRow.addView(cancelBtn)
        btnRow.addView(saveBtn)

        card.addView(header)
        card.addView(chipsScroll)
        card.addView(input)
        card.addView(previewRow)
        card.addView(btnRow)

        dialog.setContentView(card)
        dialog.window?.setLayout(modalWidthPx(), ViewGroup.LayoutParams.WRAP_CONTENT)
        dialog.setOnShowListener { input.requestFocus() }
        dialog.show()
    }

    // --- Modal: Diagnostics Log ---
    private fun showLogsDialog() {
        val panelFill = Color.argb(255, 21, 29, 26)
        val inputBg = color(R.color.mydns_input_bg)
        val border = color(R.color.mydns_panel_border)
        val modalBorder = Color.argb(255, 44, 64, 56)
        val accent = color(R.color.mydns_accent)
        val muted = color(R.color.mydns_muted)
        val textCol = color(R.color.mydns_text)

        val dialog = Dialog(this)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.76f)
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            clipChildren = false
            clipToPadding = false
            elevation = dp(16).toFloat()
            background = roundedBox(panelFill, modalBorder, 1, 18)
            setPadding(dp(20), dp(16), dp(20), dp(20))
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) }
        }
        val icon = ImageView(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_terminal, accent))
            layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(8) }
        }
        val title = TextView(this).apply {
            text = "Diagnostics Log"
            setTextAppearance(R.style.TextAppearance_MyDns_Section)
            textSize = 17f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val copyBtn = TextView(this).apply {
            text = "Copy"
            setTextAppearance(R.style.TextAppearance_MyDns_Status)
            textSize = 12f
            setTextColor(muted)
            gravity = Gravity.CENTER
            background = rippleBox(inputBg, border, 1, 999)
            minimumHeight = dp(44)
            setPadding(dp(14), dp(10), dp(14), dp(10))
            isClickable = true
            isFocusable = true
            isEnabled = false
            alpha = 0.45f
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { marginEnd = dp(2) }
            setOnClickListener {
                val txt = activeLogText?.text?.toString().orEmpty()
                if (txt.isEmpty() || !isEnabled) return@setOnClickListener
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("MyDns Diagnostics Log", txt))
                Toast.makeText(this@MainActivity, "Copied diagnostics log", Toast.LENGTH_SHORT).show()
            }
        }
        val closeBtn = ImageButton(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_close, muted))
            background = rippleBox(Color.TRANSPARENT, null, 0, 999)
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            setPadding(dp(20), dp(14), dp(8), dp(14))
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(48))
            contentDescription = "Close"
            setOnClickListener { dialog.dismiss() }
        }
        header.addView(icon)
        header.addView(title)
        header.addView(copyBtn)
        header.addView(closeBtn)

        val logHeight = minOf(dp(340), (resources.displayMetrics.heightPixels * 0.52).toInt())
        val logScroll = ScrollView(this).apply {
            background = roundedBox(inputBg, border, 1, 12)
            isFillViewport = true
            setPadding(dp(14), dp(12), dp(14), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                logHeight,
            )
        }
        val logText = TextView(this).apply {
            setTextAppearance(R.style.TextAppearance_MyDns_MonoSmall)
            setTextIsSelectable(true)
        }
        logScroll.addView(logText)

        card.addView(header)
        card.addView(logScroll)
        dialog.setContentView(card)
        dialog.window?.setLayout(modalWidthPx(), ViewGroup.LayoutParams.WRAP_CONTENT)
        dialog.setOnDismissListener {
            activeLogDialog = null
            activeLogScroll = null
            activeLogText = null
            activeLogCopyBtn = null
        }

        acknowledgedErrorLogs = latestErrorSignature(MyDnsService.nativeLogs(), MyDnsService.nativeLastError())
        logDot.visibility = View.GONE
        activeLogDialog = dialog
        activeLogScroll = logScroll
        activeLogText = logText
        activeLogCopyBtn = copyBtn
        lastRenderedLogText = ""
        renderLogsIntoModal(scrollToBottom = true)
        dialog.show()
    }

    private fun confirmRemoveUpstream(index: Int) {
        if (index !in items.indices || items.size <= 1) return
        val item = items[index]
        val bg = color(R.color.mydns_bg)
        val panelFill = Color.argb(255, 21, 29, 26)
        val border = color(R.color.mydns_panel_border)
        val modalBorder = Color.argb(255, 44, 64, 56)
        val errorCol = color(R.color.mydns_error)
        val muted = color(R.color.mydns_muted)
        val textCol = color(R.color.mydns_text)

        val dialog = Dialog(this)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setDimAmount(0.76f)
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            elevation = dp(16).toFloat()
            background = roundedBox(panelFill, modalBorder, 1, 18)
            setPadding(dp(20), dp(18), dp(20), dp(18))
        }
        val title = TextView(this).apply {
            text = "Remove DNS Server?"
            setTextAppearance(R.style.TextAppearance_MyDns_Section)
            textSize = 17f
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(8) }
        }
        val nextFallback = items.firstOrNull { it != item }
        val bodyMsg = buildString {
            append("${item.proto} · ${item.host}:${item.port}")
            if (index == selectedIndex && nextFallback != null) {
                append("\n\nActive selection will switch to ${nextFallback.host}:${nextFallback.port}.")
            }
        }
        val msg = TextView(this).apply {
            text = bodyMsg
            setTextAppearance(R.style.TextAppearance_MyDns_Muted)
            setTextColor(muted)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(18) }
        }
        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
        }
        val cancelBtn = Button(this).apply {
            text = "Cancel"
            setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
            setTextColor(textCol)
            background = rippleBox(Color.TRANSPARENT, border, 1, 12)
            isAllCaps = false
            minHeight = dp(48)
            setPadding(dp(18), 0, dp(18), 0)
            setOnClickListener { dialog.dismiss() }
        }
        val confirmBtn = Button(this).apply {
            text = "Remove"
            setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
            setTextColor(bg)
            background = rippleBox(errorCol, null, 0, 12, Color.argb(64, 11, 15, 14))
            isAllCaps = false
            minHeight = dp(48)
            setPadding(dp(18), 0, dp(18), 0)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { marginStart = dp(10) }
            setOnClickListener {
                dialog.dismiss()
                removeUpstream(index)
            }
        }
        btnRow.addView(cancelBtn)
        btnRow.addView(confirmBtn)
        card.addView(title)
        card.addView(msg)
        card.addView(btnRow)
        dialog.setContentView(card)
        dialog.window?.setLayout(modalWidthPx(400), ViewGroup.LayoutParams.WRAP_CONTENT)
        dialog.show()
    }

    private fun selectUpstream(index: Int) {
        if (index !in items.indices || index == selectedIndex) return
        persistSelection(items.toList(), index)
    }

    private fun removeUpstream(index: Int) {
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

    private fun persistSelection(next: List<UpstreamItem>, nextSelected: Int): Boolean {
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

    private fun parseStats(raw: String): List<StatItem> {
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

    private fun refreshTelemetry(): String {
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
                    heroBadgeBg.background = roundedBox(Color.argb(255, 24, 33, 30), border, 1, 999)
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
                    rippleBox(Color.argb(255, 22, 42, 35), null, 0, 12)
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
                    background = roundedBox(Color.argb(255, 24, 33, 30), dividerCol, 1, 6)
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
                confirmRemoveUpstream(idx)
            }
            row.addView(textColumn)
            row.addView(delBtn)
            upstreamListContainer.addView(row)
        }
    }

    private fun rowIconBtn(
        iconRes: Int,
        tint: Int,
        enabled: Boolean,
        desc: String,
        onClick: () -> Unit,
    ): ImageButton = ImageButton(this).apply {
        setImageDrawable(tintedIcon(iconRes, tint))
        background = if (enabled) rippleBox(Color.TRANSPARENT, null, 0, 999) else ColorDrawable(Color.TRANSPARENT)
        scaleType = ImageView.ScaleType.CENTER_INSIDE
        isEnabled = enabled
        alpha = if (enabled) 1f else 0.28f
        contentDescription = desc
        setPadding(dp(14), dp(14), dp(14), dp(14))
        layoutParams = LinearLayout.LayoutParams(dp(48), dp(48))
        setOnClickListener { onClick() }
    }

    private fun latestErrorSignature(raw: String, lastErr: String): String {
        val errLines = raw.lineSequence()
            .filter {
                val l = it.lowercase()
                "failed" in l || "error" in l
            }
            .toList()
            .takeLast(5)
            .joinToString("\n")
        return "$lastErr|$errLines"
    }

    private fun renderLogsIntoModal(scrollToBottom: Boolean = false) {
        val raw = MyDnsService.nativeLogs()
        val lastErr = MyDnsService.lastStartupFailure ?: MyDnsService.nativeLastError()
        val sig = latestErrorSignature(raw, lastErr)
        val hasError = raw.lineSequence().any {
            val l = it.lowercase()
            "failed" in l || "error" in l
        } || lastErr.isNotEmpty()
        val dialogOpen = activeLogDialog?.isShowing == true
        if (dialogOpen) {
            acknowledgedErrorLogs = sig
            logDot.visibility = View.GONE
        } else {
            logDot.visibility = if (hasError && sig != acknowledgedErrorLogs) View.VISIBLE else View.GONE
        }

        val logText = activeLogText ?: return
        if (raw == lastRenderedLogText && logText.text.isNotEmpty()) {
            if (scrollToBottom) {
                activeLogScroll?.post { activeLogScroll?.fullScroll(View.FOCUS_DOWN) }
            }
            return
        }
        lastRenderedLogText = raw

        val lines = raw.lineSequence().filter { it.isNotBlank() }.toList().takeLast(60)
        if (lines.isEmpty()) {
            activeLogCopyBtn?.apply {
                isEnabled = false
                alpha = 0.42f
                setTextColor(color(R.color.mydns_muted))
            }
            logText.gravity = Gravity.CENTER
            logText.text = "No events yet.\nTap Start Protection to connect."
            logText.setTextColor(color(R.color.mydns_muted))
            return
        }
        activeLogCopyBtn?.apply {
            isEnabled = true
            alpha = 1f
            setTextColor(color(R.color.mydns_text))
        }
        logText.gravity = Gravity.TOP or Gravity.START

        val accent = color(R.color.mydns_accent)
        val warn = color(R.color.mydns_warn)
        val error = color(R.color.mydns_error)
        val textCol = color(R.color.mydns_text)

        val builder = SpannableStringBuilder()
        lines.forEachIndexed { idx, line ->
            val start = builder.length
            builder.append(line)
            val end = builder.length
            val lower = line.lowercase()
            val c = when {
                "failed" in lower || "error" in lower -> error
                "cooldown" in lower || "unresolved" in lower || "keepalive" in lower || "timeout" in lower -> warn
                "negotiated tls:" in lower || "listening" in lower -> accent
                else -> textCol
            }
            builder.setSpan(ForegroundColorSpan(c), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (idx + 1 < lines.size) builder.append('\n')
        }
        logText.text = builder
        activeLogScroll?.post { activeLogScroll?.fullScroll(View.FOCUS_DOWN) }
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

[[upstreams]]
protocol = "dot"
host = "8.8.8.8"
sni = "dns.google"
port = 853

[server]
bind = "127.0.0.1:53"
"""
    }
}
