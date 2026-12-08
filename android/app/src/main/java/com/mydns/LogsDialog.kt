package com.mydns

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

internal fun MainActivity.showLogsDialog() {
    val inputBg = color(R.color.mydns_input_bg)
    val border = color(R.color.mydns_panel_border)
    val accent = color(R.color.mydns_accent)
    val muted = color(R.color.mydns_muted)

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
            Toast.makeText(this@showLogsDialog, "Copied diagnostics log", Toast.LENGTH_SHORT).show()
        }
    }

    val modal = createModalDialog(
        title = "Diagnostics Log",
        iconRes = R.drawable.ic_terminal,
        iconTint = accent,
        headerExtra = copyBtn,
    )
    val dialog = modal.dialog
    val card = modal.card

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

private fun isErrorLogLine(line: String): Boolean {
    val lower = line.lowercase()
    return "failed" in lower || "error" in lower
}

private fun MainActivity.logLineColor(line: String): Int {
    val lower = line.lowercase()
    return when {
        isErrorLogLine(line) -> color(R.color.mydns_error)
        "cooldown" in lower ||
            "unresolved" in lower ||
            "keepalive" in lower ||
            "saturated" in lower ||
            "dropping" in lower ||
            "timeout" in lower ||
            "warning" in lower -> color(R.color.mydns_warn)
        "negotiated tls:" in lower || "listening" in lower || "dns restored" in lower ->
            color(R.color.mydns_accent)
        else -> color(R.color.mydns_text)
    }
}

internal fun MainActivity.latestErrorSignature(raw: String, lastErr: String): String {
    val errLines = raw.lineSequence()
        .filter(::isErrorLogLine)
        .toList()
        .takeLast(5)
        .joinToString("\n")
    return "$lastErr|$errLines"
}

internal fun MainActivity.renderLogsIntoModal(scrollToBottom: Boolean = false) {
    val raw = MyDnsService.nativeLogs()
    val lastErr = MyDnsService.lastStartupFailure ?: MyDnsService.nativeLastError()
    val sig = latestErrorSignature(raw, lastErr)
    val hasError = raw.lineSequence().any(::isErrorLogLine) || lastErr.isNotEmpty()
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

    val builder = SpannableStringBuilder()
    lines.forEachIndexed { idx, line ->
        val start = builder.length
        builder.append(line)
        val end = builder.length
        builder.setSpan(
            ForegroundColorSpan(logLineColor(line)),
            start,
            end,
            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
        )
        if (idx + 1 < lines.size) builder.append('\n')
    }
    logText.text = builder
    activeLogScroll?.post { activeLogScroll?.fullScroll(View.FOCUS_DOWN) }
}
