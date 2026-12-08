package com.mydns

import android.graphics.Color
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

internal fun MainActivity.showAddUpstreamDialog() {
    val bg = color(R.color.mydns_bg)
    val inputBg = color(R.color.mydns_input_bg)
    val border = color(R.color.mydns_panel_border)
    val accent = color(R.color.mydns_accent)
    val errorCol = color(R.color.mydns_error)
    val muted = color(R.color.mydns_muted)
    val textCol = color(R.color.mydns_text)

    val modal = createModalDialog(
        title = "Add Upstream",
        iconRes = R.drawable.ic_plus,
        iconTint = accent,
        adjustResize = true,
    )
    val dialog = modal.dialog
    val card = modal.card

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

    fun evaluateInput(raw: String): MainActivity.UpstreamItem? {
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
        val candidate = MainActivity.UpstreamItem(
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
        setTextColor(textCol)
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
            Toast.makeText(this@showAddUpstreamDialog, "Added ${candidate.host}:${candidate.port}", Toast.LENGTH_SHORT).show()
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

    card.addView(chipsScroll)
    card.addView(input)
    card.addView(previewRow)
    card.addView(btnRow)

    dialog.setContentView(card)
    dialog.window?.setLayout(modalWidthPx(), ViewGroup.LayoutParams.WRAP_CONTENT)
    dialog.setOnShowListener { input.requestFocus() }
    dialog.show()
}
