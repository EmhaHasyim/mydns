package com.mydns

import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

internal fun MainActivity.showRemoveUpstreamDialog(index: Int) {
    if (index !in items.indices || items.size <= 1) return
    val item = items[index]
    val bg = color(R.color.mydns_bg)
    val border = color(R.color.mydns_panel_border)
    val errorCol = color(R.color.mydns_error)
    val muted = color(R.color.mydns_muted)
    val textCol = color(R.color.mydns_text)

    val modal = createModalDialog(
        title = "Remove DNS Server?",
        maxDp = 400,
        showCloseButton = false,
    )
    val dialog = modal.dialog
    val card = modal.card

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
        background = rippleBox(android.graphics.Color.TRANSPARENT, border, 1, 12)
        isAllCaps = false
        minHeight = dp(48)
        setPadding(dp(18), 0, dp(18), 0)
        setOnClickListener { dialog.dismiss() }
    }
    val confirmBtn = Button(this).apply {
        text = "Remove"
        setTextAppearance(R.style.TextAppearance_MyDns_ButtonPrimary)
        setTextColor(bg)
        background = rippleBox(errorCol, null, 0, 12, android.graphics.Color.argb(64, 11, 15, 14))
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
    card.addView(msg)
    card.addView(btnRow)
    dialog.setContentView(card)
    dialog.window?.setLayout(modalWidthPx(400), ViewGroup.LayoutParams.WRAP_CONTENT)
    dialog.show()
}
