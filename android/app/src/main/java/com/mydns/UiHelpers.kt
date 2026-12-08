package com.mydns

import android.app.Activity
import android.app.Dialog
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.view.Gravity
import android.view.View
import android.view.Window
import android.view.WindowInsetsController
import android.view.WindowManager
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView

// View/drawable helpers shared by MainActivity and its dialogs.
// All take the host Activity explicitly (resources/theme/window) — pure
// functions of the Activity, no Activity state.

internal fun modalFillColor(): Int = Color.argb(255, 21, 29, 26)
internal fun modalBorderColor(): Int = Color.argb(255, 44, 64, 56)
internal fun subtleSurfaceColor(): Int = Color.argb(255, 24, 33, 30)
internal fun selectedRowBgColor(): Int = Color.argb(255, 22, 42, 35)

internal data class ModalScaffold(
    val dialog: Dialog,
    val card: LinearLayout,
)

internal fun Activity.createModalDialog(
    title: String,
    iconRes: Int? = null,
    iconTint: Int = 0,
    maxDp: Int = 440,
    adjustResize: Boolean = false,
    showCloseButton: Boolean = true,
    headerExtra: View? = null,
): ModalScaffold {
    val muted = color(R.color.mydns_muted)
    val dialog = Dialog(this)
    dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
    dialog.window?.apply {
        setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        setDimAmount(0.76f)
        if (adjustResize) {
            setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        }
    }

    val card = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        clipChildren = false
        clipToPadding = false
        elevation = dp(16).toFloat()
        background = roundedBox(modalFillColor(), modalBorderColor(), 1, 18)
        setPadding(dp(20), dp(16), dp(20), dp(20))
    }

    val header = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(if (iconRes != null) 12 else 8) }
    }
    if (iconRes != null) {
        header.addView(ImageView(this).apply {
            setImageDrawable(tintedIcon(iconRes, iconTint))
            layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(8) }
        })
    }
    header.addView(TextView(this).apply {
        text = title
        setTextAppearance(R.style.TextAppearance_MyDns_Section)
        textSize = 17f
        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
    })
    if (headerExtra != null) {
        header.addView(headerExtra)
    }
    if (showCloseButton) {
        header.addView(ImageButton(this).apply {
            setImageDrawable(tintedIcon(R.drawable.ic_close, muted))
            background = rippleBox(Color.TRANSPARENT, null, 0, 999)
            scaleType = ImageView.ScaleType.CENTER_INSIDE
            setPadding(dp(20), dp(14), dp(8), dp(14))
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(48))
            contentDescription = "Close"
            setOnClickListener { dialog.dismiss() }
        })
    }
    card.addView(header)
    return ModalScaffold(dialog, card)
}

internal fun Activity.color(resId: Int): Int = resources.getColor(resId, theme)

internal fun Activity.dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

internal fun Activity.tintedIcon(resId: Int, tint: Int): Drawable {
    return resources.getDrawable(resId, theme).mutate().apply {
        setTint(tint)
    }
}

internal fun Activity.roundedBox(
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

internal fun Activity.alphaBox(baseColor: Int, bgAlpha: Int, borderAlpha: Int, radiusDp: Int): GradientDrawable {
    val r = Color.red(baseColor)
    val g = Color.green(baseColor)
    val b = Color.blue(baseColor)
    return GradientDrawable().apply {
        setColor(Color.argb(bgAlpha, r, g, b))
        setStroke(dp(1), Color.argb(borderAlpha, r, g, b))
        cornerRadius = dp(radiusDp).toFloat()
    }
}

internal fun Activity.rippleBox(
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

internal fun Activity.modalWidthPx(maxDp: Int = 440): Int =
    minOf((resources.displayMetrics.widthPixels * 0.92).toInt(), dp(maxDp))

internal fun Activity.applyDarkSystemBars(bg: Int) {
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

internal fun Activity.statChip(iconRes: Int, iconTint: Int): Triple<LinearLayout, TextView, ImageView> {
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

internal fun Activity.rowIconBtn(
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
