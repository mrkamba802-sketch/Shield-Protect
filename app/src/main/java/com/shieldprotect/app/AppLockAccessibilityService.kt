package com.shieldprotect.app

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.provider.Settings
import java.security.MessageDigest
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlin.concurrent.thread

internal object AppLaunchLockPrefs {
    const val PREFS_NAME = "shield_local_data"
    const val KEY_SELECTED_PACKAGES = "app_launch_lock_packages"
    const val KEY_UNLOCKED_PACKAGE = "app_launch_lock_unlocked_package"
    const val KEY_CONFIGURED = "app_launch_lock_configured"
}

internal object AppLaunchLockPin {
    private const val ITERATIONS = 210_000
    private val salt = byteArrayOf(
        0xD4.toByte(), 0xE9.toByte(), 0xB8.toByte(), 0x4A.toByte(),
        0x2C.toByte(), 0x7F.toByte(), 0x3E.toByte(), 0x91.toByte(),
        0xA6.toByte(), 0xD5.toByte(), 0xC8.toByte(), 0x02.toByte(),
        0xF1.toByte(), 0x4B.toByte(), 0x60.toByte(), 0x73.toByte()
    )
    private val expected = hexBytes("f73b50adaf66ea70254114d2cd3e72b73d2ec1c59d6c39c667ebff420905baf8")

    fun verify(candidate: CharArray): Boolean {
        if (candidate.size != 6) {
            candidate.fill('\u0000')
            return false
        }
        val spec = PBEKeySpec(candidate, salt, ITERATIONS, 256)
        return try {
            val actual = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec).encoded
            MessageDigest.isEqual(expected, actual)
        } catch (_: Exception) {
            false
        } finally {
            spec.clearPassword()
            candidate.fill('\u0000')
        }
    }

    private fun hexBytes(value: String): ByteArray =
        ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
}

class AppLockAccessibilityService : AccessibilityService() {
    private var overlayView: FrameLayout? = null
    private var targetPackage: String? = null
    private var verifying = false

    private val prefs by lazy {
        getSharedPreferences(AppLaunchLockPrefs.PREFS_NAME, Context.MODE_PRIVATE)
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        val config = serviceInfo
        config.eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
        config.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
        config.notificationTimeout = 80
        config.packageNames = null
        serviceInfo = config

        // Never keep a previous session unlocked after the service reconnects.
        prefs.edit().remove(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE).apply()
        targetPackage = null
        removeLockOverlay()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val activePackage = event?.packageName?.toString() ?: return
        if (activePackage == packageName || isInputMethod(activePackage) ||
            activePackage == "com.android.systemui"
        ) return

        val selected = prefs.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()

        if (activePackage !in selected) {
            targetPackage = null
            prefs.edit().remove(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE).apply()
            removeLockOverlay()
            return
        }

        val unlocked = prefs.getString(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE, null)
        if (unlocked == activePackage) {
            targetPackage = activePackage
            return
        }

        if (targetPackage != activePackage || overlayView == null) {
            showLockOverlay(activePackage)
        }
    }

    override fun onInterrupt() {
        removeLockOverlay()
    }

    override fun onDestroy() {
        removeLockOverlay()
        super.onDestroy()
    }

    private fun isInputMethod(activePackage: String): Boolean {
        val imePackage = Settings.Secure.getString(
            contentResolver,
            Settings.Secure.DEFAULT_INPUT_METHOD
        )?.substringBefore("/")
        return !imePackage.isNullOrBlank() && activePackage == imePackage
    }

    private fun showLockOverlay(packageToUnlock: String) {
        if (overlayView != null && targetPackage == packageToUnlock) return
        removeLockOverlay()
        targetPackage = packageToUnlock
        verifying = false

        val appLabel = try {
            val appInfo = packageManager.getApplicationInfo(packageToUnlock, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        } catch (_: Exception) {
            "Выбранное приложение"
        }

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.argb(246, 9, 13, 21))
            isFocusableInTouchMode = true
        }
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(24), dp(26), dp(24), dp(24))
            background = rounded(Color.rgb(20, 29, 43), Color.rgb(57, 135, 119), 24)
            elevation = dp(12).toFloat()
        }

        val brand = TextView(this).apply {
            text = "SHIELD PROTECT"
            textSize = 10f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.rgb(118, 231, 201))
            gravity = Gravity.CENTER
        }
        panel.addView(brand)
        panel.addView(space(12))

        val title = TextView(this).apply {
            text = "Приложение заблокировано"
            textSize = 20f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.rgb(241, 245, 249))
            gravity = Gravity.CENTER
        }
        panel.addView(title)
        panel.addView(space(7))

        val detail = TextView(this).apply {
            text = "Введи PIN, чтобы открыть $appLabel"
            textSize = 13f
            setTextColor(Color.rgb(153, 166, 184))
            gravity = Gravity.CENTER
        }
        panel.addView(detail)
        panel.addView(space(18))

        val pinInput = EditText(this).apply {
            hint = "PIN-код"
            textSize = 18f
            gravity = Gravity.CENTER
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            filters = arrayOf(InputFilter.LengthFilter(6))
            imeOptions = EditorInfo.IME_ACTION_DONE
            maxLines = 1
            setSingleLine(true)
            setTextColor(Color.rgb(241, 245, 249))
            setHintTextColor(Color.rgb(120, 134, 153))
            setPadding(dp(12), dp(13), dp(12), dp(13))
            background = rounded(Color.rgb(12, 19, 30), Color.rgb(57, 74, 94), 13)
        }
        panel.addView(pinInput, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(52)
        ))
        panel.addView(space(6))

        val errorText = TextView(this).apply {
            text = ""
            textSize = 11f
            setTextColor(Color.rgb(255, 158, 142))
            gravity = Gravity.CENTER
        }
        panel.addView(errorText)
        panel.addView(space(10))

        val unlockButton = Button(this).apply {
            text = "Разблокировать"
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.rgb(9, 25, 28))
            background = rounded(Color.rgb(118, 231, 201), Color.rgb(118, 231, 201), 14)
        }
        panel.addView(unlockButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(49)
        ))

        unlockButton.setOnClickListener {
            if (verifying) return@setOnClickListener
            val candidate = pinInput.text.toString().toCharArray()
            pinInput.text?.clear()
            errorText.text = ""
            verifying = true
            unlockButton.isEnabled = false
            unlockButton.text = "Проверка…"

            thread(name = "shield-app-pin-check") {
                val accepted = AppLaunchLockPin.verify(candidate)
                root.post {
                    verifying = false
                    if (overlayView == null || targetPackage != packageToUnlock) return@post
                    unlockButton.isEnabled = true
                    unlockButton.text = "Разблокировать"
                    if (accepted) {
                        prefs.edit()
                            .putString(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE, packageToUnlock)
                            .apply()
                        targetPackage = packageToUnlock
                        removeLockOverlay()
                    } else {
                        errorText.text = "Неверный PIN"
                        pinInput.requestFocus()
                    }
                }
            }
        }

        root.addView(panel, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.CENTER
        ).apply {
            leftMargin = dp(22)
            rightMargin = dp(22)
        })

        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_FULLSCREEN,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.CENTER
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
        }

        try {
            (getSystemService(WINDOW_SERVICE) as WindowManager).addView(root, params)
            overlayView = root
            pinInput.requestFocus()
            root.post {
                val inputManager = getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager
                inputManager.showSoftInput(pinInput, InputMethodManager.SHOW_IMPLICIT)
            }
        } catch (_: Exception) {
            overlayView = null
            targetPackage = null
        }
    }

    private fun removeLockOverlay() {
        val current = overlayView ?: return
        overlayView = null
        try {
            (getSystemService(WINDOW_SERVICE) as WindowManager).removeView(current)
        } catch (_: Exception) {
            // The system may already have removed the accessibility window.
        }
    }

    private fun rounded(fill: Int, stroke: Int, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radiusDp).toFloat()
            setStroke(dp(1), stroke)
        }

    private fun space(heightDp: Int) = android.view.View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, dp(heightDp))
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()
}
