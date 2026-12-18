package com.shieldprotect.app

import android.accessibilityservice.AccessibilityService
import android.view.accessibility.AccessibilityEvent
import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.provider.Settings
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlin.concurrent.thread

internal object AppLaunchLockPrefs {
    const val PREFS_NAME = "shield_local_data"
    const val KEY_SELECTED_PACKAGES = "app_launch_lock_packages"
    const val KEY_UNLOCKED_PACKAGE = "app_launch_lock_unlocked_package"
    const val KEY_CONFIGURED = "app_launch_lock_configured"
    const val KEY_SELF_UNINSTALL_AUTHORIZED_UNTIL = "self_uninstall_authorized_until"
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
    private var activeUninstallTarget: String? = null
    private var uninstallAuthorizedTarget: String? = null
    private var uninstallConfirmationVisible = false
    private var verifying = false

    private val prefs by lazy {
        getSharedPreferences(AppLaunchLockPrefs.PREFS_NAME, Context.MODE_PRIVATE)
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        val config = serviceInfo
        config.eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or
            AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED or
            AccessibilityEvent.TYPE_VIEW_CLICKED or
            AccessibilityEvent.TYPE_VIEW_LONG_CLICKED
        config.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC
        // Do not batch click events: a short batching window can let a fast
        // uninstall confirmation tap pass before the protection overlay appears.
        config.notificationTimeout = 0
        config.flags = config.flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        config.packageNames = null
        serviceInfo = config

        // Never keep a previous session unlocked after the service reconnects.
        prefs.edit().remove(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE).apply()
        targetPackage = null
        activeUninstallTarget = null
        uninstallAuthorizedTarget = null
        uninstallConfirmationVisible = false
        removeLockOverlay()
        inspectCurrentUninstallScreen()
    }

    private fun inspectCurrentUninstallScreen() {
        val root = rootInActiveWindow ?: return
        val activePackage = root.packageName?.toString() ?: return
        if (!isUninstallHost(activePackage)) return

        val visibleText = StringBuilder()
        appendNodeText(root, visibleText)
        val protectedTarget = findProtectedUninstallTarget(visibleText.toString())
            ?: return

        val (targetName, targetLabel) = protectedTarget
        activeUninstallTarget = targetName
        uninstallAuthorizedTarget = null
        uninstallConfirmationVisible = isUninstallConfirmationVisible()
        targetPackage = activePackage
        showLockOverlay(activePackage, targetLabel, targetName)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val activePackage = event?.packageName?.toString() ?: return
        val uninstallHost = isUninstallHost(activePackage)
        // The permission controller can host Android's package-removal dialog.
        // Do not discard it as a transient system window before checking uninstall.
        if (isTransientPackage(activePackage) && !uninstallHost) return
        // Keep inspecting installer/settings events while the PIN overlay is up.
        // Some OEMs emit the confirmation click and window update in quick succession.
        if (overlayView != null && !uninstallHost) return

        val uninstallEventText = collectAccessibilityEventText(event)
        val isWindowTransition = event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED

        if (uninstallHost) {
            val confirmationVisible = isUninstallConfirmationVisible()

            // A confirmation dialog that disappears while Settings remains open
            // means the user backed out or cancelled. Revoke the one-shot approval
            // immediately, so opening the delete dialog again requires PIN again.
            if (uninstallConfirmationVisible && !confirmationVisible) {
                uninstallAuthorizedTarget = null
                uninstallConfirmationVisible = false
            }
            if (confirmationVisible) uninstallConfirmationVisible = true

            val protectedTarget = findProtectedUninstallTarget(uninstallEventText, event.eventType)
            if (protectedTarget != null) {
                val (targetName, targetLabel) = protectedTarget
                if (activeUninstallTarget != targetName) {
                    activeUninstallTarget = targetName
                    uninstallAuthorizedTarget = null
                    uninstallConfirmationVisible = confirmationVisible
                }
                targetPackage = activePackage
                if (targetName == packageName) {
                    val authorizedUntil = prefs.getLong(
                        AppLaunchLockPrefs.KEY_SELF_UNINSTALL_AUTHORIZED_UNTIL, 0L
                    )
                    if (authorizedUntil >= System.currentTimeMillis() && authorizedUntil > 0L) {
                        prefs.edit()
                            .remove(AppLaunchLockPrefs.KEY_SELF_UNINSTALL_AUTHORIZED_UNTIL)
                            .apply()
                        uninstallAuthorizedTarget = targetName
                    } else if (authorizedUntil > 0L) {
                        prefs.edit()
                            .remove(AppLaunchLockPrefs.KEY_SELF_UNINSTALL_AUTHORIZED_UNTIL)
                            .apply()
                    }
                }
                if (uninstallAuthorizedTarget == targetName) return
                showLockOverlay(activePackage, targetLabel, targetName)
                return
            }

            // The installer can hide the app label on its confirmation page.
            // Keep the authorization only while that confirmation is actually open.
            val trackedTarget = activeUninstallTarget
            if (trackedTarget != null && confirmationVisible) {
                if (uninstallAuthorizedTarget == trackedTarget) return
                val label = applicationLabel(trackedTarget) ?: "выбранное приложение"
                targetPackage = activePackage
                showLockOverlay(activePackage, label, trackedTarget)
                return
            }

            // The confirmation is gone and the target app's details page is no
            // longer visible: the user left the removal flow, so forget its state.
            if (trackedTarget != null) {
                activeUninstallTarget = null
                uninstallAuthorizedTarget = null
                uninstallConfirmationVisible = false
                if (targetPackage == activePackage) targetPackage = null
            }
        } else if (isWindowTransition && activeUninstallTarget != null) {
            // Leaving Settings/package-installer ends the current removal attempt.
            activeUninstallTarget = null
            uninstallAuthorizedTarget = null
            uninstallConfirmationVisible = false
            if (targetPackage != null && isUninstallHost(targetPackage!!)) {
                targetPackage = null
            }
        }

        // App launch authorization is changed only by real foreground-window
        // transitions, never by button clicks or content changes inside the app.
        if (!isWindowTransition) return

        val selected = prefs.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()
        if (activePackage !in selected) {
            val unlockedPackage = prefs.getString(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE, null)
            if (unlockedPackage != null && unlockedPackage != activePackage) {
                prefs.edit().remove(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE).apply()
            }
            return
        }

        val unlocked = prefs.getString(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE, null)
        if (unlocked == activePackage) {
            targetPackage = activePackage
            return
        }

        targetPackage = activePackage
        showLockOverlay(activePackage)
    }

    private fun applicationLabel(protectedPackage: String): String? = try {
        val info = packageManager.getApplicationInfo(protectedPackage, 0)
        packageManager.getApplicationLabel(info).toString()
    } catch (_: Exception) {
        null
    }

    private fun isUninstallConfirmationVisible(): Boolean {
        val root = rootInActiveWindow ?: return false
        val visibleText = StringBuilder()
        appendNodeText(root, visibleText)
        val screenText = visibleText.toString().lowercase(Locale.ROOT)
        if (screenText.isBlank()) return false

        val uninstallAction = listOf(
            "удалить", "удаление", "uninstall", "remove app", "delete app"
        ).any { screenText.contains(it) }
        val cancelAction = listOf(
            "отмена", "cancel", "не удалять", "keep app"
        ).any { screenText.contains(it) }
        val confirmationPhrase = listOf(
            "вы уверены", "вы действительно хотите", "вы хотите удалить",
            "удалить это приложение", "do you want to uninstall",
            "are you sure", "uninstall this app", "remove this app"
        ).any { screenText.contains(it) }

        // Most Android/Huawei confirmation sheets expose both Cancel and Delete.
        // The phrase check also covers full-screen installer confirmation pages.
        return uninstallAction && (confirmationPhrase || cancelAction)
    }

    private fun isTransientPackage(activePackage: String): Boolean {
        if (isInputMethod(activePackage)) return true
        return activePackage in setOf(
            "com.android.systemui",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.android.providers.settings",
            "com.android.shell"
        )
    }

    private fun isUninstallHost(activePackage: String): Boolean =
        activePackage in setOf(
            "com.android.settings",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "com.android.permissioncontroller",
            "com.google.android.permissioncontroller",
            "com.huawei.packageinstaller",
            "com.huawei.systemmanager",
            "com.android.vending",
            "com.huawei.appmarket",
            "com.samsung.android.packageinstaller",
            "com.miui.packageinstaller",
            "com.miui.securitycenter",
            "com.coloros.safecenter",
            "com.oplus.safecenter",
            "com.vivo.permissionmanager",
            "com.iqoo.secure",
            "com.asus.mobilemanager"
        )

    private fun collectAccessibilityEventText(event: AccessibilityEvent): String {
        val output = StringBuilder()
        event.text.forEach { output.append(' ').append(it) }
        event.contentDescription?.toString()?.let { output.append(' ').append(it) }

        // A click event can arrive before the active-window tree has refreshed.
        // Include the clicked node and its parent so the button label is not lost.
        try {
            val source = event.source
            if (source != null) {
                source.viewIdResourceName?.let { output.append(' ').append(it) }
                appendNodeText(source, output)
                val parent = source.parent
                if (parent != null) appendNodeText(parent, output)
            }
        } catch (_: Exception) {
            // The source node may disappear while Android changes windows.
        }
        return output.toString()
    }

    private fun findProtectedUninstallTarget(
        eventText: String = "",
        eventType: Int = -1
    ): Pair<String, String>? {
        val visibleText = StringBuilder(eventText)
        rootInActiveWindow?.let { appendNodeText(it, visibleText) }
        val screenText = visibleText.toString().lowercase(Locale.ROOT)
        if (screenText.isBlank()) return null

        val uninstallActionVisible = listOf(
            "uninstall",
            "удалить",
            "удаление",
            "деинстал",
            "remove app",
            "delete app",
            "uninstall_button",
            "app_uninstall",
            "button_uninstall",
            "delete_button"
        ).any { screenText.contains(it) }

        // Ask for Shield Protect's PIN as soon as the protected app's own
        // application-details page is opened, not only after Uninstall is tapped.
        // This moves the PIN gate in front of the fast second click.
        val appDetailsHeaderVisible = listOf(
            "информация о приложении",
            "сведения о приложении",
            "о приложении",
            "app info",
            "app details",
            "application info"
        ).any { screenText.contains(it) }
        val appDetailsMarkers = listOf(
            "принудительно остановить",
            "force stop",
            "хранилище",
            "storage",
            "разрешения",
            "permissions",
            "уведомления",
            "notifications",
            "очистить данные",
            "clear data",
            "использование данных",
            "data usage"
        )
        val appDetailsContext = appDetailsHeaderVisible ||
            appDetailsMarkers.count { screenText.contains(it) } >= 2

        val protectedPackages = prefs.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toMutableSet() ?: mutableSetOf()
        // Shield Protect itself is always included in the protected removal list.
        protectedPackages.add(packageName)

        val eventTextLower = eventText.lowercase(Locale.ROOT)
        val candidates = protectedPackages.mapNotNull { protectedPackage ->
            val label = applicationLabel(protectedPackage)
            if (label.isNullOrBlank()) null else protectedPackage to label
        }.sortedByDescending { it.second.length }

        return candidates.firstOrNull { (_, label) ->
            val normalizedLabel = label.lowercase(Locale.ROOT)
            val labelVisibleOnScreen = screenText.contains(normalizedLabel)
            val clickedProtectedAppRow = eventType == AccessibilityEvent.TYPE_VIEW_CLICKED &&
                eventTextLower.contains(normalizedLabel)

            clickedProtectedAppRow ||
                (labelVisibleOnScreen && (uninstallActionVisible || appDetailsContext))
        }
    }

    private fun appendNodeText(
        node: android.view.accessibility.AccessibilityNodeInfo,
        output: StringBuilder,
        depth: Int = 0
    ) {
        if (depth > 28 || output.length > 12_000) return
        node.text?.toString()?.let { output.append(' ').append(it) }
        node.contentDescription?.toString()?.let { output.append(' ').append(it) }
        node.viewIdResourceName?.let { output.append(' ').append(it) }
        for (index in 0 until node.childCount) {
            val child = try { node.getChild(index) } catch (_: Exception) { null }
            if (child != null) appendNodeText(child, output, depth + 1)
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

    private fun showLockOverlay(
        packageToUnlock: String,
        protectedAppLabel: String? = null,
        uninstallTarget: String? = null
    ) {
        if (overlayView != null && targetPackage == packageToUnlock &&
            activeUninstallTarget == uninstallTarget
        ) return
        removeLockOverlay()
        targetPackage = packageToUnlock
        verifying = false

        val appLabel = protectedAppLabel ?: try {
            val appInfo = packageManager.getApplicationInfo(packageToUnlock, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        } catch (_: Exception) {
            "Выбранное приложение"
        }

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.argb(246, 9, 13, 21))
            isClickable = true
            isFocusable = true
            isFocusableInTouchMode = true
            setOnClickListener { /* Consume taps outside the PIN panel. */ }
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
            text = if (uninstallTarget == null) "Приложение заблокировано" else "Удаление защищено"
            textSize = 20f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.rgb(241, 245, 249))
            gravity = Gravity.CENTER
        }
        panel.addView(title)
        panel.addView(space(7))

        val detail = TextView(this).apply {
            text = if (uninstallTarget == null) {
                "Введи PIN, чтобы открыть $appLabel"
            } else {
                "Введи PIN Shield Protect, чтобы продолжить удаление $appLabel"
            }
            textSize = 13f
            setTextColor(Color.rgb(153, 166, 184))
            gravity = Gravity.CENTER
        }
        panel.addView(detail)
        panel.addView(space(18))

        val pinValue = StringBuilder()
        val pinDisplay = TextView(this).apply {
            text = "○  ○  ○  ○  ○  ○"
            textSize = 22f
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setTextColor(Color.rgb(118, 231, 201))
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = rounded(Color.rgb(12, 19, 30), Color.rgb(57, 74, 94), 13)
        }
        panel.addView(pinDisplay, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(52)
        ))
        panel.addView(space(7))

        val errorText = TextView(this).apply {
            text = ""
            textSize = 11f
            minHeight = dp(18)
            setTextColor(Color.rgb(255, 158, 142))
            gravity = Gravity.CENTER
        }
        panel.addView(errorText)
        panel.addView(space(6))

        val unlockButton = Button(this).apply {
            text = "Разблокировать"
            isAllCaps = false
            isEnabled = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.rgb(9, 25, 28))
            background = rounded(Color.rgb(118, 231, 201), Color.rgb(118, 231, 201), 14)
        }

        fun renderPin() {
            pinDisplay.text = buildString {
                for (index in 0 until 6) {
                    append(if (index < pinValue.length) "●" else "○")
                    if (index < 5) append("  ")
                }
            }
            unlockButton.isEnabled = pinValue.length == 6 && !verifying
        }

        fun submitPin() {
            if (verifying || pinValue.length != 6) return
            val candidate = pinValue.toString().toCharArray()
            pinValue.setLength(0)
            renderPin()
            errorText.text = ""
            verifying = true
            unlockButton.isEnabled = false
            unlockButton.text = "Проверка…"

            thread(name = "shield-app-pin-check") {
                val accepted = AppLaunchLockPin.verify(candidate)
                root.post {
                    verifying = false
                    if (overlayView == null || targetPackage != packageToUnlock ||
                        activeUninstallTarget != uninstallTarget
                    ) return@post
                    unlockButton.text = "Разблокировать"
                    if (accepted) {
                        if (uninstallTarget == null) {
                            prefs.edit()
                                .putString(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE, packageToUnlock)
                                .apply()
                        } else {
                            // The PIN authorizes this visible uninstall flow only.
                            uninstallAuthorizedTarget = uninstallTarget
                            activeUninstallTarget = uninstallTarget
                        }
                        targetPackage = packageToUnlock
                        removeLockOverlay()
                    } else {
                        errorText.text = "Неверный PIN. Попробуй ещё раз."
                        renderPin()
                    }
                }
            }
        }

        fun makeKey(label: String, action: () -> Unit): Button =
            Button(this).apply {
                text = label
                isAllCaps = false
                textSize = if (label == "Очистить") 10f else 19f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.rgb(241, 245, 249))
                background = rounded(Color.rgb(29, 42, 58), Color.rgb(57, 74, 94), 12)
                setPadding(dp(3), dp(2), dp(3), dp(2))
                minimumHeight = dp(40)
                setOnClickListener { action() }
            }

        fun addKeyRow(labels: List<String>) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER
            }
            labels.forEachIndexed { index, label ->
                val key = makeKey(label) {
                    when (label) {
                        "⌫" -> if (pinValue.isNotEmpty()) pinValue.deleteCharAt(pinValue.length - 1)
                        "Очистить" -> pinValue.setLength(0)
                        else -> if (pinValue.length < 6 && label.length == 1 && label[0].isDigit()) {
                            pinValue.append(label)
                        }
                    }
                    errorText.text = ""
                    renderPin()
                }
                row.addView(key, LinearLayout.LayoutParams(0, dp(44), 1f).apply {
                    if (index > 0) leftMargin = dp(5)
                    if (index < labels.lastIndex) rightMargin = dp(5)
                })
            }
            panel.addView(row)
            panel.addView(space(5))
        }

        addKeyRow(listOf("1", "2", "3"))
        addKeyRow(listOf("4", "5", "6"))
        addKeyRow(listOf("7", "8", "9"))
        addKeyRow(listOf("⌫", "0", "Очистить"))

        panel.addView(unlockButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(47)
        ).apply { topMargin = dp(3) })

        val cancelButton = Button(this).apply {
            text = "Отмена"
            isAllCaps = false
            textSize = 12f
            setTextColor(Color.rgb(153, 166, 184))
            background = rounded(Color.rgb(20, 29, 43), Color.rgb(57, 74, 94), 12)
        }
        panel.addView(cancelButton, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(38)
        ).apply { topMargin = dp(6) })

        unlockButton.setOnClickListener { submitPin() }
        cancelButton.setOnClickListener {
            // For uninstall attempts, leave Settings entirely before removing
            // the overlay. Going back only one step would expose the Delete button.
            performGlobalAction(GLOBAL_ACTION_HOME)
            targetPackage = null
            activeUninstallTarget = null
            uninstallAuthorizedTarget = null
            uninstallConfirmationVisible = false
            prefs.edit().remove(AppLaunchLockPrefs.KEY_UNLOCKED_PACKAGE).apply()
            removeLockOverlay()
        }

        // A built-in keypad avoids the soft keyboard entirely, so this
        // centered card stays at a fixed position while the user enters the PIN.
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
            softInputMode = WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN or
                WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING
        }

        try {
            (getSystemService(WINDOW_SERVICE) as WindowManager).addView(root, params)
            overlayView = root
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
