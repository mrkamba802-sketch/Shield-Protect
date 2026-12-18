package com.shieldprotect.app

import android.app.Activity
import android.Manifest
import android.app.AlertDialog
import android.content.ClipData
import android.content.ContentValues
import android.app.PendingIntent
import android.app.KeyguardManager
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.provider.Settings
import android.os.Build
import android.os.Environment
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import kotlin.concurrent.thread

class MainActivity : Activity() {

    private lateinit var preferences: SharedPreferences
    private lateinit var contentHost: FrameLayout
    private lateinit var navButtons: Map<String, Button>
    private var currentTab = TAB_HOME
    private var isBusy = false
    private var pendingSelectedFile: File? = null
    private var pendingSelectedFileName: String = "selected-file"
    private var pendingMonitoringStart = false
    private var pendingExportFile: File? = null
    private var pendingSafePhoto: File? = null
    private var pendingVaultExportFile: File? = null
    private var pendingVaultExportName: String = "private-file"
    private var externalPickerActive = false
    private var appLockEnabled = false
    private var appLocked = false
    private var authenticationInProgress = false
    private val secureVault by lazy { SecureVault(noBackupFilesDir) }

    private var appFindings: List<AppFinding> = emptyList()
    private var checkedAppCount = 0
    private var lastFileReport: FileReport? = null

    private val sensitivePermissions = linkedMapOf(
        "android.permission.READ_SMS" to "Чтение SMS",
        "android.permission.RECEIVE_SMS" to "Получение SMS",
        "android.permission.SEND_SMS" to "Отправка SMS",
        "android.permission.READ_CALL_LOG" to "Чтение журнала звонков",
        "android.permission.WRITE_CALL_LOG" to "Изменение журнала звонков",
        "android.permission.READ_CONTACTS" to "Чтение контактов",
        "android.permission.WRITE_CONTACTS" to "Изменение контактов",
        "android.permission.RECORD_AUDIO" to "Микрофон",
        "android.permission.CAMERA" to "Камера",
        "android.permission.ACCESS_FINE_LOCATION" to "Точная геолокация",
        "android.permission.ACCESS_COARSE_LOCATION" to "Приблизительная геолокация",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "Геолокация в фоне",
        "android.permission.READ_PHONE_STATE" to "Состояние телефона",
        "android.permission.READ_EXTERNAL_STORAGE" to "Чтение общего хранилища",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "Управление файлами",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "Установка других APK",
        "android.permission.SYSTEM_ALERT_WINDOW" to "Окна поверх приложений"
    )

    private val trustedInstallers = setOf(
        "com.huawei.appmarket",
        "com.android.vending",
        "com.google.android.packageinstaller",
        "com.android.packageinstaller",
        "com.huawei.packageinstaller",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia"
    )

    /*
     * Intentionally empty: there is no verified, maintained malware hash feed
     * bundled with this offline build. Never claim a clean result from this set.
     * Hash matches become useful once verified indicators are added.
     */
    private val knownMaliciousSha256 = emptySet<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        preferences = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        SecureVault.cleanupTemporaryFiles(cacheDir)
        appLockEnabled = preferences.getBoolean(KEY_APP_LOCK_ENABLED, false)
        appLocked = appLockEnabled
        // Sensitive screens must not appear in screenshots or recents previews.
        window.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE
        )
        checkedAppCount = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED, 0)
        if (preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)) {
            ScanScheduler.enable(this)
        }
        window.statusBarColor = Color.rgb(5, 16, 31)
        window.navigationBarColor = Color.rgb(5, 16, 31)
        ensureNotificationChannels()
        buildAppShell()
        if (appLocked) {
            showAppLockScreen()
        } else {
            maybePromptNotificationPermission()
        }
    }

    override fun onResume() {
        super.onResume()
        if (this::contentHost.isInitialized) {
            if (preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)) {
                ScanScheduler.enable(this)
            }
            if (externalPickerActive) {
                externalPickerActive = false
            }
            if (appLocked) {
                showAppLockScreen()
            } else {
                showTab(currentTab)
            }
        }
    }

    override fun onPause() {
        if (this::preferences.isInitialized &&
            appLockEnabled &&
            !externalPickerActive &&
            !authenticationInProgress
        ) {
            appLocked = true
        }
        super.onPause()
    }

    override fun onStop() {
        if (this::preferences.isInitialized &&
            appLockEnabled &&
            !externalPickerActive &&
            !authenticationInProgress
        ) {
            appLocked = true
        }
        super.onStop()
    }

    override fun onDestroy() {
        pendingSelectedFile?.delete()
        pendingSafePhoto?.delete()
        pendingVaultExportFile?.delete()
        super.onDestroy()
    }

    private fun buildAppShell() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(UI_BACKGROUND)
        }
        contentHost = FrameLayout(this)
        root.addView(contentHost, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))

        val nav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(9), dp(8), dp(9), dp(8))
            background = GradientDrawable().apply {
                setColor(UI_NAV)
                cornerRadii = floatArrayOf(
                    dp(22).toFloat(), dp(22).toFloat(), dp(22).toFloat(), dp(22).toFloat(),
                    0f, 0f, 0f, 0f
                )
                setStroke(dp(1), UI_BORDER)
            }
        }

        val destinations = listOf(
            TAB_HOME to "◈\nОбзор",
            TAB_SCANNER to "⌕\nСканер",
            TAB_INTELLIGENCE to "✧\nAI",
            TAB_QUARANTINE to "▣\nФайлы",
            TAB_MORE to "•••\nЕщё"
        )
        val buttons = linkedMapOf<String, Button>()
        destinations.forEach { (tab, label) ->
            val button = Button(this).apply {
                text = label
                isAllCaps = false
                textSize = 10f
                typeface = Typeface.DEFAULT_BOLD
                minHeight = dp(54)
                minWidth = 0
                setPadding(dp(1), dp(2), dp(1), dp(2))
                setTextColor(UI_MUTED)
                background = rounded(Color.TRANSPARENT, Color.TRANSPARENT, 15)
                setOnClickListener { showTab(tab) }
            }
            buttons[tab] = button
            nav.addView(button, LinearLayout.LayoutParams(0, dp(58), 1f).apply {
                leftMargin = dp(2)
                rightMargin = dp(2)
            })
        }
        navButtons = buttons
        root.addView(nav)
        setContentView(root)
        showTab(if (intent.getBooleanExtra(EXTRA_OPEN_CONSOLE, false)) TAB_CONSOLE else TAB_HOME)
    }

    private fun showTab(tab: String) {
        if (appLocked) return
        currentTab = tab
        contentHost.removeAllViews()
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            clipToPadding = false
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
            setBackgroundColor(UI_BACKGROUND)
        }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(17), dp(18), dp(30))
        }
        scroll.addView(page)
        contentHost.addView(scroll)

        when (tab) {
            TAB_HOME -> buildHome(page)
            TAB_SCANNER -> buildScanner(page)
            TAB_INTELLIGENCE -> buildIntelligence(page)
            TAB_QUARANTINE -> buildQuarantine(page)
            TAB_CONSOLE -> buildPrivacyConsole(page)
            TAB_VAULT -> buildSecureVault(page)
            TAB_HISTORY -> buildHistory(page)
            TAB_DEVICE -> buildDeviceSecurity(page)
            TAB_MORE -> buildMore(page)
        }
        updateNavigation()
    }

    private fun navigationDestination(tab: String): String = when (tab) {
        TAB_HISTORY, TAB_DEVICE, TAB_CONSOLE, TAB_VAULT, TAB_MORE -> TAB_MORE
        else -> tab
    }

    private fun updateNavigation() {
        val selectedTab = navigationDestination(currentTab)
        navButtons.forEach { (tab, button) ->
            val selected = tab == selectedTab
            button.setTextColor(if (selected) UI_TEXT else UI_MUTED)
            button.background = rounded(
                if (selected) UI_NAV_SELECTED else Color.TRANSPARENT,
                if (selected) UI_ACCENT_STROKE else Color.TRANSPARENT,
                15
            )
            button.isEnabled = !isBusy && !appLocked
            button.alpha = if ((isBusy && !selected) || appLocked) 0.42f else 1f
        }
    }

    private fun buildHeader(page: LinearLayout, subtitle: String) {
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val logoFrame = FrameLayout(this).apply {
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 15)
        }
        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = "Shield Protect"
        }
        logoFrame.addView(logo, FrameLayout.LayoutParams(dp(42), dp(42), Gravity.CENTER))
        header.addView(logoFrame, LinearLayout.LayoutParams(dp(48), dp(48)))

        val titles = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, 0, 0)
        }
        titles.addView(text("SHIELD PROTECT", 14f, UI_TEXT, true))
        titles.addView(text(subtitle, 11f, UI_MUTED))
        header.addView(titles, LinearLayout.LayoutParams(0, -2, 1f))

        val version = TextView(this).apply {
            text = "v1.10"
            textSize = 10f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(UI_ACCENT)
            setPadding(dp(10), dp(7), dp(10), dp(7))
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 24)
        }
        header.addView(version)
        page.addView(header)
    }

    private fun buildHome(page: LinearLayout) {
        buildHeader(page, "Персональная безопасность")
        page.addView(space(22))
        page.addView(text("ТВОЁ УСТРОЙСТВО", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Всё под контролем.", 25f, UI_TEXT, true))
        page.addView(space(13))

        val autoEnabled = preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)
        val realtimeEnabled = preferences.getBoolean(KEY_MONITOR_ACTIVE, false)
        val protectionReady = autoEnabled || realtimeEnabled

        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(19), dp(19), dp(19), dp(18))
            background = GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFF174B76.toInt(), 0xFF103453.toInt(), 0xFF10263E.toInt())
            ).apply {
                cornerRadius = dp(24).toFloat()
                setStroke(dp(1), 0xFF2D6D9A.toInt())
            }
        }
        val heroTop = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val shield = TextView(this).apply {
            text = "✓"
            gravity = Gravity.CENTER
            textSize = 27f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = rounded(0xFF176B79.toInt(), 0xFF56CBD3.toInt(), 22)
        }
        heroTop.addView(shield, LinearLayout.LayoutParams(dp(52), dp(52)))
        val heroStatus = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, 0, 0)
        }
        heroStatus.addView(text(
            if (protectionReady) "ЗАЩИТА АКТИВНА" else "ЗАЩИТА ГОТОВА К НАСТРОЙКЕ",
            10f, 0xFF8FE5DB.toInt(), true
        ))
        heroStatus.addView(space(4))
        heroStatus.addView(text(
            when {
                autoEnabled && realtimeEnabled -> "Автосканирование и мониторинг включены"
                autoEnabled -> "Плановые проверки включены"
                realtimeEnabled -> "Мониторинг выбранной папки включён"
                else -> "Включи автоматические проверки"
            },
            13f, Color.WHITE, true
        ))
        heroTop.addView(heroStatus, LinearLayout.LayoutParams(0, -2, 1f))
        hero.addView(heroTop)
        hero.addView(space(16))
        hero.addView(text(
            "Локальная проверка приложений и файлов. Результаты остаются на устройстве.",
            12f, 0xFFD4E5F4.toInt()
        ))
        hero.addView(space(15))
        val heroActions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        heroActions.addView(
            actionButton("Начать проверку", true) { startInstalledScan() },
            LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(5) }
        )
        heroActions.addView(
            actionButton("Выбрать файл", false) {
                showTab(TAB_SCANNER)
                chooseFile()
            },
            LinearLayout.LayoutParams(0, -2, 1f).apply { leftMargin = dp(5) }
        )
        hero.addView(heroActions)
        page.addView(hero)

        page.addView(space(19))
        sectionHeading(page, "Сводка", "Последние данные")
        val stats = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val checked = statCard(
            "ПРИЛОЖЕНИЙ",
            if (checkedAppCount == 0) "—" else checkedAppCount.toString(),
            "Проверено"
        )
        val flaggedValue = if (appFindings.isNotEmpty()) appFindings.size
        else preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_FINDINGS, 0)
        val flagged = statCard(
            "ИНДИКАТОРОВ",
            if (checkedAppCount == 0) "—" else flaggedValue.toString(),
            "Не диагноз вируса"
        )
        stats.addView(checked.first, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(6) })
        stats.addView(flagged.first, LinearLayout.LayoutParams(0, -2, 1f).apply { leftMargin = dp(6) })
        page.addView(stats)

        page.addView(space(19))
        sectionHeading(page, "Быстрый доступ", "Основные инструменты")
        addQuickAction(page, "⌕", "Сканер", "Приложения и любые выбранные файлы") {
            showTab(TAB_SCANNER)
        }
        addQuickAction(page, "✧", "Shield Intelligence", "Причины обнаружения и состояние движка") {
            showTab(TAB_INTELLIGENCE)
        }
        addQuickAction(page, "▣", "Файлы и карантин", "Доступ к памяти, проверка APK и изоляция копий") {
            showTab(TAB_QUARANTINE)
        }
        addQuickAction(page, "◉", "Безопасная публикация фото", "Найти и удалить чувствительные EXIF-поля из копии JPEG") {
            chooseSafePhoto()
        }
        addQuickAction(page, "⌘", "Консоль защиты", "Предупреждения о приватности и локальный журнал") {
            showTab(TAB_CONSOLE)
        }

        page.addView(space(10))
        buildAutoScanPanel(page)
        page.addView(space(10))
        buildNotificationAccessPanel(page)
        page.addView(space(10))
        buildStorageAccessPanel(page)
        page.addView(space(12))
        val lastEntry = historyEntries().firstOrNull()
        page.addView(messageCard(
            "ПОСЛЕДНЕЕ СОБЫТИЕ",
            if (lastEntry == null) "Проверок пока нет. Запусти сканирование, чтобы заполнить журнал."
            else "${lastEntry.title}\n${lastEntry.outcome}\n${formatDate(lastEntry.time)}"
        ))
        page.addView(space(5))
        page.addView(text(
            "Shield Protect — дополнительный инструмент. Он не заменяет встроенную защиту Android/EMUI и не гарантирует обнаружение всех угроз.",
            10.5f, UI_MUTED
        ))
    }

    private fun buildScanner(page: LinearLayout) {
        buildHeader(page, "Проверка приложений и файлов")
        page.addView(space(21))
        page.addView(text("СКАНИРОВАНИЕ", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Найди то, что требует внимания.", 23f, UI_TEXT, true))
        page.addView(space(7))
        page.addView(text(
            "Проверка выполняется локально. Файлы не запускаются и не устанавливаются.",
            12f, UI_MUTED
        ))
        page.addView(space(16))

        actionPanel(
            page, "01", "Установленные приложения",
            "Проверка сочетаний специальных возможностей, прав администратора и установки APK.",
            "Запустить сканирование", true
        ) { startInstalledScan() }

        actionPanel(
            page, "02", "Выбранный файл",
            "Выбери APK, PDF, архив, изображение или другой файл. Проверим формат, размер и SHA-256.",
            "Выбрать файл", false
        ) { chooseFile() }

        actionPanel(
            page, "03", "Общая память телефона",
            if (hasAllFilesAccess()) "Доступ выдан. Можно найти доступные APK в пользовательских папках."
            else "Для автоматического поиска APK можно выдать специальный доступ Android. Это необязательно.",
            if (hasAllFilesAccess()) "Сканировать общую память" else "Настроить доступ",
            false
        ) {
            if (hasAllFilesAccess()) {
                ScanScheduler.scanSharedStorageNow(this)
                saveHistory("Файлы", "Сканирование общей памяти", "Поставлено в очередь", "")
                showQueuedScanDialog()
            } else openAllFilesAccessSettings()
        }

        page.addView(space(15))
        sectionHeading(page, "Автоматическая защита", "Настройки мониторинга")
        buildAutoScanPanel(page)
        page.addView(space(10))
        buildRealtimeSection(page)

        if (isBusy) {
            page.addView(space(12))
            page.addView(progressCard("Проверка выполняется…"))
        }
        if (checkedAppCount > 0) {
            page.addView(space(16))
            sectionHeading(page, "Результат проверки", "Приложений: $checkedAppCount")
            if (appFindings.isEmpty()) {
                page.addView(messageCard(
                    "Сильных индикаторов не найдено",
                    "Это не подтверждает абсолютную безопасность: сканер не анализирует закрытые данные и поведение процессов."
                ))
            } else appFindings.forEach { page.addView(appFindingCard(it)) }
        }
        lastFileReport?.let { report ->
            page.addView(space(16))
            sectionHeading(page, "Последний файл", report.detectedType)
            page.addView(selectedFileReportCard(report, pendingSelectedFile?.exists() == true))
        }
    }

    private fun actionPanel(
        page: LinearLayout,
        number: String,
        title: String,
        description: String,
        action: String,
        primary: Boolean,
        onClick: () -> Unit
    ) {
        val panel = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text(number, 11f, UI_ACCENT, true))
        header.addView(spaceHorizontal(9))
        header.addView(text(title, 15f, UI_TEXT, true))
        panel.addView(header)
        panel.addView(space(7))
        panel.addView(text(description, 11.5f, UI_MUTED))
        panel.addView(space(11))
        panel.addView(actionButton(action, primary, onClick), fullWidth())
        page.addView(panel)
    }

    private fun emptyState(page: LinearLayout, glyph: String, title: String, description: String) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(22), dp(25), dp(22), dp(25))
            background = rounded(UI_SURFACE, UI_BORDER, 20)
        }
        val icon = TextView(this).apply {
            text = glyph
            gravity = Gravity.CENTER
            textSize = 30f
            setTextColor(UI_ACCENT)
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 24)
        }
        box.addView(icon, LinearLayout.LayoutParams(dp(62), dp(62)))
        box.addView(space(12))
        box.addView(text(title, 15f, UI_TEXT, true))
        box.addView(space(5))
        box.addView(text(description, 11f, UI_MUTED).apply { gravity = Gravity.CENTER })
        page.addView(box)
    }

    private fun showQueuedScanDialog() {
        AlertDialog.Builder(this)
            .setTitle("Сканирование поставлено в очередь")
            .setMessage("Android запустит локальную проверку APK в общей памяти. Файлы не устанавливаются и не запускаются.")
            .setPositiveButton("ОК") { _, _ -> showTab(currentTab) }
            .show()
    }

    private fun spaceHorizontal(widthDp: Int): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(dp(widthDp), 1)
    }

    private fun buildAutoScanPanel(page: LinearLayout) {
        val enabled = preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)
        val lastScan = preferences.getLong(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN, 0L)
        val summary = preferences.getString(
            ScheduledSecurityScanWorker.KEY_AUTO_LAST_SUMMARY,
            "Автоматические проверки ещё не запускались."
        ) ?: "Автоматические проверки ещё не запускались."
        val lastText = if (lastScan > 0L) formatDate(lastScan) else "Пока нет данных"

        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(
            text("АВТОМАТИЧЕСКОЕ СКАНИРОВАНИЕ", 10f, UI_ACCENT, true),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        val status = TextView(this).apply {
            text = if (enabled) "ВКЛЮЧЕНО" else "ВЫКЛЮЧЕНО"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (enabled) 0xFF8FE5DB.toInt() else 0xFFFFC078.toInt())
            setPadding(dp(8), dp(5), dp(8), dp(5))
            background = rounded(
                if (enabled) 0xFF12352F.toInt() else 0xFF46331C.toInt(),
                if (enabled) 0xFF1F6859.toInt() else 0xFF805A2A.toInt(),
                20
            )
        }
        header.addView(status)
        box.addView(header)
        box.addView(space(8))
        box.addView(text(
            if (enabled) "Приложения проверяются примерно каждые 6 часов; общая память — раз в сутки при выданном доступе."
            else "Включи локальные плановые проверки. Android может переносить время запуска ради экономии батареи.",
            11.5f, UI_MUTED
        ))
        box.addView(space(8))
        box.addView(text("Последний запуск: $lastText", 10.5f, UI_MUTED))
        box.addView(text(summary, 11f, UI_TEXT))
        box.addView(space(9))
        box.addView(actionButton(
            if (enabled) "Отключить автосканирование" else "Включить автосканирование",
            enabled
        ) {
            setAutoScanEnabled(!preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false))
        }, fullWidth())
        box.addView(space(6))
        box.addView(smallButton("Проверить сейчас") {
            ScanScheduler.runNow(this)
            saveHistory(
                "Автоскан",
                "Ручной запуск фоновой проверки",
                "Запущена задача WorkManager",
                "Результат появится после выполнения Android-задачи."
            )
            showQueuedScanDialog()
        }, fullWidth())
        page.addView(box)
    }

    private fun hasAllFilesAccess(): Boolean {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.R || Environment.isExternalStorageManager()
    }


    private fun maybePromptNotificationPermission() {
        ensureNotificationChannels()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            hasNotificationRuntimePermission() ||
            preferences.getBoolean(KEY_NOTIFICATION_PROMPT_SHOWN, false)
        ) {
            maybePromptAllFilesAccess()
            return
        }

        preferences.edit().putBoolean(KEY_NOTIFICATION_PROMPT_SHOWN, true).apply()
        window.decorView.post {
            if (isFinishing || isDestroyed) {
                maybePromptAllFilesAccess()
                return@post
            }
            AlertDialog.Builder(this)
                .setTitle("Включить уведомления Shield Protect?")
                .setMessage(
                    "Уведомления нужны, чтобы сообщать о новых подозрительных APK, найденных во время автоматических проверок и мониторинга выбранной папки. Проверки остаются локальными. Разрешение можно изменить позже в настройках Android."
                )
                .setPositiveButton("Продолжить") { _, _ ->
                    requestNotificationAccess(REQUEST_APP_NOTIFICATIONS)
                }
                .setNegativeButton("Позже") { _, _ ->
                    maybePromptAllFilesAccess()
                }
                .setOnCancelListener {
                    maybePromptAllFilesAccess()
                }
                .show()
        }
    }

    private fun ensureNotificationChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
        manager.createNotificationChannels(
            listOf(
                android.app.NotificationChannel(
                    RealtimeProtectionService.CHANNEL_ID,
                    "Мониторинг выбранной папки",
                    android.app.NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Постоянный статус мониторинга выбранной пользователем папки"
                    setShowBadge(false)
                },
                android.app.NotificationChannel(
                    ScheduledSecurityScanWorker.CHANNEL_ID,
                    "Автоматические проверки",
                    android.app.NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = "Предупреждения о новых рискованных признаках в установленных приложениях"
                },
                android.app.NotificationChannel(
                    SharedStorageScanWorker.CHANNEL_ID,
                    "Проверка общей памяти",
                    android.app.NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = "Предупреждения о новых рискованных признаках в APK из общей памяти"
                },
                android.app.NotificationChannel(
                    PRIVACY_ALERT_CHANNEL_ID,
                    "Защита фото и приватности",
                    android.app.NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = "Предупреждения, когда в выбранном JPEG найдены чувствительные EXIF-поля."
                }
            )
        )
    }

    private fun hasNotificationRuntimePermission(): Boolean {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    }

    private fun disabledNotificationChannels(): List<String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return emptyList()
        val manager = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
        val channels = listOf(
            RealtimeProtectionService.CHANNEL_ID to "Мониторинг папки",
            ScheduledSecurityScanWorker.CHANNEL_ID to "Автоматические проверки",
            SharedStorageScanWorker.CHANNEL_ID to "Проверка общей памяти",
            PRIVACY_ALERT_CHANNEL_ID to "Защита фото и приватности"
        )
        return channels.filter { (id, _) ->
            manager.getNotificationChannel(id)?.importance ==
                android.app.NotificationManager.IMPORTANCE_NONE
        }.map { it.second }
    }

    private fun canDeliverNotifications(): Boolean {
        if (!hasNotificationRuntimePermission()) return false
        val manager = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
        return manager.areNotificationsEnabled() && disabledNotificationChannels().isEmpty()
    }

    private fun buildNotificationAccessPanel(page: LinearLayout) {
        val manager = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
        val runtimeAllowed = hasNotificationRuntimePermission()
        val appAllowed = manager.areNotificationsEnabled()
        val blockedChannels = disabledNotificationChannels()
        val ready = runtimeAllowed && appAllowed && blockedChannels.isEmpty()

        val details = when {
            !runtimeAllowed ->
                "Android ещё не разрешил приложению отправлять уведомления. Нажми кнопку ниже, чтобы запросить разрешение."
            !appAllowed ->
                "Уведомления Shield Protect отключены в настройках Android. Включи их для приложения."
            blockedChannels.isNotEmpty() ->
                "Отключены каналы: ${blockedChannels.joinToString(", ")}. Включи нужные категории в настройках уведомлений."
            else ->
                "Уведомления разрешены. Предупреждения появляются при новых рискованных признаках во время включённых автопроверок или мониторинга."
        }

        val box = card()
        box.addView(text("Уведомления", 15f, UI_TEXT, true))
        box.addView(space(5))
        box.addView(text(
            if (ready) "РАЗРЕШЕНЫ" else "ТРЕБУЮТ НАСТРОЙКИ",
            9.5f,
            if (ready) 0xFF8FE5DB.toInt() else 0xFFFFC078.toInt(),
            true
        ))
        box.addView(space(6))
        box.addView(text(details, 11.5f, UI_MUTED))
        box.addView(space(10))
        box.addView(actionButton(
            when {
                !runtimeAllowed -> "Разрешить уведомления"
                !ready -> "Открыть настройки уведомлений"
                else -> "Настроить уведомления"
            },
            !ready
        ) {
            if (!runtimeAllowed) requestNotificationAccess(REQUEST_APP_NOTIFICATIONS)
            else openNotificationSettings()
        }, fullWidth())
        box.addView(space(6))
        box.addView(smallButton("Отправить тестовое уведомление") {
            sendTestNotification()
        }, fullWidth())
        page.addView(box)
    }

    private fun requestNotificationAccess(requestCode: Int) {
        ensureNotificationChannels()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !hasNotificationRuntimePermission()
        ) {
            val alreadyRequested = preferences.getBoolean(KEY_NOTIFICATION_PERMISSION_REQUESTED, false)
            val shouldExplain = shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)

            if (alreadyRequested && !shouldExplain) {
                openNotificationSettings()
                return
            }

            preferences.edit().putBoolean(KEY_NOTIFICATION_PERMISSION_REQUESTED, true).apply()
            if (shouldExplain) {
                AlertDialog.Builder(this)
                    .setTitle("Уведомления отключены")
                    .setMessage("Разреши Shield Protect отправлять предупреждения. Ты сможешь отключить уведомления в любой момент в настройках Android.")
                    .setPositiveButton("Запросить разрешение") { _, _ ->
                        requestPermissions(
                            arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                            requestCode
                        )
                    }
                    .setNegativeButton("Настройки") { _, _ ->
                        openNotificationSettings()
                    }
                    .show()
            } else {
                requestPermissions(
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    requestCode
                )
            }
            return
        }

        openNotificationSettings()
    }

    private fun openNotificationSettings() {
        try {
            val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
            }
            startActivity(intent)
        } catch (_: Exception) {
            try {
                startActivity(
                    Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:$packageName")
                    )
                )
            } catch (_: Exception) {
                AlertDialog.Builder(this)
                    .setMessage("Открой настройки телефона → Приложения → Shield Protect → Уведомления и включи разрешение.")
                    .setPositiveButton("ОК", null)
                    .show()
            }
        }
    }

    private fun sendTestNotification() {
        if (!canDeliverNotifications()) {
            if (!hasNotificationRuntimePermission()) {
                requestNotificationAccess(REQUEST_APP_NOTIFICATIONS)
            } else {
                openNotificationSettings()
            }
            return
        }

        try {
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
            val pending = PendingIntent.getActivity(
                this,
                TEST_NOTIFICATION_REQUEST_CODE,
                Intent(this, MainActivity::class.java),
                flags
            )
            val notification = android.app.Notification.Builder(
                this,
                ScheduledSecurityScanWorker.CHANNEL_ID
            )
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle("Shield Protect работает")
                .setContentText("Тестовое уведомление успешно отправлено.")
                .setContentIntent(pending)
                .setAutoCancel(true)
                .build()

            (getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager)
                .notify(TEST_NOTIFICATION_ID, notification)
            saveHistory(
                "Уведомления",
                "Тест доставки",
                "Отправлено",
                "Проверка канала автоматических уведомлений."
            )
        } catch (_: Exception) {
            AlertDialog.Builder(this)
                .setTitle("Не удалось отправить уведомление")
                .setMessage("Проверь разрешения и категории уведомлений в настройках Android.")
                .setPositiveButton("Открыть настройки") { _, _ -> openNotificationSettings() }
                .setNegativeButton("Закрыть", null)
                .show()
        }
    }

    private fun maybePromptAllFilesAccess() {
        if (hasAllFilesAccess()) return
        if (preferences.getBoolean(KEY_FILE_ACCESS_PROMPT_SHOWN, false)) return
        preferences.edit().putBoolean(KEY_FILE_ACCESS_PROMPT_SHOWN, true).apply()

        window.decorView.post {
            if (isFinishing || isDestroyed) return@post
            AlertDialog.Builder(this)
                .setTitle("Разрешить доступ к файлам?")
                .setMessage(
                    "Для поиска APK в общей памяти телефона Shield Protect может запросить системное разрешение «Доступ ко всем файлам». Приложение использует его для локального сканирования APK. Содержимое файлов не отправляется на сервер.\n\n" +
                        "Можно отказаться: выбор отдельных файлов и папок останется доступен."
                )
                .setPositiveButton("Открыть настройки") { _, _ -> openAllFilesAccessSettings() }
                .setNegativeButton("Позже", null)
                .show()
        }
    }

    private fun openAllFilesAccessSettings() {
        if (hasAllFilesAccess()) {
            showTab(currentTab)
            return
        }
        try {
            val intent = Intent(
                Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:$packageName")
            )
            startActivity(intent)
        } catch (_: Exception) {
            try {
                startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
            } catch (_: Exception) {
                AlertDialog.Builder(this)
                    .setTitle("Настройка доступа недоступна")
                    .setMessage("Открой настройки телефона → Приложения → Специальный доступ → Доступ ко всем файлам → Shield Protect.")
                    .setPositiveButton("ОК", null)
                    .show()
            }
        }
    }

    private fun buildStorageAccessPanel(page: LinearLayout) {
        val granted = hasAllFilesAccess()
        val lastScan = preferences.getLong(SharedStorageScanWorker.KEY_LAST_SCAN, 0L)
        val summary = preferences.getString(
            SharedStorageScanWorker.KEY_LAST_SUMMARY,
            "Сканирование общей памяти ещё не запускалось."
        ) ?: "Сканирование общей памяти ещё не запускалось."
        val lastText = if (lastScan > 0L) formatDate(lastScan) else "Пока нет данных"

        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text("ДОСТУП К ФАЙЛАМ", 10f, UI_ACCENT, true),
            LinearLayout.LayoutParams(0, -2, 1f))
        val badge = TextView(this).apply {
            text = if (granted) "РАЗРЕШЁН" else "НЕ ВЫДАН"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (granted) 0xFF8FE5DB.toInt() else 0xFFFFC078.toInt())
            setPadding(dp(8), dp(5), dp(8), dp(5))
            background = rounded(
                if (granted) 0xFF12352F.toInt() else 0xFF46331C.toInt(),
                if (granted) 0xFF1F6859.toInt() else 0xFF805A2A.toInt(),
                20
            )
        }
        header.addView(badge)
        box.addView(header)
        box.addView(space(7))
        box.addView(text(
            if (granted) {
                "Доступ к общей памяти выдан. Доступны пользовательские папки; приватные каталоги других приложений остаются закрыты."
            } else {
                "Можно выдать специальный доступ Android для поиска APK в общей памяти. Выбор отдельных файлов и папок работает и без него."
            },
            11.5f, UI_MUTED
        ))
        box.addView(space(7))
        box.addView(text("Последняя проверка: $lastText", 10.5f, UI_MUTED))
        box.addView(text(summary, 10.5f, UI_TEXT))
        box.addView(space(9))
        box.addView(actionButton(
            if (granted) "Сканировать APK в общей памяти" else "Предоставить доступ к файлам",
            granted
        ) {
            if (hasAllFilesAccess()) {
                ScanScheduler.scanSharedStorageNow(this)
                saveHistory("Файлы", "Сканирование общей памяти", "Поставлено в очередь", "")
                showQueuedScanDialog()
            } else openAllFilesAccessSettings()
        }, fullWidth())
        if (!granted) {
            box.addView(space(5))
            box.addView(smallButton("Выбрать только одну папку") {
                chooseMonitorFolder()
            }, fullWidth())
        }
        page.addView(box)
    }

    private fun buildIntelligencePanel(page: LinearLayout) {
        val box = card()
        box.addView(text("SHIELD INTELLIGENCE", 10f, 0xFF8CCBFF.toInt(), true))
        box.addView(space(6))
        box.addView(text("Объяснимый анализ угроз", 15f, Color.WHITE, true))
        box.addView(space(5))
        box.addView(text(
            "Офлайн-правила дополнены обученной ML-моделью, которая оценивает только разрешения из манифеста APK. Оба механизма показывают сигналы для ручной проверки, а не гарантированный вердикт о вирусе.",
            11.5f, 0xFFB8C9DC.toInt()
        ))
        page.addView(box)
    }


    private fun buildIntelligence(page: LinearLayout) {
        buildHeader(page, "Shield Intelligence")
        page.addView(space(21))
        page.addView(text("АНАЛИТИКА УГРОЗ", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Понимай каждый сигнал.", 23f, UI_TEXT, true))
        page.addView(space(7))
        page.addView(text(
            "Локальный движок правил оценивает сочетания функций приложений и показывает причины для ручной проверки.",
            12f, UI_MUTED
        ))
        page.addView(space(14))

        val engine = card()
        engine.addView(text("ДВИЖОК ПРАВИЛ", 10f, UI_ACCENT, true))
        engine.addView(space(6))
        engine.addView(text("Активен · работает офлайн", 17f, UI_TEXT, true))
        engine.addView(space(5))
        engine.addView(text(
            "Проверяются сочетания чувствительных разрешений и компонентов. Отдельное обычное разрешение не означает, что приложение вредоносно.",
            11.5f, UI_MUTED
        ))
        page.addView(engine)

        val loadedModel = PermissionMlModel.get(this)
        val modelCard = card()
        modelCard.addView(text("ML-МОДЕЛЬ", 10f, UI_ACCENT, true))
        modelCard.addView(space(6))
        modelCard.addView(text(
            if (loadedModel != null) "Подключена · работает офлайн" else "Не удалось загрузить модель",
            16f, UI_TEXT, true
        ))
        modelCard.addView(space(5))
        modelCard.addView(text(
            if (loadedModel != null) {
                "Логистическая регрессия обучена на ${loadedModel.trainingSamples} примерах TUANDROMD. Используются ${loadedModel.featureCount} признака разрешений из манифеста APK. Порог сигнала: ${loadedModel.thresholdPercent}/100."
            } else {
                "Файл модели отсутствует или повреждён. В этом случае остаётся доступен локальный движок правил."
            },
            11.5f, UI_MUTED
        ))
        if (loadedModel?.validationAccuracyPercent != null) {
            modelCard.addView(space(6))
            modelCard.addView(text(
                "Отложенная проверка учебного набора: accuracy ${loadedModel.validationAccuracyPercent}% · precision ${loadedModel.validationPrecisionPercent}% · recall ${loadedModel.validationRecallPercent}% · F1 ${loadedModel.validationF1Percent}%. Это не гарантия точности на современных приложениях.",
                10.5f, UI_MUTED
            ))
        }
        modelCard.addView(space(6))
        modelCard.addView(text(
            "Модель анализирует только объявленные разрешения. Она не читает API-вызовы или поведение во время работы; её балл не является реальной вероятностью заражения.",
            10.5f, UI_MUTED
        ))
        page.addView(modelCard)

        val signatures = card()
        signatures.addView(text("БАЗА СИГНАТУР", 10f, UI_MUTED, true))
        signatures.addView(space(6))
        signatures.addView(text("0 проверенных SHA-256", 16f, UI_TEXT, true))
        signatures.addView(space(5))
        signatures.addView(text(
            "Проверенная и обновляемая база вредоносных хешей ещё не подключена.",
            11.5f, UI_MUTED
        ))
        page.addView(signatures)

        page.addView(space(10))
        sectionHeading(page, "Результаты на этом устройстве", "Последняя проверка")
        if (appFindings.isEmpty()) {
            emptyState(
                page,
                "✧",
                "Нет сохранённых индикаторов",
                "Запусти проверку установленных приложений во вкладке «Сканер»."
            )
        } else {
            appFindings.forEach { finding -> page.addView(appFindingCard(finding)) }
        }
        page.addView(space(8))
        page.addView(text(
            "Индикатор — повод проверить приложение, а не подтверждённое обнаружение вируса.",
            10.5f, UI_MUTED
        ))
    }

    private fun buildMore(page: LinearLayout) {
        buildHeader(page, "Инструменты и настройки")
        page.addView(space(21))
        page.addView(text("ДОПОЛНИТЕЛЬНО", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Инструменты защиты", 24f, UI_TEXT, true))
        page.addView(space(14))

        addQuickAction(
            page, "⌘", "Device Guard",
            "Блокировка экрана, USB-отладка и патч безопасности"
        ) { showTab(TAB_DEVICE) }

        addQuickAction(
            page, "◷", "История событий",
            "Результаты проверок и действия с файлами"
        ) { showTab(TAB_HISTORY) }

        addQuickAction(
            page, "⌘", "Консоль защиты",
            "Локальные предупреждения и журнал событий приватности"
        ) { showTab(TAB_CONSOLE) }

        addQuickAction(
            page, "◉", "Безопасная публикация фото",
            "Проверка JPEG и создание отдельной EXIF-очищенной копии"
        ) { chooseSafePhoto() }

        addQuickAction(
            page, "▤", "Защищённое хранилище",
            "Личные файлы, зашифрованные ключом Android Keystore"
        ) { showTab(TAB_VAULT) }

        addQuickAction(
            page, "▣", "Карантин",
            "Управление сохранёнными копиями файлов"
        ) { showTab(TAB_QUARANTINE) }

        addQuickAction(
            page, "✧", "Shield Intelligence",
            "Статус движка правил, ML и базы сигнатур"
        ) { showTab(TAB_INTELLIGENCE) }

        page.addView(space(12))
        sectionHeading(page, "Разрешения Android", "Настройки")
        buildNotificationAccessPanel(page)
        page.addView(space(10))
        page.addView(messageCard(
            "Доступ к общей памяти",
            if (hasAllFilesAccess()) {
                "Специальный доступ выдан. Доступны пользовательские папки общей памяти."
            } else {
                "Специальный доступ не выдан. Отдельные файлы и выбранная папка по-прежнему доступны."
            }
        ))
        page.addView(actionButton(
            if (hasAllFilesAccess()) "Настроить доступ к файлам" else "Предоставить доступ к файлам",
            false
        ) { openAllFilesAccessSettings() }, fullWidth())
        page.addView(space(8))
        page.addView(actionButton("Открыть настройки безопасности", false) {
            openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        page.addView(space(14))
        page.addView(text("Shield Protect 1.10 · Локальная обработка", 10.5f, UI_MUTED))
    }

    private fun sectionHeading(page: LinearLayout, title: String, subtitle: String = "") {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(
            text(title, 17f, UI_TEXT, true),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        if (subtitle.isNotBlank()) {
            row.addView(text(subtitle, 10.5f, UI_MUTED))
        }
        page.addView(row)
        page.addView(space(9))
    }

    private fun addQuickAction(
        page: LinearLayout,
        glyph: String,
        title: String,
        description: String,
        onClick: () -> Unit
    ) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(13), dp(12), dp(12), dp(12))
            background = rounded(UI_SURFACE, UI_BORDER, 17)
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }
        val icon = TextView(this).apply {
            text = glyph
            gravity = Gravity.CENTER
            textSize = 21f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(UI_ACCENT)
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 13)
        }
        row.addView(icon, LinearLayout.LayoutParams(dp(43), dp(43)))

        val labels = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, dp(6), 0)
        }
        labels.addView(text(title, 13f, UI_TEXT, true))
        labels.addView(space(3))
        labels.addView(text(description, 10.5f, UI_MUTED))
        row.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(text("›", 22f, UI_MUTED, true))

        page.addView(row, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply {
            bottomMargin = dp(8)
        })
    }

    private fun appFindingCard(finding: AppFinding): LinearLayout {
        val box = card()
        val level = when {
            finding.score >= 8 -> "ВЫСОКИЙ ИНДИКАТОР"
            finding.score >= 4 -> "ТРЕБУЕТ ПРОВЕРКИ"
            else -> "НИЗКИЙ ИНДИКАТОР"
        }
        val levelColor = when {
            finding.score >= 8 -> 0xFFFFB0A6.toInt()
            finding.score >= 4 -> 0xFFFFD18B.toInt()
            else -> UI_ACCENT
        }
        box.addView(text(level, 10f, levelColor, true))
        box.addView(space(5))
        box.addView(text(finding.label, 14f, UI_TEXT, true))
        box.addView(space(4))
        box.addView(text(finding.packageName, 10f, UI_MUTED))
        box.addView(space(7))
        finding.reasons.forEach { reason ->
            box.addView(text("•  $reason", 11.5f, UI_MUTED))
            box.addView(space(3))
        }
        box.addView(smallButton("Открыть настройки приложения") {
            try {
                startActivity(Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + finding.packageName)
                ))
            } catch (_: Exception) {
                AlertDialog.Builder(this)
                    .setMessage("Не удалось открыть настройки этого приложения.")
                    .setPositiveButton("ОК", null)
                    .show()
            }
        }, fullWidth())
        return box
    }

    private fun setAutoScanEnabled(enabled: Boolean) {
        if (enabled) {
            ScanScheduler.enable(this)
            ScanScheduler.runNow(this)
            preferences.edit().putBoolean(KEY_AUTO_SCAN_ENABLED, true).apply()
            if (!canDeliverNotifications()) {
                requestNotificationAccess(REQUEST_AUTO_SCAN_NOTIFICATIONS)
            }
        } else {
            ScanScheduler.disable(this)
            preferences.edit().putBoolean(KEY_AUTO_SCAN_ENABLED, false).apply()
        }
        saveHistory(
            "Автоскан",
            "Плановое сканирование",
            if (enabled) "Включено · каждые 6 часов" else "Отключено",
            "Проверки выполняются локально. Android может переносить время запуска для экономии батареи."
        )
        showTab(currentTab)
    }

    private fun buildRealtimeSection(page: LinearLayout) {
        val selectedUri = preferences.getString(KEY_MONITOR_URI, null)
        val active = preferences.getBoolean(KEY_MONITOR_ACTIVE, false)
        page.addView(text("Защита в реальном времени", 18f, Color.WHITE, true))
        page.addView(space(7))
        page.addView(messageCard(
            if (active) "Мониторинг включён" else "Мониторинг выключен",
            when {
                selectedUri == null -> "Сначала выбери доступную папку. На Android 11+ системный проводник может не разрешить выбрать сам каталог Downloads; для сканирования общей памяти можно отдельно выдать доступ ко всем файлам."
                active -> "Shield Protect отслеживает новые APK в выбранной папке и проверяет их локально. Для работы Android показывает постоянное уведомление."
                else -> "Папка выбрана. Включи мониторинг, чтобы проверять новые APK в этой папке."
            }
        ))
        page.addView(actionButton("▤   Выбрать папку для мониторинга", false) {
            chooseMonitorFolder()
        }, fullWidth())
        page.addView(space(7))
        page.addView(actionButton(
            if (active) "Остановить мониторинг" else "Включить мониторинг",
            active
        ) {
            if (active) stopMonitoring() else startMonitoring()
        }, fullWidth())
        page.addView(space(5))
        page.addView(text(
            "Проверяются новые APK в корне выбранной папки, а не все файлы телефона. На Android 11+ каталог Downloads может быть недоступен для выбора через системный диалог папок; используй отдельное разрешение на общую память. Уведомление говорит о подозрительных сочетаниях признаков, а не о подтверждённом вирусе. Для надёжной работы на Huawei может потребоваться разрешить фоновую работу приложения.",
            10.5f, 0xFF9FB5CB.toInt()
        ))
    }

    private fun buildDeviceSecurity(page: LinearLayout) {
        buildHeader(page, "Device Guard")
        page.addView(space(21))
        page.addView(text("ЗАЩИТА УСТРОЙСТВА", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Проверь настройки безопасности.", 23f, UI_TEXT, true))
        page.addView(space(7))
        page.addView(text(
            "Это аудит доступных системных настроек и простых признаков Root, а не защита от любого взлома.",
            12f, UI_MUTED
        ))
        page.addView(space(15))

        val keyguard = getSystemService(KEYGUARD_SERVICE) as KeyguardManager
        val secureLock = keyguard.isDeviceSecure
        deviceStatusCard(page, "Блокировка экрана",
            if (secureLock) "Установлена защищённая блокировка" else "Защищённая блокировка не обнаружена",
            secureLock)

        val adbEnabled = try {
            Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) { false }
        deviceStatusCard(page, "USB-отладка",
            if (adbEnabled) "Включена. Отключи, если не используешь разработку через USB." else "Отключена",
            !adbEnabled)

        val developerOptions = try {
            Settings.Global.getInt(contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Exception) { false }
        deviceStatusCard(page, "Параметры разработчика",
            if (developerOptions) "Включены. Проверь, нужны ли они сейчас." else "Отключены",
            !developerOptions)

        val patch = Build.VERSION.SECURITY_PATCH ?: ""
        val patchAge = securityPatchAgeDays(patch)
        val patchText = when {
            patch.isBlank() -> "Система не сообщила дату патча безопасности"
            patchAge == null -> "Последний патч: $patch"
            patchAge > 365 -> "Последний патч: $patch · дата старше года"
            else -> "Последний патч: $patch"
        }
        deviceStatusCard(page, "Патч безопасности Android", patchText,
            patchAge != null && patchAge <= 365)

        val rootPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/data/adb/magisk"
        )
        val foundRootPaths = rootPaths.filter { File(it).exists() }
        val testKeys = Build.TAGS?.contains("test-keys", ignoreCase = true) == true
        val rootHint = foundRootPaths.isNotEmpty() || testKeys
        deviceStatusCard(page, "Целостность системы",
            when {
                foundRootPaths.isNotEmpty() -> "Есть простые признаки изменения системы. Требуется дополнительная проверка."
                testKeys -> "Система помечена test-keys; это не является окончательным доказательством Root."
                else -> "Простые признаки Root не найдены. Это не гарантирует отсутствие Root."
            }, !rootHint)

        page.addView(space(13))
        sectionHeading(page, "Действия", "Системные настройки")
        page.addView(actionButton("Открыть настройки безопасности", false) {
            openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        page.addView(space(8))
        page.addView(actionButton("Открыть параметры разработчика", false) {
            openSystemSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
        }, fullWidth())
        page.addView(space(12))
        page.addView(messageCard(
            "РЕКОМЕНДАЦИИ",
            "Используй блокировку экрана, устанавливай обновления EMUI/Android, держи USB-отладку выключенной без необходимости и не выдавай специальные возможности неизвестным приложениям."
        ))
    }

    private fun deviceStatusCard(page: LinearLayout, title: String, detail: String, okay: Boolean) {
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text(title, 13f, UI_TEXT, true), LinearLayout.LayoutParams(0, -2, 1f))
        val badge = TextView(this).apply {
            text = if (okay) "НОРМА" else "ПРОВЕРИТЬ"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (okay) 0xFF8FE5DB.toInt() else 0xFFFFC078.toInt())
            setPadding(dp(8), dp(5), dp(8), dp(5))
            background = rounded(
                if (okay) 0xFF12352F.toInt() else 0xFF46331C.toInt(),
                if (okay) 0xFF1F6859.toInt() else 0xFF805A2A.toInt(),
                20
            )
        }
        header.addView(badge)
        box.addView(header)
        box.addView(space(6))
        box.addView(text(detail, 11.5f, UI_MUTED))
        page.addView(box)
    }

    private fun securityPatchAgeDays(value: String): Long? {
        return try {
            val parsed = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(value) ?: return null
            (System.currentTimeMillis() - parsed.time) / 86_400_000L
        } catch (_: Exception) { null }
    }

    private fun openSystemSettings(action: String) {
        try {
            startActivity(Intent(action))
        } catch (_: Exception) {
            AlertDialog.Builder(this)
                .setMessage("Эти настройки недоступны на текущей прошивке. Открой их вручную в настройках телефона.")
                .setPositiveButton("ОК", null)
                .show()
        }
    }

    private fun buildQuarantine(page: LinearLayout) {
        buildHeader(page, "Файлы и изоляция")
        page.addView(space(21))
        page.addView(text("ХРАНИЛИЩЕ", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Карантин", 25f, UI_TEXT, true))
        page.addView(space(6))
        page.addView(text(
            "Копии помещённых файлов хранятся в закрытом каталоге Shield Protect.",
            12f, UI_MUTED
        ))
        page.addView(space(14))

        val entries = quarantineEntries()
        val summary = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(17), dp(15), dp(17), dp(15))
            background = rounded(UI_SURFACE, UI_BORDER, 18)
        }
        summary.addView(text("ФАЙЛОВ В КАРАНТИНЕ", 10f, UI_MUTED, true),
            LinearLayout.LayoutParams(0, -2, 1f))
        summary.addView(text(entries.size.toString(), 25f, UI_TEXT, true))
        page.addView(summary)

        page.addView(space(12))
        if (entries.isEmpty()) {
            emptyState(page, "▣", "Пока всё чисто",
                "Когда файл будет помещён в карантин, его копия появится здесь.")
        } else entries.forEach { entry -> page.addView(quarantineCard(entry)) }

        page.addView(space(9))
        page.addView(messageCard(
            "ВАЖНО",
            "Карантин хранит копию во внутренней папке приложения. Он не удаляет исходный файл и не отключает уже установленное приложение."
        ))
    }

    private fun buildHistory(page: LinearLayout) {
        buildHeader(page, "Журнал событий")
        page.addView(space(21))
        page.addView(text("АКТИВНОСТЬ", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("История проверок", 24f, UI_TEXT, true))
        page.addView(space(6))

        val entries = historyEntries()
        val toolbar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        toolbar.addView(text("${entries.size} из 50 записей", 12f, UI_MUTED),
            LinearLayout.LayoutParams(0, -2, 1f))
        toolbar.addView(smallButton("Очистить") {
            AlertDialog.Builder(this)
                .setTitle("Очистить историю?")
                .setMessage("Удалятся только записи журнала. Файлы в карантине не затрагиваются.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Очистить") { _, _ ->
                    preferences.edit().remove(KEY_HISTORY).apply()
                    showTab(TAB_HISTORY)
                }
                .show()
        })
        page.addView(toolbar)
        page.addView(space(12))
        if (entries.isEmpty()) {
            emptyState(page, "◷", "Событий пока нет", "История появится после первых проверок.")
        } else entries.forEach { page.addView(historyCard(it)) }
        page.addView(space(8))
        page.addView(text("История хранится локально и не отправляется на сервер.", 10.5f, UI_MUTED))
    }

    private fun startInstalledScan() {
        if (isBusy) return
        setBusy(true)
        thread(name = "shield-installed-audit") {
            val findings = mutableListOf<AppFinding>()
            var checked = 0
            try {
                val apps = packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
                for (app in apps) {
                    if ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0) continue
                    checked++
                    val info = try {
                        packageManager.getPackageInfo(
                            app.packageName,
                            PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
                        )
                    } catch (_: Exception) {
                        continue
                    }
                    evaluateInstalledApp(info, app)?.let { findings.add(it) }
                }
                findings.sortByDescending { it.score }
                runOnUiThread {
                    appFindings = findings
                    checkedAppCount = checked
                    isBusy = false
                    saveHistory(
                        "Приложения",
                        "Проверка установленных приложений",
                        "Проверено: $checked · замечаний: ${findings.size}",
                        findings.take(8).joinToString("; ") { it.label + ": " + it.reasons.take(2).joinToString(", ") }
                    )
                    showTab(currentTab)
                }
            } catch (e: Exception) {
                runOnUiThread {
                    isBusy = false
                    saveHistory("Ошибка", "Проверка приложений", "Не завершена", e.message ?: "Неизвестная ошибка")
                    showTab(currentTab)
                }
            }
        }
        showTab(currentTab)
    }

    private fun evaluateInstalledApp(info: PackageInfo, app: ApplicationInfo): AppFinding? {
        val finding = ThreatEngine.assessInstalledApp(
            packageManager,
            app,
            info,
            PermissionMlModel.get(this)
        ) ?: return null
        return AppFinding(
            finding.label,
            finding.packageName,
            finding.reasons,
            finding.score
        )
    }

    private fun chooseFile() {
        if (isBusy) return
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        externalPickerActive = true
        startActivityForResult(intent, REQUEST_FILE)
    }

    private fun chooseMonitorFolder() {
        if (isBusy) return
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
        externalPickerActive = true
        startActivityForResult(intent, REQUEST_FOLDER)
    }

    private fun startMonitoring() {
        val treeUri = preferences.getString(KEY_MONITOR_URI, null)
        if (treeUri.isNullOrBlank()) {
            AlertDialog.Builder(this)
                .setTitle("Сначала выбери папку")
                .setMessage("Выбери папку, например «Загрузки». Мониторинг получит доступ только к ней.")
                .setPositiveButton("Выбрать") { _, _ -> chooseMonitorFolder() }
                .setNegativeButton("Отмена", null)
                .show()
            return
        }

        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            pendingMonitoringStart = true
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
            return
        }
        enableMonitoringService(treeUri)
    }

    private fun enableMonitoringService(treeUri: String) {
        try {
            val serviceIntent = Intent(this, RealtimeProtectionService::class.java).apply {
                action = RealtimeProtectionService.ACTION_START
                putExtra(RealtimeProtectionService.EXTRA_TREE_URI, treeUri)
            }
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(serviceIntent)
            else startService(serviceIntent)
            preferences.edit().putBoolean(KEY_MONITOR_ACTIVE, true).apply()
            saveHistory("Защита", "Мониторинг папки", "Включён", "Проверка новых APK в выбранной папке")
            showTab(TAB_SCANNER)
        } catch (e: Exception) {
            preferences.edit().putBoolean(KEY_MONITOR_ACTIVE, false).apply()
            AlertDialog.Builder(this)
                .setTitle("Не удалось включить мониторинг")
                .setMessage(e.message ?: "Android не разрешил запустить фоновую защиту. Попробуй включить её из открытого приложения.")
                .setPositiveButton("ОК", null)
                .show()
            showTab(TAB_SCANNER)
        }
    }

    private fun stopMonitoring() {
        stopService(Intent(this, RealtimeProtectionService::class.java))
        preferences.edit().putBoolean(KEY_MONITOR_ACTIVE, false).apply()
        saveHistory("Защита", "Мониторинг папки", "Остановлен", "")
        showTab(TAB_SCANNER)
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_AUTO_SCAN_NOTIFICATIONS) {
            showTab(currentTab)
        }
        if (requestCode == REQUEST_APP_NOTIFICATIONS) {
            showTab(currentTab)
            maybePromptAllFilesAccess()
        }
        if (requestCode == REQUEST_NOTIFICATIONS && pendingMonitoringStart) {
            pendingMonitoringStart = false
            val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
            val uri = preferences.getString(KEY_MONITOR_URI, null)
            if (granted && !uri.isNullOrBlank()) {
                enableMonitoringService(uri)
            } else {
                AlertDialog.Builder(this)
                    .setTitle("Уведомления не разрешены")
                    .setMessage("Без разрешения Android может не показывать предупреждения о новых подозрительных APK. Разреши уведомления в настройках приложения и повтори запуск.")
                    .setPositiveButton("Открыть настройки") { _, _ -> openNotificationSettings() }
                    .setNegativeButton("Позже", null)
                    .show()
            }
        }
    }

    @Deprecated("Uses the platform document picker for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VAULT_EXPORT) {
            val source = pendingVaultExportFile
            pendingVaultExportFile = null
            if (resultCode == RESULT_OK && data?.data != null && source != null) {
                exportVaultFileToUri(data.data!!, source)
            } else {
                source?.delete()
                saveHistory("Защищённое хранилище", "Экспорт личного файла", "Отменено", "Временная расшифрованная копия удалена.")
            }
            return
        }
        if (resultCode != RESULT_OK || data?.data == null) return
        val uri = data.data!!
        when (requestCode) {
            REQUEST_VAULT_IMPORT -> beginVaultImport(uri)
            REQUEST_SAFE_PHOTO -> inspectSafePhoto(uri)
            REQUEST_FILE -> inspectSelectedFile(uri)
            REQUEST_EXPORT -> exportQuarantinedFile(uri)
            REQUEST_FOLDER -> {
                val readFlag = data.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION
                try {
                    contentResolver.takePersistableUriPermission(uri, readFlag)
                } catch (_: Exception) { }
                preferences.edit()
                    .putString(KEY_MONITOR_URI, uri.toString())
                    .putBoolean(KEY_MONITOR_ACTIVE, false)
                    .apply()
                AlertDialog.Builder(this)
                    .setTitle("Папка выбрана")
                    .setMessage("Теперь можно включить мониторинг новых APK в выбранной папке. Уже находящиеся там файлы не будут автоматически перепроверяться.")
                    .setPositiveButton("Включить мониторинг") { _, _ -> startMonitoring() }
                    .setNegativeButton("Позже") { _, _ -> showTab(TAB_SCANNER) }
                    .show()
            }
        }
    }

    private fun chooseSafePhoto() {
        if (isBusy) return
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "image/jpeg"
        }
        externalPickerActive = true
        startActivityForResult(intent, REQUEST_SAFE_PHOTO)
    }

    private fun inspectSafePhoto(uri: Uri) {
        if (isBusy) return
        setBusy(true)
        thread(name = "shield-photo-privacy-check") {
            try {
                val input = contentResolver.openInputStream(uri)
                    ?: throw IllegalArgumentException("Не удалось открыть выбранное фото.")
                val result = PhotoMetadataSanitizer.createSafeCopy(input, cacheDir)
                runOnUiThread {
                    setBusy(false)
                    val outcome = if (result.hasSensitiveMetadata) {
                        "Найдены личные EXIF-поля: ${result.foundLabels.joinToString(", ")}."
                    } else {
                        "Известные чувствительные EXIF-поля не обнаружены."
                    }
                    saveHistory(
                        "Приватность",
                        "Проверка фото перед публикацией",
                        outcome,
                        "Создана отдельная JPEG-копия; оригинал не изменён. Удалено полей: ${result.removedFieldCount}."
                    )
                    if (result.hasSensitiveMetadata) sendPrivacyAlert()
                    showSafePhotoResult(result)
                }
            } catch (error: Exception) {
                runOnUiThread {
                    setBusy(false)
                    val reason = error.message ?: "Неизвестная ошибка."
                    saveHistory("Приватность", "Проверка фото", "Не выполнена", reason)
                    AlertDialog.Builder(this)
                        .setTitle("Не удалось подготовить фото")
                        .setMessage(reason)
                        .setPositiveButton("Открыть консоль") { _, _ -> showTab(TAB_CONSOLE) }
                        .setNegativeButton("Закрыть", null)
                        .show()
                }
            }
        }
        showTab(currentTab)
    }

    private fun showSafePhotoResult(result: PhotoSanitizationResult) {
        pendingSafePhoto?.delete()
        pendingSafePhoto = result.safeCopy

        val details = if (result.hasSensitiveMetadata) {
            "Обнаружено: ${result.foundLabels.joinToString(", ")}. Удалено EXIF-полей: ${result.removedFieldCount}."
        } else {
            "В проверяемых EXIF-полях не найдено известных сведений о месте, времени, камере или владельце."
        }
        val message = details +
            "\n\nОригинал не изменён. Создана отдельная JPEG-копия." +
            "\n\nОграничение: эта версия проверяет перечисленные EXIF-поля, но не распознаёт лица, надписи и детали на самом изображении и не проверяет все возможные XMP/IPTC-данные."

        AlertDialog.Builder(this)
            .setTitle(if (result.hasSensitiveMetadata) "Найдены личные метаданные" else "Проверка завершена")
            .setMessage(message)
            .setNegativeButton("Отмена") { _, _ ->
                pendingSafePhoto?.delete()
                pendingSafePhoto = null
                showTab(TAB_CONSOLE)
            }
            .setNeutralButton("Консоль") { _, _ ->
                pendingSafePhoto?.delete()
                pendingSafePhoto = null
                showTab(TAB_CONSOLE)
            }
            .setPositiveButton("Поделиться очищенной копией") { _, _ ->
                val file = pendingSafePhoto
                pendingSafePhoto = null
                if (file != null) shareSafePhoto(file)
            }
            .setOnCancelListener {
                pendingSafePhoto?.delete()
                pendingSafePhoto = null
            }
            .show()
    }

    private fun shareSafePhoto(file: File) {
        try {
            val values = ContentValues().apply {
                put(MediaStore.Images.Media.DISPLAY_NAME, "ShieldProtect_Safe_${System.currentTimeMillis()}.jpg")
                put(MediaStore.Images.Media.MIME_TYPE, "image/jpeg")
                put(
                    MediaStore.Images.Media.RELATIVE_PATH,
                    Environment.DIRECTORY_PICTURES + "/ShieldProtect"
                )
                put(MediaStore.Images.Media.IS_PENDING, 1)
            }
            val savedUri = contentResolver.insert(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                values
            ) ?: throw IllegalStateException("Не удалось сохранить очищенную копию.")

            try {
                val output = contentResolver.openOutputStream(savedUri, "w")
                    ?: throw IllegalStateException("Не удалось записать очищенную копию.")
                file.inputStream().use { input ->
                    output.use { input.copyTo(it) }
                }
                val readyValues = ContentValues().apply {
                    put(MediaStore.Images.Media.IS_PENDING, 0)
                }
                contentResolver.update(savedUri, readyValues, null, null)
            } catch (error: Exception) {
                contentResolver.delete(savedUri, null, null)
                throw error
            }

            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = "image/jpeg"
                putExtra(Intent.EXTRA_STREAM, savedUri)
                clipData = ClipData.newUri(contentResolver, "Очищенное фото", savedUri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            saveHistory(
                "Приватность",
                "Подготовка фото к публикации",
                "Очищенная копия передана в меню «Поделиться»",
                "Копия сохранена в Pictures/ShieldProtect; исходный файл не изменён."
            )
            startActivity(Intent.createChooser(shareIntent, "Поделиться очищенным фото"))
        } catch (error: Exception) {
            AlertDialog.Builder(this)
                .setTitle("Не удалось поделиться копией")
                .setMessage(error.message ?: "Попробуй ещё раз.")
                .setPositiveButton("Открыть консоль") { _, _ -> showTab(TAB_CONSOLE) }
                .setNegativeButton("Закрыть", null)
                .show()
        } finally {
            file.delete()
        }
    }

    private fun canDeliverPrivacyNotifications(): Boolean {
        if (!hasNotificationRuntimePermission()) return false
        val manager = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
        if (!manager.areNotificationsEnabled()) return false
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return true
        return manager.getNotificationChannel(PRIVACY_ALERT_CHANNEL_ID)?.importance !=
            android.app.NotificationManager.IMPORTANCE_NONE
    }

    private fun sendPrivacyAlert() {
        if (!preferences.getBoolean(KEY_PRIVACY_ALERTS_ENABLED, true) || !canDeliverPrivacyNotifications()) {
            return
        }
        try {
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                if (Build.VERSION.SDK_INT >= 23) PendingIntent.FLAG_IMMUTABLE else 0
            val pending = PendingIntent.getActivity(
                this,
                PRIVACY_NOTIFICATION_REQUEST_CODE,
                Intent(this, MainActivity::class.java).putExtra(EXTRA_OPEN_CONSOLE, true),
                flags
            )
            val notification = android.app.Notification.Builder(
                this,
                PRIVACY_ALERT_CHANNEL_ID
            )
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("Проверь фото перед публикацией")
                .setContentText("В выбранном снимке найдены личные EXIF-метаданные.")
                .setContentIntent(pending)
                .setAutoCancel(true)
                .build()

            (getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager)
                .notify(PRIVACY_NOTIFICATION_ID, notification)
        } catch (_: Exception) {
            // The event remains in the local console even if Android blocks notifications.
        }
    }

    private fun canAuthenticateUser(): Boolean {
        return try {
            val manager = getSystemService(BIOMETRIC_SERVICE) as BiometricManager
            manager.canAuthenticate(ALLOWED_AUTHENTICATORS) ==
                BiometricManager.BIOMETRIC_SUCCESS
        } catch (_: Exception) {
            false
        }
    }

    private fun authenticateUser(
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        if (authenticationInProgress) return
        if (!canAuthenticateUser()) {
            onError("На устройстве не настроен безопасный способ разблокировки. Сначала установи PIN, пароль или графический ключ в настройках экрана блокировки.")
            return
        }

        authenticationInProgress = true
        try {
            val prompt = BiometricPrompt.Builder(this)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(ALLOWED_AUTHENTICATORS)
                .build()

            prompt.authenticate(
                CancellationSignal(),
                mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult
                    ) {
                        authenticationInProgress = false
                        onSuccess()
                    }

                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence
                    ) {
                        authenticationInProgress = false
                        onError(errString.toString())
                    }

                    override fun onAuthenticationFailed() {
                        // The system prompt remains active so the user can retry.
                    }
                }
            )
        } catch (error: Exception) {
            authenticationInProgress = false
            onError(error.message ?: "Не удалось открыть системную проверку личности.")
        }
    }

    private fun showAppLockScreen() {
        if (!appLocked || !this::contentHost.isInitialized) return
        contentHost.removeAllViews()

        val lockPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(28), dp(28), dp(28), dp(28))
            background = rounded(UI_BACKGROUND, UI_BORDER, 22)
        }
        lockPanel.addView(text("SHIELD PROTECT", 12f, UI_ACCENT, true))
        lockPanel.addView(space(12))
        lockPanel.addView(text("Приложение заблокировано", 22f, UI_TEXT, true))
        lockPanel.addView(space(8))
        lockPanel.addView(text(
            "Подтверди личность системным способом Android, чтобы открыть личные данные и настройки.",
            12f, UI_MUTED
        ))
        lockPanel.addView(space(18))
        lockPanel.addView(actionButton("Разблокировать", true) {
            authenticateUser(
                "Разблокировка Shield Protect",
                "Подтверди личность сильной биометрией или PIN-кодом, паролем либо графическим ключом телефона",
                onSuccess = {
                    appLocked = false
                    saveHistory("Защита приложения", "Вход в Shield Protect", "Разблокировано", "Системная проверка личности пройдена.")
                    showTab(currentTab)
                },
                onError = { message ->
                    saveHistory("Защита приложения", "Попытка разблокировки", "Не подтверждена", "")
                    AlertDialog.Builder(this)
                        .setTitle("Приложение осталось заблокировано")
                        .setMessage(message)
                        .setPositiveButton("Повторить") { _, _ -> showAppLockScreen() }
                        .setNegativeButton("Закрыть", null)
                        .show()
                }
            )
        }, fullWidth())
        lockPanel.addView(space(10))
        lockPanel.addView(actionButton("Настроить блокировку телефона", false) {
            openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        lockPanel.addView(space(10))
        lockPanel.addView(text("Скриншоты и предпросмотр этого приложения заблокированы.", 10.5f, UI_MUTED))
        contentHost.addView(lockPanel, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT
        ))
        updateNavigation()
    }

    private fun enableAppLock() {
        if (!canAuthenticateUser()) {
            AlertDialog.Builder(this)
                .setTitle("Сначала настрой блокировку телефона")
                .setMessage("Для защиты Shield Protect нужен системный PIN, пароль или графический ключ. Настрой его в разделе «Экран блокировки» Android, затем включи блокировку приложения.")
                .setPositiveButton("Открыть настройки") { _, _ ->
                    openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
                }
                .setNegativeButton("Позже", null)
                .show()
            showTab(TAB_CONSOLE)
            return
        }
        appLockEnabled = true
        preferences.edit().putBoolean(KEY_APP_LOCK_ENABLED, true).apply()
        appLocked = true
        saveHistory("Защита приложения", "Блокировка Shield Protect", "Включена", "При выходе из приложения потребуется системная проверка личности.")
        showAppLockScreen()
    }

    private fun disableAppLock() {
        appLockEnabled = false
        appLocked = false
        preferences.edit().putBoolean(KEY_APP_LOCK_ENABLED, false).apply()
        saveHistory("Защита приложения", "Блокировка Shield Protect", "Отключена", "Системная блокировка экрана телефона остаётся без изменений.")
        showTab(TAB_CONSOLE)
    }

    private fun buildSecureVault(page: LinearLayout) {
        buildHeader(page, "Зашифрованное личное хранилище")
        page.addView(space(20))
        page.addView(text("ЛОКАЛЬНАЯ ЗАЩИТА ФАЙЛОВ", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Только с подтверждением личности", 22f, UI_TEXT, true))
        page.addView(space(8))
        page.addView(text(
            "Добавленные документы шифруются AES-256-GCM. Ключ хранится в Android Keystore и доступен после системной аутентификации. Имена файлов тоже находятся внутри зашифрованных данных.",
            12f, UI_MUTED
        ))
        page.addView(space(12))

        val ready = canAuthenticateUser()
        page.addView(messageCard(
            if (ready) "СИСТЕМНАЯ АУТЕНТИФИКАЦИЯ ДОСТУПНА" else "НУЖНА БЛОКИРОВКА ТЕЛЕФОНА",
            if (ready) "Для шифрования и расшифровки используется сильная биометрия или PIN, пароль либо графический ключ устройства."
            else "Настрой PIN, пароль или графический ключ в Android. Без этого закрытое хранилище не будет открывать и сохранять файлы."
        ))
        page.addView(actionButton("Добавить файл в защищённое хранилище", true) {
            if (ready) chooseVaultImport() else openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        page.addView(space(14))

        val entries = try {
            secureVault.listEntries()
        } catch (error: Exception) {
            page.addView(messageCard("Ошибка хранилища", error.message ?: "Не удалось прочитать список файлов."))
            emptyList()
        }
        sectionHeading(page, "Защищённые файлы", entries.size.toString())
        if (entries.isEmpty()) {
            emptyState(page, "▤", "Хранилище пока пустое", "Выбери файл, чтобы зашифровать его копию. Исходный файл останется на своём месте.")
        } else {
            entries.forEachIndexed { index, entry ->
                val item = card()
                item.addView(text("ЛИЧНЫЙ ФАЙЛ " + (index + 1), 9.5f, UI_ACCENT, true))
                item.addView(space(4))
                item.addView(text(
                    formatBytes(entry.encryptedBytes) + " · " + formatDate(entry.modifiedAt),
                    11f, UI_TEXT
                ))
                item.addView(space(8))
                val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                actions.addView(smallButton("Расшифровать и сохранить") {
                    exportVaultEntry(entry.id)
                }, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(5) })
                actions.addView(smallButton("Удалить") {
                    authenticateUser(
                        "Удалить личный файл",
                        "Подтверди личность перед удалением зашифрованной копии",
                        onSuccess = {
                            AlertDialog.Builder(this)
                                .setTitle("Удалить защищённый файл?")
                                .setMessage("Зашифрованная копия будет удалена без возможности восстановления. Исходный файл не затрагивается.")
                                .setNegativeButton("Отмена", null)
                                .setPositiveButton("Удалить") { _, _ ->
                                    try {
                                        secureVault.delete(entry.id)
                                        saveHistory("Защищённое хранилище", "Удаление личного файла", "Удалено", "Удалена только зашифрованная копия.")
                                        showTab(TAB_VAULT)
                                    } catch (error: Exception) {
                                        AlertDialog.Builder(this)
                                            .setMessage(error.message ?: "Не удалось удалить файл.")
                                            .setPositiveButton("ОК", null)
                                            .show()
                                    }
                                }
                                .show()
                        },
                        onError = { message ->
                            saveHistory("Защищённое хранилище", "Удаление личного файла", "Не подтверждено", "")
                            AlertDialog.Builder(this)
                                .setMessage("Файл не удалён. " + message)
                                .setPositiveButton("ОК", null)
                                .show()
                        }
                    )
                }, LinearLayout.LayoutParams(0, -2, 1f).apply { leftMargin = dp(5) })
                item.addView(actions)
                page.addView(item)
            }
        }

        page.addView(space(10))
        page.addView(messageCard(
            "ВАЖНО ПЕРЕД ИСПОЛЬЗОВАНИЕМ",
            "Хранилище сохраняет зашифрованные копии внутри приватной области Shield Protect и не включает их в резервное копирование Android. При удалении приложения или потере ключа Keystore восстановить содержимое может быть невозможно. Сначала проверь сохранность оригинала; не удаляй его, пока не убедишься, что копия открывается."
        ))
    }

    private fun chooseVaultImport() {
        if (isBusy || appLocked) return
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        externalPickerActive = true
        startActivityForResult(intent, REQUEST_VAULT_IMPORT)
    }

    private fun beginVaultImport(uri: Uri) {
        val name = queryDisplayName(uri)
        try {
            secureVault.ensureKeyAvailable()
        } catch (error: Exception) {
            showVaultError("Не удалось подготовить шифрование", error)
            return
        }

        authenticateUser(
            "Сохранить файл в защищённом хранилище",
            "Подтверди личность, чтобы зашифровать выбранный файл",
            onSuccess = {
                try {
                    // The keystore key has a short authentication window. Create
                    // the Cipher immediately after the system prompt succeeds.
                    val cipher = secureVault.createEncryptionCipher()
                    setBusy(true)
                    thread(name = "shield-vault-encrypt") {
                        try {
                            val input = contentResolver.openInputStream(uri)
                                ?: throw IllegalArgumentException("Не удалось открыть исходный файл.")
                            val entry = secureVault.encrypt(input, name, cipher)
                            runOnUiThread {
                                setBusy(false)
                                saveHistory(
                                    "Защищённое хранилище",
                                    "Добавление личного файла",
                                    "Успешно зашифровано",
                                    "Размер зашифрованной копии: " + formatBytes(entry.encryptedBytes)
                                )
                                showTab(TAB_VAULT)
                            }
                        } catch (error: Exception) {
                            runOnUiThread {
                                setBusy(false)
                                showVaultError("Не удалось зашифровать файл", error)
                            }
                        }
                    }
                    showTab(currentTab)
                } catch (error: Exception) {
                    showVaultError("Не удалось открыть ключ шифрования", error)
                }
            },
            onError = { message ->
                saveHistory("Защищённое хранилище", "Добавление личного файла", "Отменено или не подтверждено", "")
                AlertDialog.Builder(this)
                    .setMessage("Файл не был сохранён. " + message)
                    .setPositiveButton("ОК", null)
                    .show()
            }
        )
    }

    private fun exportVaultEntry(id: String) {
        if (isBusy || appLocked) return
        authenticateUser(
            "Открыть личный файл",
            "Подтверди личность для расшифровки файла",
            onSuccess = {
                try {
                    val cipher = secureVault.createDecryptionCipher(id)
                    setBusy(true)
                    thread(name = "shield-vault-decrypt") {
                        try {
                            val result = secureVault.decryptToCache(id, cipher, cacheDir)
                            runOnUiThread {
                                setBusy(false)
                                pendingVaultExportFile?.delete()
                                pendingVaultExportFile = result.file
                                pendingVaultExportName = result.displayName
                                val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                                    addCategory(Intent.CATEGORY_OPENABLE)
                                    type = "application/octet-stream"
                                    putExtra(Intent.EXTRA_TITLE, result.displayName)
                                }
                                externalPickerActive = true
                                startActivityForResult(intent, REQUEST_VAULT_EXPORT)
                                saveHistory("Защищённое хранилище", "Расшифровка личного файла", "Подтверждена", "Файл подготовлен во временном закрытом каталоге для выбора места сохранения.")
                            }
                        } catch (error: Exception) {
                            runOnUiThread {
                                setBusy(false)
                                showVaultError("Не удалось расшифровать файл", error)
                            }
                        }
                    }
                } catch (error: Exception) {
                    showVaultError("Не удалось открыть ключ расшифровки", error)
                }
            },
            onError = { message ->
                saveHistory("Защищённое хранилище", "Попытка расшифровки", "Не подтверждена", "")
                AlertDialog.Builder(this)
                    .setMessage("Файл остался зашифрованным. " + message)
                    .setPositiveButton("ОК", null)
                    .show()
            }
        )
    }

    private fun exportVaultFileToUri(uri: Uri, source: File) {
        thread(name = "shield-vault-export") {
            try {
                val output = contentResolver.openOutputStream(uri)
                    ?: throw IllegalStateException("Не удалось открыть выбранное место сохранения.")
                source.inputStream().use { input ->
                    output.use { target -> input.copyTo(target) }
                }
                runOnUiThread {
                    saveHistory("Защищённое хранилище", "Экспорт личного файла", "Сохранено через системный диалог", "Временная расшифрованная копия удаляется после экспорта.")
                    AlertDialog.Builder(this)
                        .setTitle("Файл сохранён")
                        .setMessage("Копия сохранена в выбранное место. Помни: после экспорта файл уже не зашифрован хранилищем Shield Protect.")
                        .setPositiveButton("ОК") { _, _ -> showTab(TAB_VAULT) }
                        .show()
                }
            } catch (error: Exception) {
                runOnUiThread { showVaultError("Не удалось сохранить файл", error) }
            } finally {
                source.delete()
                pendingVaultExportFile = null
            }
        }
    }

    private fun showVaultError(title: String, error: Exception) {
        setBusy(false)
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(error.message ?: "Операция завершилась ошибкой. Исходные данные не изменялись.")
            .setPositiveButton("Открыть хранилище") { _, _ -> showTab(TAB_VAULT) }
            .setNegativeButton("Закрыть", null)
            .show()
    }

    private fun buildPrivacyConsole(page: LinearLayout) {
        buildHeader(page, "Локальная консоль приватности")
        page.addView(space(20))
        page.addView(text("МОНИТОРИНГ ПРИВАТНОСТИ", 10f, UI_ACCENT, true))
        page.addView(space(5))
        page.addView(text("Консоль защиты", 25f, UI_TEXT, true))
        page.addView(space(8))
        page.addView(text(
            "Локальные предупреждения о личных EXIF-данных в фото, которые ты сам выбираешь для проверки.",
            12f, UI_MUTED
        ))
        page.addView(space(14))

        val settings = card()
        settings.addView(text("Оповещения", 14f, UI_TEXT, true))
        settings.addView(space(5))
        settings.addView(text(
            "Уведомлять, если в выбранном JPEG обнаружены чувствительные EXIF-поля.",
            11f, UI_MUTED
        ))
        settings.addView(space(8))
        val alertSwitch = Switch(this).apply {
            text = "Включить push-уведомления"
            textSize = 12f
            setTextColor(UI_TEXT)
            isChecked = preferences.getBoolean(KEY_PRIVACY_ALERTS_ENABLED, true)
            setOnCheckedChangeListener { _, checked ->
                preferences.edit().putBoolean(KEY_PRIVACY_ALERTS_ENABLED, checked).apply()
            }
        }
        settings.addView(alertSwitch)
        settings.addView(space(7))
        settings.addView(smallButton("Настройки уведомлений") {
            if (!hasNotificationRuntimePermission()) {
                requestNotificationAccess(REQUEST_APP_NOTIFICATIONS)
            } else {
                openNotificationSettings()
            }
        }, fullWidth())
        page.addView(settings)

        page.addView(space(10))
        val appLockCard = card()
        appLockCard.addView(text("Блокировка Shield Protect", 14f, UI_TEXT, true))
        appLockCard.addView(space(5))
        appLockCard.addView(text(
            "При сворачивании приложения экран закрывается. Для возврата потребуется системный PIN, пароль, графический ключ или сильная биометрия.",
            11f, UI_MUTED
        ))
        appLockCard.addView(space(8))
        val appLockSwitch = Switch(this).apply {
            text = "Требовать проверку личности"
            textSize = 12f
            setTextColor(UI_TEXT)
            isChecked = appLockEnabled
            setOnCheckedChangeListener { _, checked ->
                if (checked && !appLockEnabled) enableAppLock()
                else if (!checked && appLockEnabled) disableAppLock()
            }
        }
        appLockCard.addView(appLockSwitch)
        appLockCard.addView(space(5))
        appLockCard.addView(text(
            "Защита снимков экрана включена для всего интерфейса Shield Protect.",
            10.5f, UI_MUTED
        ))
        page.addView(appLockCard)

        page.addView(space(8))
        addQuickAction(
            page, "▤", "Защищённое хранилище",
            "Зашифрованные копии личных документов и файлов"
        ) { showTab(TAB_VAULT) }

        page.addView(space(8))
        page.addView(actionButton("Проверить JPEG перед публикацией", true) {
            chooseSafePhoto()
        }, fullWidth())

        page.addView(space(13))
        sectionHeading(page, "События", "Локальный журнал")
        val events = historyEntries().filter { it.category == "Приватность" }.take(12)
        val terminal = TextView(this).apply {
            typeface = Typeface.MONOSPACE
            textSize = 10.5f
            setTextColor(0xFF8FE5DB.toInt())
            setPadding(dp(13), dp(13), dp(13), dp(13))
            background = rounded(0xFF06131E.toInt(), UI_BORDER, 15)
            text = if (events.isEmpty()) {
                "> Консоль готова. Событий пока нет."
            } else {
                events.joinToString("\n") { entry ->
                    "> ${formatDate(entry.time)} | ${entry.outcome}"
                }
            }
        }
        page.addView(terminal, fullWidth())
        page.addView(space(10))
        page.addView(messageCard(
            "ВАЖНО: ЧТО МОЖЕТ ОБНАРУЖИТЬ КОНСОЛЬ",
            "Она предупреждает о метаданных в фото, выбранном внутри Shield Protect. Android не сообщает обычному приложению, что другой человек пытается опубликовать твои данные в соцсети или на сайте. Консоль не следит за чужими аккаунтами и не сканирует интернет."
        ))
        page.addView(space(8))
        page.addView(text(
            "Журнал хранится только на устройстве. Точные координаты и значения метаданных в уведомления не добавляются.",
            10.5f, UI_MUTED
        ))
    }

    private fun inspectSelectedFile(uri: Uri) {
        if (isBusy) return
        setBusy(true)
        thread(name = "shield-file-audit") {
            var stagingForCleanup: File? = null
            try {
                val tempFile = File.createTempFile("shield-pending-", ".bin", cacheDir)
                stagingForCleanup = tempFile
                val input = contentResolver.openInputStream(uri)
                    ?: throw IllegalArgumentException("Не удалось открыть выбранный файл")
                input.use { source ->
                    FileOutputStream(tempFile).use { output ->
                        val buffer = ByteArray(32 * 1024)
                        var total = 0L
                        while (true) {
                            val count = source.read(buffer)
                            if (count < 0) break
                            total += count
                            require(total <= MAX_FILE_BYTES) { "Файл больше 150 МБ. Выбери файл меньшего размера." }
                            output.write(buffer, 0, count)
                        }
                    }
                }

                val fileName = queryDisplayName(uri)
                val size = tempFile.length()
                val hash = sha256(tempFile)
                val detectedType = detectFileType(tempFile, fileName)
                val flags = PackageManager.GET_PERMISSIONS or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_ACTIVITIES or
                    PackageManager.GET_RECEIVERS or
                    PackageManager.GET_PROVIDERS or
                    PackageManager.GET_SIGNING_CERTIFICATES
                val parsed = packageManager.getPackageArchiveInfo(tempFile.absolutePath, flags)

                val report: FileReport
                if (parsed != null) {
                    val appInfo = parsed.applicationInfo
                    val label = if (appInfo != null) {
                        appInfo.sourceDir = tempFile.absolutePath
                        appInfo.publicSourceDir = tempFile.absolutePath
                        try { appInfo.loadLabel(packageManager).toString() } catch (_: Exception) {
                            parsed.packageName ?: fileName
                        }
                    } else parsed.packageName ?: fileName

                    val requested = parsed.requestedPermissions?.toSet() ?: emptySet()
                    val services = parsed.services ?: emptyArray()
                    val accessibility = services.any {
                        it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
                    }
                    val deviceAdmin = services.any {
                        it.permission == "android.permission.BIND_DEVICE_ADMIN"
                    }
                    val overlay = "android.permission.SYSTEM_ALERT_WINDOW" in requested
                    val canInstallPackages = "android.permission.REQUEST_INSTALL_PACKAGES" in requested
                    val smsGroup = "android.permission.READ_SMS" in requested &&
                        "android.permission.SEND_SMS" in requested
                    val sensitive = requested.mapNotNull { sensitivePermissions[it] }.distinct()
                    val exportedCount =
                        (parsed.activities?.count { it.exported == true } ?: 0) +
                        (parsed.receivers?.count { it.exported == true } ?: 0) +
                        (parsed.services?.count { it.exported == true } ?: 0) +
                        (parsed.providers?.count { it.exported == true } ?: 0)

                    val signerDigests = try {
                        val signing = parsed.signingInfo
                        val signatures = if (signing == null) emptyArray()
                        else if (signing.hasMultipleSigners()) signing.apkContentsSigners
                        else signing.signingCertificateHistory
                        signatures.map { sig ->
                            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
                                .joinToString("") { b -> "%02X".format(b) }
                        }.distinct()
                    } catch (_: Exception) { emptyList() }

                    val reasons = mutableListOf<String>()
                    var score = 0
                    if (sensitive.isNotEmpty()) {
                        reasons.add("Запрошенные чувствительные разрешения: " + sensitive.joinToString(", "))
                    }
                    if (accessibility) reasons.add("Объявлена служба специальных возможностей")
                    if (deviceAdmin) reasons.add("Объявлена служба администратора устройства")
                    if (overlay) reasons.add("Запрошено отображение поверх других приложений")
                    if (canInstallPackages) reasons.add("Запрошена возможность установки других APK")

                    if (accessibility && overlay && canInstallPackages) {
                        reasons.add("Сочетание Accessibility + overlay + установка APK")
                        score += 9
                    }
                    if (accessibility && smsGroup && canInstallPackages) {
                        reasons.add("Сочетание доступа к SMS, Accessibility и установки APK")
                        score += 9
                    }
                    if (deviceAdmin && overlay && canInstallPackages) {
                        reasons.add("Сочетание прав администратора, overlay и установки APK")
                        score += 8
                    }
                    if (appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                        reasons.add("APK помечен как отладочный")
                        score += 2
                    }
                    if (appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_TEST_ONLY) != 0) {
                        reasons.add("APK помечен как тестовый")
                        score += 1
                    }
                    if (exportedCount > 12) {
                        reasons.add("Много экспортируемых компонентов ($exportedCount); проверь назначение")
                        score += 1
                    }

                    val mlPrediction = PermissionMlModel.get(this)?.predict(requested)
                    if (mlPrediction != null) {
                        reasons.add(
                            "ML-модель разрешений: ${mlPrediction.scorePercent}/100 " +
                                "(порог предупреждения ${mlPrediction.thresholdPercent}/100). " +
                                "Это оценка по манифесту, а не подтверждение вредоносности."
                        )
                        if (mlPrediction.aboveThreshold) score = maxOf(score, 8)
                    }

                    val knownHashMatch = hash.uppercase(Locale.ROOT) in knownMaliciousSha256
                    if (knownHashMatch) {
                        reasons.add("SHA-256 совпал с локальным списком известных вредоносных файлов")
                        score = 100
                    }

                    val risk = when {
                        knownHashMatch || score >= 8 -> "Высокий индикатор"
                        score >= 4 -> "Повышенное внимание"
                        score >= 1 -> "Низкий индикатор"
                        else -> "Явных индикаторов не найдено"
                    }
                    report = FileReport(
                        label = label,
                        fileName = fileName,
                        packageName = parsed.packageName ?: "Неизвестный пакет",
                        version = parsed.versionName ?: "не указана",
                        sha256 = hash,
                        signers = signerDigests,
                        reasons = reasons,
                        score = score,
                        risk = risk,
                        exportedComponents = exportedCount,
                        knownHashMatch = knownHashMatch,
                        detectedType = "Android APK",
                        sizeBytes = size,
                        isApk = true
                    )
                } else {
                    val extension = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
                    val executable = detectedType.contains("исполняемый", ignoreCase = true) ||
                        extension in setOf("exe", "dll", "so", "dex", "jar", "sh", "bat", "cmd", "ps1", "vbs", "js")
                    val knownHashMatch = hash.uppercase(Locale.ROOT) in knownMaliciousSha256
                    val reasons = mutableListOf<String>()
                    if (executable) {
                        reasons.add("Файл имеет исполняемый или сценарный формат. Сам по себе этот формат не означает заражение.")
                    }
                    if (knownHashMatch) reasons.add("SHA-256 совпал с локальным списком известных вредоносных файлов")
                    report = FileReport(
                        label = fileName,
                        fileName = fileName,
                        packageName = "Не является распознанным APK",
                        version = "—",
                        sha256 = hash,
                        signers = emptyList(),
                        reasons = reasons,
                        score = if (knownHashMatch) 100 else if (executable) 1 else 0,
                        risk = if (knownHashMatch) "Высокий индикатор" else if (executable) "Требует осторожности" else "Формат и хеш проверены",
                        exportedComponents = 0,
                        knownHashMatch = knownHashMatch,
                        detectedType = detectedType,
                        sizeBytes = size,
                        isApk = false
                    )
                }

                runOnUiThread {
                    pendingSelectedFile?.delete()
                    pendingSelectedFile = tempFile
                    pendingSelectedFileName = fileName
                    stagingForCleanup = null
                    lastFileReport = report
                    isBusy = false
                    saveHistory(
                        "Файл",
                        report.fileName,
                        "Тип: ${report.detectedType} · ${report.risk}",
                        "SHA-256: ${report.sha256}"
                    )
                    showTab(TAB_SCANNER)
                }
            } catch (e: Exception) {
                stagingForCleanup?.delete()
                runOnUiThread {
                    isBusy = false
                    saveHistory("Ошибка", "Проверка файла", "Не завершена", e.message ?: "Неизвестная ошибка")
                    AlertDialog.Builder(this)
                        .setTitle("Не удалось проверить файл")
                        .setMessage(e.message ?: "Файл недоступен или имеет неподдерживаемый формат.")
                        .setPositiveButton("Понятно", null)
                        .show()
                    showTab(TAB_SCANNER)
                }
            }
        }
        showTab(TAB_SCANNER)
    }

    private fun queryDisplayName(uri: Uri): String {
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            } ?: (uri.lastPathSegment ?: "selected-file")
        } catch (_: Exception) {
            uri.lastPathSegment ?: "selected-file"
        }
    }

    private fun detectFileType(file: File, fileName: String): String {
        val header = ByteArray(16)
        val count = file.inputStream().use { it.read(header) }
        fun has(vararg bytes: Int): Boolean =
            count >= bytes.size && bytes.indices.all { (header[it].toInt() and 0xFF) == bytes[it] }

        return when {
            has(0x25, 0x50, 0x44, 0x46) -> "PDF-документ"
            has(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) -> "PNG-изображение"
            has(0xFF, 0xD8, 0xFF) -> "JPEG-изображение"
            has(0x47, 0x49, 0x46, 0x38) -> "GIF-изображение"
            has(0x4D, 0x5A) -> "Windows PE / исполняемый файл"
            has(0x7F, 0x45, 0x4C, 0x46) -> "ELF / исполняемый файл"
            count >= 4 && header[0] == 'd'.code.toByte() &&
                header[1] == 'e'.code.toByte() && header[2] == 'x'.code.toByte() -> "Dalvik DEX / исполняемый байткод"
            has(0x50, 0x4B, 0x03, 0x04) -> "ZIP-архив"
            count >= 4 && header[0] == 'R'.code.toByte() &&
                header[1] == 'I'.code.toByte() && header[2] == 'F'.code.toByte() &&
                header[3] == 'F'.code.toByte() -> "RIFF-медиафайл"
            else -> {
                val extension = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
                when (extension) {
                    "txt" -> "Текстовый файл"
                    "apk" -> "Файл с расширением APK, но формат не распознан"
                    "zip" -> "ZIP-архив или контейнер"
                    "mp4" -> "Видео MP4 или контейнер"
                    "mp3" -> "Аудиофайл MP3"
                    "json" -> "JSON-файл"
                    "xml" -> "XML-файл"
                    else -> if (extension.isBlank()) "Неизвестный формат" else "Файл .$extension"
                }
            }
        }
    }

    private fun formatBytes(size: Long): String = when {
        size >= 1024L * 1024L -> String.format(Locale.getDefault(), "%.2f МБ", size / (1024.0 * 1024.0))
        size >= 1024L -> String.format(Locale.getDefault(), "%.1f КБ", size / 1024.0)
        else -> "$size Б"
    }

    private fun selectedFileReportCard(report: FileReport, canQuarantine: Boolean): LinearLayout {
        val box = card()
        val tone = when {
            report.knownHashMatch || report.score >= 8 -> 0xFFFF7777.toInt()
            report.score >= 4 -> 0xFFFFC078.toInt()
            report.score >= 1 -> 0xFF8CCBFF.toInt()
            else -> 0xFF8EE6C7.toInt()
        }
        box.addView(text("ОЦЕНКА: ${report.risk.uppercase(Locale.getDefault())}", 11f, tone, true))
        box.addView(space(7))
        box.addView(text(report.fileName, 15f, Color.WHITE, true))
        box.addView(space(4))
        box.addView(text(
            "Формат: ${report.detectedType}\nРазмер: ${formatBytes(report.sizeBytes)}",
            11f, 0xFF9FB5CB.toInt()
        ))
        if (report.isApk) {
            box.addView(space(5))
            box.addView(text(
                "Пакет: ${report.packageName}\nВерсия: ${report.version}",
                11f, 0xFF9FB5CB.toInt()
            ))
        }
        box.addView(space(9))
        box.addView(text("SHA-256", 11f, 0xFF8FAAC6.toInt(), true))
        box.addView(text(report.sha256, 10.5f, 0xFFD0DFEF.toInt()))
        if (report.isApk) {
            box.addView(space(8))
            box.addView(text("Сертификат подписи APK", 11f, 0xFF8FAAC6.toInt(), true))
            box.addView(text(
                if (report.signers.isEmpty()) "Сведения о подписи недоступны"
                else report.signers.joinToString("\n\n"),
                10.5f, 0xFFD0DFEF.toInt()
            ))
            box.addView(space(8))
            box.addView(text("Экспортируемые компоненты: ${report.exportedComponents}", 10.5f, 0xFF9FB5CB.toInt()))
        }
        box.addView(space(8))
        box.addView(text("Результат статического анализа", 11f, 0xFF8FAAC6.toInt(), true))
        box.addView(text(
            if (report.reasons.isEmpty()) "В рамках ограниченной проверки явные индикаторы не найдены."
            else report.reasons.joinToString("\n") { "•  " + it },
            12f, 0xFFD0DFEF.toInt()
        ))
        box.addView(space(7))
        box.addView(text(
            "Встроенная база подтверждённых SHA-256 пока не содержит проверенных записей. Анализ не гарантирует обнаружение всех угроз и не доказывает безопасность файла.",
            10.5f, 0xFF9FB5CB.toInt()
        ))
        if (canQuarantine) {
            box.addView(space(10))
            box.addView(actionButton("▣   Поместить копию в карантин", false) {
                quarantinePendingFile()
            }, fullWidth())
        }
        return box
    }

    private fun quarantinePendingFile() {
        val source = pendingSelectedFile
        val report = lastFileReport
        if (source == null || !source.exists() || report == null) {
            showTab(TAB_QUARANTINE)
            return
        }
        try {
            val dir = quarantineDirectory()
            if (!dir.exists() && !dir.mkdirs()) throw IllegalStateException("Не удалось создать папку карантина")
            val id = UUID.randomUUID().toString()
            val storedName = "$id.qtn"
            source.copyTo(File(dir, storedName), overwrite = false)
            val entries = quarantineEntries().toMutableList()
            entries.add(0, QuarantineEntry(
                id = id,
                originalName = pendingSelectedFileName,
                packageName = if (report.isApk) report.packageName else report.detectedType,
                sha256 = report.sha256,
                createdAt = System.currentTimeMillis(),
                storedFile = storedName
            ))
            writeQuarantineEntries(entries)
            source.delete()
            pendingSelectedFile = null
            saveHistory("Карантин", pendingSelectedFileName, "Копия сохранена в закрытой папке приложения", report.sha256)
            AlertDialog.Builder(this)
                .setTitle("Копия помещена в карантин")
                .setMessage("Копия файла сохранена в закрытой папке Shield Protect. Исходный файл не удалён. Карантин приложения не отключает уже установленную программу.")
                .setPositiveButton("Открыть карантин") { _, _ -> showTab(TAB_QUARANTINE) }
                .setNegativeButton("Готово") { _, _ -> showTab(TAB_SCANNER) }
                .show()
        } catch (e: Exception) {
            AlertDialog.Builder(this)
                .setTitle("Не удалось поместить файл в карантин")
                .setMessage(e.message ?: "Ошибка копирования.")
                .setPositiveButton("ОК", null)
                .show()
        }
    }

    private fun quarantineDirectory(): File = File(filesDir, "quarantine")

    private fun quarantineFile(entry: QuarantineEntry): File {
        val storedName = entry.storedFile.ifBlank { entry.id + ".apk" }
        return File(quarantineDirectory(), storedName)
    }

    private fun quarantineEntries(): List<QuarantineEntry> {
        val array = try { JSONArray(preferences.getString(KEY_QUARANTINE, "[]")) } catch (_: Exception) {
            JSONArray()
        }
        val results = mutableListOf<QuarantineEntry>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val entry = QuarantineEntry(
                id = obj.optString("id"),
                originalName = obj.optString("name"),
                packageName = obj.optString("package"),
                sha256 = obj.optString("sha256"),
                createdAt = obj.optLong("createdAt"),
                storedFile = obj.optString("storedFile")
            )
            if (quarantineFile(entry).exists()) results.add(entry)
        }
        return results
    }

    private fun writeQuarantineEntries(entries: List<QuarantineEntry>) {
        val array = JSONArray()
        entries.forEach { entry ->
            array.put(JSONObject().apply {
                put("id", entry.id)
                put("name", entry.originalName)
                put("package", entry.packageName)
                put("sha256", entry.sha256)
                put("createdAt", entry.createdAt)
                put("storedFile", entry.storedFile)
            })
        }
        preferences.edit().putString(KEY_QUARANTINE, array.toString()).apply()
    }

    private fun quarantineCard(entry: QuarantineEntry): LinearLayout {
        val box = card()
        box.addView(text(entry.originalName, 14f, Color.WHITE, true))
        box.addView(space(4))
        box.addView(text(
            "Тип: ${entry.packageName}\nДобавлен: ${formatDate(entry.createdAt)}",
            10.5f, 0xFF9FB5CB.toInt()
        ))
        box.addView(space(7))
        box.addView(text("SHA-256: ${entry.sha256}", 10f, 0xFFD0DFEF.toInt()))
        box.addView(space(9))
        box.addView(smallButton("Экспортировать копию") {
            exportQuarantinedFile(entry)
        }, fullWidth())
        box.addView(space(5))
        box.addView(smallButton("Удалить из карантина") {
            AlertDialog.Builder(this)
                .setTitle("Удалить копию?")
                .setMessage("Файл будет безвозвратно удалён из карантина Shield Protect. Исходный файл не затрагивается.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Удалить") { _, _ ->
                    quarantineFile(entry).delete()
                    writeQuarantineEntries(quarantineEntries().filterNot { it.id == entry.id })
                    saveHistory("Карантин", entry.originalName, "Копия удалена", entry.sha256)
                    showTab(TAB_QUARANTINE)
                }
                .show()
        }, fullWidth())
        return box
    }

    private fun exportQuarantinedFile(entry: QuarantineEntry) {
        val file = quarantineFile(entry)
        if (!file.exists()) {
            showTab(TAB_QUARANTINE)
            return
        }
        pendingExportFile = file
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, entry.originalName)
        }
        externalPickerActive = true
        startActivityForResult(intent, REQUEST_EXPORT)
    }

    private fun exportQuarantinedFile(uri: Uri) {
        val source = pendingExportFile
        pendingExportFile = null
        if (source == null || !source.exists()) return
        thread(name = "shield-quarantine-export") {
            try {
                val output = contentResolver.openOutputStream(uri)
                    ?: throw IllegalStateException("Не удалось открыть место сохранения")
                output.use { target -> source.inputStream().use { input -> input.copyTo(target) } }
                runOnUiThread {
                    saveHistory("Карантин", source.name, "Копия экспортирована через системный диалог", "")
                    AlertDialog.Builder(this)
                        .setTitle("Файл сохранён")
                        .setMessage("Копия экспортирована через системный диалог. Экспорт не устанавливает и не запускает файл.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    AlertDialog.Builder(this)
                        .setTitle("Не удалось экспортировать файл")
                        .setMessage(e.message ?: "Ошибка сохранения.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            }
        }
    }

    private fun saveHistory(category: String, title: String, outcome: String, details: String) {
        val entries = historyEntries().toMutableList()
        entries.add(0, HistoryEntry(System.currentTimeMillis(), category, title, outcome, details))
        val array = JSONArray()
        entries.take(MAX_HISTORY).forEach { entry ->
            array.put(JSONObject().apply {
                put("time", entry.time)
                put("category", entry.category)
                put("title", entry.title)
                put("outcome", entry.outcome)
                put("details", entry.details)
            })
        }
        preferences.edit().putString(KEY_HISTORY, array.toString()).apply()
    }

    private fun historyEntries(): List<HistoryEntry> {
        val array = try { JSONArray(preferences.getString(KEY_HISTORY, "[]")) } catch (_: Exception) {
            JSONArray()
        }
        val result = mutableListOf<HistoryEntry>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            result.add(HistoryEntry(
                obj.optLong("time"),
                obj.optString("category"),
                obj.optString("title"),
                obj.optString("outcome"),
                obj.optString("details")
            ))
        }
        return result
    }

    private fun historyCard(entry: HistoryEntry): LinearLayout {
        val box = card()
        box.addView(text(entry.category.uppercase(Locale.getDefault()) + " · " + formatDate(entry.time),
            9.5f, UI_ACCENT, true))
        box.addView(space(5))
        box.addView(text(entry.title, 14f, UI_TEXT, true))
        box.addView(space(4))
        box.addView(text(entry.outcome, 12f, UI_TEXT))
        if (entry.details.isNotBlank()) {
            box.addView(space(5))
            box.addView(text(entry.details, 10.5f, UI_MUTED))
        }
        return box
    }

    private fun statCard(label: String, value: String, footer: String): Pair<LinearLayout, TextView> {
        val box = card()
        box.addView(text(label, 9.5f, UI_MUTED, true))
        box.addView(space(5))
        val number = text(value, 25f, UI_TEXT, true)
        box.addView(number)
        box.addView(space(3))
        box.addView(text(footer, 10f, UI_MUTED))
        return Pair(box, number)
    }

    private fun progressCard(label: String): LinearLayout {
        val box = card()
        box.addView(text(label, 12f, UI_TEXT, true))
        box.addView(space(8))
        box.addView(ProgressBar(this).apply {
            isIndeterminate = true
            indeterminateTintList = android.content.res.ColorStateList.valueOf(UI_ACCENT)
        })
        return box
    }

    private fun setBusy(value: Boolean) {
        isBusy = value
        updateNavigation()
    }

    private fun actionButton(label: String, primary: Boolean, onClick: () -> Unit): Button {
        return Button(this).apply {
            text = label
            isAllCaps = false
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (primary) Color.WHITE else UI_TEXT)
            minHeight = dp(49)
            background = rounded(
                if (primary) UI_ACCENT_DEEP else UI_BUTTON,
                if (primary) UI_ACCENT_STROKE else UI_BORDER,
                14
            )
            setPadding(dp(12), dp(7), dp(12), dp(7))
            isEnabled = !isBusy
            setOnClickListener { onClick() }
        }
    }

    private fun smallButton(label: String, onClick: () -> Unit): Button =
        smallButton(label, null, onClick)

    private fun smallButton(
        label: String,
        params: LinearLayout.LayoutParams?,
        onClick: () -> Unit
    ): Button {
        val button = Button(this).apply {
            text = label
            isAllCaps = false
            textSize = 10.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(UI_ACCENT)
            minHeight = dp(38)
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 12)
            setOnClickListener { onClick() }
        }
        if (params != null) button.layoutParams = params
        return button
    }

    private fun messageCard(title: String, body: String): LinearLayout {
        val box = card()
        box.addView(text(title, 13f, UI_TEXT, true))
        box.addView(space(6))
        box.addView(text(body, 11.5f, UI_MUTED))
        return box
    }

    private fun card(): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(15), dp(14), dp(15), dp(14))
            background = rounded(UI_SURFACE, UI_BORDER, 18)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { bottomMargin = dp(9) }
        }

    private fun text(value: String, size: Float, color: Int, bold: Boolean = false): TextView =
        TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) typeface = Typeface.DEFAULT_BOLD
            setLineSpacing(dp(2).toFloat(), 1f)
        }

    private fun rounded(fill: Int, stroke: Int, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radiusDp).toFloat()
            if (stroke != 0) setStroke(dp(1), stroke)
        }

    private fun space(heightDp: Int): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, dp(heightDp))
    }

    private fun fullWidth(): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        )

    private fun formatDate(time: Long): String =
        SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(time))

    private fun sha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().buffered().use { input ->
            val buffer = ByteArray(16 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return digest.digest().joinToString("") { b -> "%02X".format(b) }
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private data class AppFinding(
        val label: String,
        val packageName: String,
        val reasons: List<String>,
        val score: Int
    )

    private data class FileReport(
        val label: String,
        val fileName: String,
        val packageName: String,
        val version: String,
        val sha256: String,
        val signers: List<String>,
        val reasons: List<String>,
        val score: Int,
        val risk: String,
        val exportedComponents: Int,
        val knownHashMatch: Boolean,
        val detectedType: String,
        val sizeBytes: Long,
        val isApk: Boolean
    )

    private data class QuarantineEntry(
        val id: String,
        val originalName: String,
        val packageName: String,
        val sha256: String,
        val createdAt: Long,
        val storedFile: String = ""
    )

    private data class HistoryEntry(
        val time: Long,
        val category: String,
        val title: String,
        val outcome: String,
        val details: String
    )

    private val UI_BACKGROUND = Color.rgb(7, 18, 32)
    private val UI_NAV = Color.rgb(9, 25, 43)
    private val UI_SURFACE = Color.rgb(13, 31, 51)
    private val UI_NAV_SELECTED = Color.rgb(21, 58, 88)
    private val UI_BUTTON = Color.rgb(19, 47, 72)
    private val UI_ACCENT_CONTAINER = Color.rgb(17, 58, 84)
    private val UI_ACCENT_DEEP = Color.rgb(10, 106, 157)
    private val UI_ACCENT_STROKE = Color.rgb(46, 135, 183)
    private val UI_BORDER = Color.rgb(30, 58, 82)
    private val UI_ACCENT = Color.rgb(87, 199, 236)
    private val UI_TEXT = Color.rgb(239, 246, 252)
    private val UI_MUTED = Color.rgb(154, 177, 198)

    companion object {
        private const val TAB_HOME = "home"
        private const val TAB_SCANNER = "scanner"
        private const val TAB_INTELLIGENCE = "intelligence"
        private const val TAB_QUARANTINE = "quarantine"
        private const val TAB_CONSOLE = "privacy_console"
        private const val TAB_VAULT = "secure_vault"
        private const val TAB_HISTORY = "history"
        private const val TAB_DEVICE = "device"
        private const val TAB_MORE = "more"
        private const val PREFS_NAME = "shield_local_data"
        private const val KEY_HISTORY = "history_json"
        private const val KEY_QUARANTINE = "quarantine_json"
        private const val KEY_MONITOR_URI = "monitor_tree_uri"
        private const val KEY_MONITOR_ACTIVE = "monitor_active"
        private const val KEY_AUTO_SCAN_ENABLED = "auto_scan_enabled"
        private const val KEY_FILE_ACCESS_PROMPT_SHOWN = "file_access_prompt_shown"
        private const val KEY_NOTIFICATION_PROMPT_SHOWN = "notification_prompt_shown"
        private const val KEY_NOTIFICATION_PERMISSION_REQUESTED = "notification_permission_requested"
        private const val REQUEST_AUTO_SCAN_NOTIFICATIONS = 2045
        private const val REQUEST_APP_NOTIFICATIONS = 2046
        private const val TEST_NOTIFICATION_REQUEST_CODE = 2047
        private const val TEST_NOTIFICATION_ID = 4399
        private const val PRIVACY_ALERT_CHANNEL_ID = "privacy_guard"
        private const val PRIVACY_NOTIFICATION_REQUEST_CODE = 2050
        private const val PRIVACY_NOTIFICATION_ID = 4401
        private const val EXTRA_OPEN_CONSOLE = "open_privacy_console"
        private const val KEY_PRIVACY_ALERTS_ENABLED = "privacy_alerts_enabled"
        private const val KEY_APP_LOCK_ENABLED = "app_lock_enabled"
        private const val ALLOWED_AUTHENTICATORS =
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        private const val REQUEST_SAFE_PHOTO = 2048
        private const val REQUEST_VAULT_IMPORT = 2051
        private const val REQUEST_VAULT_EXPORT = 2052
        private const val REQUEST_FILE = 2041
        private const val REQUEST_EXPORT = 2042
        private const val REQUEST_FOLDER = 2043
        private const val REQUEST_NOTIFICATIONS = 2044
        private const val MAX_FILE_BYTES = 150L * 1024L * 1024L
        private const val MAX_HISTORY = 50
    }
}
