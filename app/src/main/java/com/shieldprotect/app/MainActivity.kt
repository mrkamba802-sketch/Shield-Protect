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
import android.text.InputFilter
import android.text.InputType
import android.widget.Button
import android.widget.EditText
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
import androidx.lifecycle.LiveData
import androidx.lifecycle.Observer
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit


class MainActivity : Activity() {

    private lateinit var preferences: SharedPreferences
    private lateinit var contentHost: FrameLayout
    private lateinit var navButtons: Map<String, TextView>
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
    private var pinVerificationInProgress = false
    private val secureVault by lazy { SecureVault(noBackupFilesDir) }
    private val personalProtectionProfileStore by lazy { PersonalProtectionProfileStore(noBackupFilesDir) }
    private val threatIntelStore by lazy { ThreatIntelStore(noBackupFilesDir) }
    private val threatIntelSyncHistoryStore by lazy { ThreatIntelSyncHistoryStore(noBackupFilesDir) }
    private val findingReviewStore by lazy { FindingReviewStore(noBackupFilesDir) }
    private val threatTrendStore by lazy { ThreatTrendStore(noBackupFilesDir) }
    private val scanHistoryStore by lazy { ScanHistoryStore(this) }
    private var threatIntelSyncRunning = false

    private var fullScanObserver: Observer<WorkInfo>? = null
    private var fullScanLiveData: LiveData<WorkInfo>? = null
    private var observedFullScanId: UUID? = null
    private var fullScanRunning = false
    private var fullScanPercent = 0
    private var fullScanProcessed = 0
    private var fullScanTotal = 0
    private var fullScanStage = "Подготовка сканирования"
    private var fullScanProgressBar: ProgressBar? = null
    private var fullScanPercentView: TextView? = null
    private var fullScanCountView: TextView? = null
    private var fullScanStageView: TextView? = null


    private var appFindings: List<AppFinding> = emptyList()
    private var checkedAppCount = 0
    private var displayedInstalledScanTime = 0L
    private var lastFileReport: FileReport? = null
    private var lastFileScanTime = 0L
    private var findingRiskFilter = "all"
    private var findingTypeFilter = "all"
    private var findingStatusFilter = "all"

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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        preferences = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        SecureVault.cleanupTemporaryFiles(cacheDir)
        appLockEnabled = true
        appLocked = true
        preferences.edit().putBoolean(KEY_APP_LOCK_ENABLED, true).apply()
        refreshDefaultAppLaunchTargets()
        // Sensitive screens must not appear in screenshots or recents previews.
        window.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE
        )
        checkedAppCount = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED, 0)
        refreshStoredScanResults()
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
        if (this::preferences.isInitialized) {
            DevicePolicyUninstallProtection.sync(this)
            refreshStoredScanResults()
            attachToSavedFullScan()
        }
        if (this::contentHost.isInitialized) {
            if (preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)) {
                ScanScheduler.enable(this)
            }
            if (externalPickerActive) {
                externalPickerActive = false
                preferences.edit()
                    .remove(AppLaunchLockPrefs.KEY_SELF_UNINSTALL_AUTHORIZED_UNTIL)
                    .apply()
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
        clearFullScanObserver()
        pendingSelectedFile?.delete()
        pendingSafePhoto?.delete()
        pendingVaultExportFile?.delete()
        super.onDestroy()
    }

    private fun buildAppShell() {
        window.statusBarColor = UI_BACKGROUND
        window.navigationBarColor = UI_BACKGROUND
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(UI_BACKGROUND)
            setPadding(dp(12), dp(8), dp(12), dp(8))
        }
        contentHost = FrameLayout(this)
        root.addView(contentHost, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))
        val nav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(5), dp(5), dp(5), dp(5))
            background = rounded(UI_NAV, UI_BORDER, 23)
            elevation = dp(8).toFloat()
        }
        val destinations = listOf(
            TAB_HOME to "⌂\nГлавная",
            TAB_SCANNER to "⌕\nСканер",
            TAB_INTELLIGENCE to "✧\nАнализ",
            TAB_QUARANTINE to "▣\nФайлы",
            TAB_MORE to "•••\nЕщё"
        )
        val buttons = linkedMapOf<String, TextView>()
        destinations.forEach { (tab, label) ->
            val item = TextView(this).apply {
                text = label
                gravity = Gravity.CENTER
                textSize = 10f
                typeface = Typeface.DEFAULT_BOLD
                includeFontPadding = false
                setLineSpacing(dp(2).toFloat(), 1f)
                minHeight = dp(56)
                setPadding(dp(2), dp(5), dp(2), dp(5))
                setTextColor(UI_MUTED)
                background = rounded(Color.TRANSPARENT, Color.TRANSPARENT, 17)
                isClickable = true
                isFocusable = true
                setOnClickListener { showTab(tab) }
            }
            buttons[tab] = item
            nav.addView(item, LinearLayout.LayoutParams(0, dp(58), 1f).apply {
                leftMargin = dp(2)
                rightMargin = dp(2)
            })
        }
        navButtons = buttons
        root.addView(nav, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(6); bottomMargin = dp(4) })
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
            setPadding(dp(19), dp(15), dp(19), dp(25))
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
            TAB_ANTIDOX -> buildPersonalAntiDox(page)
            TAB_PRIVACY_CENTER -> buildPrivacyCenter(page)
            TAB_MORE -> buildMore(page)
        }
        updateNavigation()
    }

    private fun navigationDestination(tab: String): String = when (tab) {
        TAB_HISTORY, TAB_DEVICE, TAB_CONSOLE, TAB_VAULT, TAB_ANTIDOX, TAB_PRIVACY_CENTER, TAB_MORE -> TAB_MORE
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
            setPadding(0, dp(3), 0, dp(3))
        }
        val logoFrame = FrameLayout(this).apply {
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 15)
        }
        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = "Shield Protect"
        }
        logoFrame.addView(logo, FrameLayout.LayoutParams(dp(38), dp(38), Gravity.CENTER))
        header.addView(logoFrame, LinearLayout.LayoutParams(dp(42), dp(42)))
        val titles = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(11), 0, 0, 0)
        }
        titles.addView(text("SHIELD PROTECT", 9f, UI_ACCENT, true))
        titles.addView(space(2))
        titles.addView(text(subtitle, 19f, UI_TEXT, true))
        header.addView(titles, LinearLayout.LayoutParams(0, -2, 1f))
        val version = TextView(this).apply {
            text = APP_VERSION
            textSize = 9.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(UI_MUTED)
            setPadding(dp(9), dp(6), dp(9), dp(6))
            background = rounded(UI_SURFACE, UI_BORDER, 20)
        }
        header.addView(version)
        page.addView(header)
    }

    private fun buildHome(page: LinearLayout) {
        buildHeader(page, "Обзор")
        page.addView(space(18))
        val autoEnabled = preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)
        val realtimeEnabled = preferences.getBoolean(KEY_MONITOR_ACTIVE, false)
        val protectionReady = autoEnabled || realtimeEnabled
        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(19), dp(19), dp(19), dp(18))
            background = GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFF173B48.toInt(), 0xFF132C3B.toInt(), 0xFF172334.toInt())
            ).apply {
                cornerRadius = dp(24).toFloat()
                setStroke(dp(1), 0xFF315966.toInt())
            }
            elevation = dp(4).toFloat()
        }
        val statusLine = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val shield = TextView(this).apply {
            text = if (protectionReady) "✓" else "!"
            gravity = Gravity.CENTER
            textSize = 25f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = if (protectionReady) rounded(0xFF1B857C.toInt(), 0xFF54BFB1.toInt(), 18)
                else rounded(UI_WARNING_CONTAINER, UI_WARNING_STROKE, 18)
        }
        statusLine.addView(shield, LinearLayout.LayoutParams(dp(50), dp(50)))
        val statusText = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, 0, 0)
        }
        statusText.addView(text(
            if (protectionReady) "МОДУЛИ НАСТРОЕНЫ" else "РУЧНОЙ РЕЖИМ",
            9.5f, 0xFF8FE8D7.toInt(), true
        ))
        statusText.addView(space(4))
        statusText.addView(text(
            when {
                autoEnabled && realtimeEnabled -> "Плановые проверки и выбранная папка"
                autoEnabled -> "Плановый аудит приложений примерно раз в 6 часов"
                realtimeEnabled -> "Новые APK только в выбранной папке"
                else -> "Запускай локальную проверку вручную"
            },
            14f, Color.WHITE, true
        ))
        statusLine.addView(statusText, LinearLayout.LayoutParams(0, -2, 1f))
        hero.addView(statusLine)
        hero.addView(space(17))
        hero.addView(
            buildFullScanButton(),
            LinearLayout.LayoutParams(dp(148), dp(148)).apply { gravity = Gravity.CENTER }
        )
        if (fullScanRunning) {
            hero.addView(space(10))
            hero.addView(fullScanProgressCard())
        }
        hero.addView(space(7))
        hero.addView(actionButton("Сканировать файл", false) {
            showTab(TAB_SCANNER)
            chooseFile()
        }, fullWidth())
        page.addView(hero)

        addFullScanResultCard(page)
        page.addView(space(15))
        buildSecurityOverview(page)

        page.addView(space(4))
        sectionHeading(page, "Статистика", "")
        val stats = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val hasCompletedScan = preferences.getLong(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN, 0L) > 0L
        val flaggedValue = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_FINDINGS, 0)
        val checked = statCard("ПРИЛОЖЕНИЯ", if (hasCompletedScan) checkedAppCount.toString() else "—", "проверено")
        val flagged = statCard("РИСК-СИГНАЛЫ", if (hasCompletedScan) flaggedValue.toString() else "—", "не диагноз")
        stats.addView(checked.first, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(5) })
        stats.addView(flagged.first, LinearLayout.LayoutParams(0, -2, 1f).apply { leftMargin = dp(5) })
        page.addView(stats)

        page.addView(space(18))
        sectionHeading(page, "Быстрый доступ", "")
        addQuickAction(page, "⌘", "Консоль защиты", "Приватность и блокировка") { showTab(TAB_CONSOLE) }
        addQuickAction(page, "▤", "Личное хранилище", "Зашифрованные файлы") { showTab(TAB_VAULT) }
        addQuickAction(page, "◉", "Безопасные фото", "Очистка метаданных JPEG") { chooseSafePhoto() }

        page.addView(space(9))
        buildAutoScanPanel(page)
        val lastEntry = historyEntries().firstOrNull()
        if (lastEntry != null) {
            page.addView(space(8))
            page.addView(messageCard("ПОСЛЕДНЕЕ СОБЫТИЕ", "${lastEntry.title} · ${formatDate(lastEntry.time)}"))
        }
    }


    private fun buildSecurityOverview(page: LinearLayout) {
        val lastScan = preferences.getLong(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN, 0L)
        val checked = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED, 0)
        val findings = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_FINDINGS, 0)
        val age = if (lastScan > 0L) System.currentTimeMillis() - lastScan else Long.MAX_VALUE
        val fresh = age in 0..86_400_000L
        val scanStatus = when {
            lastScan == 0L -> "НЕ ПРОВЕРЯЛОСЬ"
            fresh -> "ЗА ПОСЛЕДНИЕ 24 ЧАСА"
            else -> "НУЖНА НОВАЯ ПРОВЕРКА"
        }
        val autoEnabled = preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)
        val folderEnabled = preferences.getBoolean(KEY_MONITOR_ACTIVE, false)
        val modelReady = PermissionMlModel.get(this) != null

        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(
            text("СОСТОЯНИЕ ПРОВЕРОК", 10f, UI_ACCENT, true),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        header.addView(statusBadge(scanStatus, fresh))
        box.addView(header)
        box.addView(space(8))
        box.addView(text(
            if (lastScan > 0L) "Последняя проверка: ${formatDate(lastScan)}"
            else "Полная проверка приложений ещё не запускалась.",
            12f, UI_TEXT, true
        ))
        if (lastScan > 0L) {
            box.addView(space(3))
            box.addView(text(
                "Проверено приложений: $checked · риск-сигналов: $findings",
                10.5f, UI_MUTED
            ))
        }
        box.addView(space(10))
        addSecurityOverviewRow(
            box,
            "Плановые проверки",
            if (autoEnabled) "Настроены · интервал около 6 часов" else "Выключены",
            autoEnabled
        )
        addSecurityOverviewRow(
            box,
            "Мониторинг файлов",
            if (folderEnabled) "Включён · только выбранная папка" else "Выключен",
            folderEnabled
        )
        addSecurityOverviewRow(
            box,
            "Локальная ML-модель",
            if (modelReady) "Загружена · анализ разрешений APK" else "Недоступна · работают правила",
            modelReady
        )
        addSecurityOverviewRow(box, "База сигнатур SHA-256", "Не подключена", false)
        box.addView(space(7))
        box.addView(text(
            "Сканер оценивает сочетания разрешений и компонентов APK. Он не подтверждает заражение, не анализирует поведение приложений в реальном времени и пока не использует базу известных вредоносных хешей.",
            10f, UI_MUTED
        ))
        if (!autoEnabled) {
            box.addView(space(9))
            box.addView(actionButton("Включить плановые проверки", true) {
                setAutoScanEnabled(true)
            }, fullWidth())
        }
        page.addView(box)
    }

    private fun addSecurityOverviewRow(
        box: LinearLayout,
        label: String,
        value: String,
        enabled: Boolean
    ) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(text(label, 10.5f, UI_MUTED), LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(statusBadge(value, enabled))
        box.addView(row)
        box.addView(space(6))
    }

    private fun buildScanner(page: LinearLayout) {
        buildHeader(page, "Сканер")
        page.addView(space(15))
        page.addView(text("Проверка приложений и файлов", 22f, UI_TEXT, true))
        page.addView(space(5))
        page.addView(text("Локально · без запуска файлов", 11.5f, UI_MUTED))
        page.addView(space(14))
        page.addView(
            buildFullScanButton(),
            LinearLayout.LayoutParams(dp(148), dp(148)).apply { gravity = Gravity.CENTER }
        )
        if (fullScanRunning) {
            page.addView(space(10))
            page.addView(fullScanProgressCard())
        }
        addFullScanResultCard(page)
        page.addView(space(14))
        actionPanel(page, "01", "Приложения", "Проверить установленные приложения", "Сканировать", true) {
            startInstalledScan()
        }
        actionPanel(page, "02", "Файл", "APK, документы, архивы и изображения", "Выбрать файл", false) {
            chooseFile()
        }
        actionPanel(
            page, "03", "Общая память",
            if (hasAllFilesAccess()) "Поиск доступных APK" else "Требуется доступ Android",
            if (hasAllFilesAccess()) "Сканировать" else "Настроить доступ",
            false
        ) {
            if (hasAllFilesAccess()) {
                ScanScheduler.scanSharedStorageNow(this)
                saveHistory("Файлы", "Сканирование общей памяти", "Поставлено в очередь", "")
                showQueuedScanDialog()
            } else openAllFilesAccessSettings()
        }
        page.addView(space(10))
        buildAutoScanPanel(page)
        page.addView(space(8))
        buildRealtimeSection(page)
        if (isBusy) {
            page.addView(space(12))
            page.addView(progressCard("Идёт проверка…"))
        }
        if (checkedAppCount > 0) {
            page.addView(space(14))
            sectionHeading(page, "Результат", "$checkedAppCount приложений")
            if (appFindings.isEmpty()) {
                page.addView(messageCard("Сильных индикаторов нет", "Это не гарантирует отсутствие угроз."))
            } else appFindings.forEach { page.addView(appFindingCard(it)) }
        }
        lastFileReport?.let { report ->
            page.addView(space(12))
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
        val numberBadge = TextView(this).apply {
            text = number
            gravity = Gravity.CENTER
            textSize = 10f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(UI_ACCENT)
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 10)
        }
        header.addView(numberBadge, LinearLayout.LayoutParams(dp(31), dp(29)))
        header.addView(spaceHorizontal(9))
        header.addView(text(title, 15f, UI_TEXT, true))
        panel.addView(header)
        panel.addView(space(6))
        panel.addView(text(description, 11f, UI_MUTED))
        panel.addView(space(10))
        panel.addView(actionButton(action, primary, onClick), fullWidth())
        page.addView(panel)
    }

    private fun emptyState(page: LinearLayout, glyph: String, title: String, description: String) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(20), dp(23), dp(20), dp(23))
            background = rounded(UI_SURFACE, UI_BORDER, 21)
        }
        val icon = TextView(this).apply {
            text = glyph
            gravity = Gravity.CENTER
            textSize = 28f
            setTextColor(UI_ACCENT)
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 21)
        }
        box.addView(icon, LinearLayout.LayoutParams(dp(56), dp(56)))
        box.addView(space(11))
        box.addView(text(title, 15f, UI_TEXT, true))
        box.addView(space(4))
        box.addView(text(description, 11f, UI_MUTED).apply {
            gravity = Gravity.CENTER
        })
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
        val lastText = if (lastScan > 0L) formatDate(lastScan) else "Нет данных"
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text("АВТОПРОВЕРКА", 10f, UI_ACCENT, true), LinearLayout.LayoutParams(0, -2, 1f))
        header.addView(statusBadge(if (enabled) "ВКЛ" else "ВЫКЛ", enabled))
        box.addView(header)
        box.addView(space(7))
        box.addView(text(if (enabled) "Проверка по расписанию активна" else "Плановые проверки отключены", 11.5f, UI_MUTED))
        box.addView(space(4))
        box.addView(text("Последняя: $lastText", 10f, UI_MUTED))
        box.addView(space(9))
        box.addView(actionButton(if (enabled) "Отключить" else "Включить автопроверку", enabled) {
            setAutoScanEnabled(!preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false))
        }, fullWidth())
        box.addView(space(5))
        box.addView(smallButton("Проверить сейчас") {
            ScanScheduler.runNow(this)
            saveHistory("Автоскан", "Ручная проверка", "Задача запущена", "")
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
        val ready = runtimeAllowed && manager.areNotificationsEnabled() && disabledNotificationChannels().isEmpty()
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text("УВЕДОМЛЕНИЯ", 10f, UI_ACCENT, true), LinearLayout.LayoutParams(0, -2, 1f))
        header.addView(statusBadge(if (ready) "ВКЛ" else "ВЫКЛ", ready))
        box.addView(header)
        box.addView(space(7))
        box.addView(text(if (ready) "Оповещения разрешены" else "Разреши уведомления в Android", 11.5f, UI_MUTED))
        box.addView(space(8))
        box.addView(actionButton(if (!runtimeAllowed) "Разрешить" else "Настроить", !ready) {
            if (!runtimeAllowed) requestNotificationAccess(REQUEST_APP_NOTIFICATIONS)
            else openNotificationSettings()
        }, fullWidth())
        box.addView(space(5))
        box.addView(smallButton("Тест уведомления") { sendTestNotification() }, fullWidth())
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
        val lastText = if (lastScan > 0L) formatDate(lastScan) else "Нет данных"
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text("ДОСТУП К ФАЙЛАМ", 10f, UI_ACCENT, true), LinearLayout.LayoutParams(0, -2, 1f))
        header.addView(statusBadge(if (granted) "РАЗРЕШЁН" else "НЕ ВЫДАН", granted))
        box.addView(header)
        box.addView(space(7))
        box.addView(text(if (granted) "Поиск APK в доступных папках" else "Можно выбирать файлы вручную", 11.5f, UI_MUTED))
        box.addView(space(4))
        box.addView(text("Последняя проверка: $lastText", 10f, UI_MUTED))
        box.addView(space(9))
        box.addView(actionButton(if (granted) "Сканировать APK" else "Настроить доступ", granted) {
            if (hasAllFilesAccess()) {
                ScanScheduler.scanSharedStorageNow(this)
                saveHistory("Файлы", "Сканирование общей памяти", "Поставлено в очередь", "")
                showQueuedScanDialog()
            } else openAllFilesAccessSettings()
        }, fullWidth())
        if (!granted) {
            box.addView(space(5))
            box.addView(smallButton("Выбрать папку") { chooseMonitorFolder() }, fullWidth())
        }
        page.addView(box)
    }

    private fun buildIntelligencePanel(page: LinearLayout) {
        val box = card()
        box.addView(text("SHIELD INTELLIGENCE", 10f, UI_ACCENT, true))
        box.addView(space(5))
        box.addView(text("Локальный анализ угроз", 14f, UI_TEXT, true))
        box.addView(text("Правила и ML · без сети", 10.5f, UI_MUTED))
        page.addView(box)
    }

    private fun buildIntelligence(page: LinearLayout) {
        buildHeader(page, "Анализ")
        page.addView(space(16))
        val model = PermissionMlModel.get(this)
        val engine = card()
        engine.addView(text("ДВИЖОК АНАЛИЗА", 10f, UI_ACCENT, true))
        engine.addView(space(6))
        engine.addView(text("Локальный анализ · база угроз обновляется по запросу", 15f, UI_TEXT, true))
        engine.addView(text("Правила + ML по разрешениям APK", 11.5f, UI_MUTED))
        page.addView(engine)

        val modelCard = card()
        val modelReady = model != null
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(text("ML-МОДЕЛЬ", 10f, UI_ACCENT, true), LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(statusBadge(if (modelReady) "ГОТОВА" else "ОШИБКА", modelReady))
        modelCard.addView(row)
        modelCard.addView(space(8))
        modelCard.addView(text(
            if (modelReady) "${model!!.featureCount} признаков · ${model!!.trainingSamples} примеров"
            else "Модель не загружена",
            13f, UI_TEXT, true
        ))
        modelCard.addView(space(4))
        modelCard.addView(text("Порог сигнала: ${model?.thresholdPercent ?: 0}/100", 10.5f, UI_MUTED))
        if (modelReady) {
            val metrics = listOfNotNull(
                model!!.validationAccuracyPercent?.let { "точность $it%" },
                model!!.validationRecallPercent?.let { "полнота $it%" },
                model!!.validationF1Percent?.let { "F1 $it%" }
            )
            if (metrics.isNotEmpty()) {
                modelCard.addView(space(5))
                modelCard.addView(text("Проверочная выборка: ${metrics.joinToString(" · ")}", 10.5f, UI_TEXT))
            }
            modelCard.addView(space(4))
            modelCard.addView(text("Модель обучена на TUANDROMD (датасет 2020 года, ${model!!.trainingSamples} примеров). Эти метрики относятся к тестовой выборке, а не к текущему телефону.", 10f, UI_MUTED))
        }
        modelCard.addView(space(4))
        modelCard.addView(text("Выход модели — сигнал для ручной проверки, а не вероятность заражения. Анализируются только разрешения из манифеста APK.", 10.5f, UI_MUTED))
        page.addView(modelCard)

        val signatures = card()
        val indicatorCount = try { threatIntelStore.indicatorCount() } catch (_: Exception) { 0 }
        val lastThreatUpdate = try { threatIntelStore.lastUpdatedAt() } catch (_: Exception) { 0L }
        val hasThreatIntelKey = threatIntelStore.hasApiKey()
        signatures.addView(text("БАЗА ИЗВЕСТНЫХ УГРОЗ · SHA-256", 10f, UI_ACCENT, true))
        signatures.addView(space(6))
        signatures.addView(text("$indicatorCount индикаторов в локальном кэше", 15f, UI_TEXT, true))
        signatures.addView(space(4))
        signatures.addView(text(
            if (lastThreatUpdate > 0L) "Последнее обновление: ${formatDate(lastThreatUpdate)}"
            else "База ещё не обновлялась.",
            10.5f, UI_MUTED
        ))
        signatures.addView(space(5))
        signatures.addView(text(
            if (hasThreatIntelKey) "API-ключ сохранён в зашифрованном виде на устройстве."
            else "Добавь собственный API-ключ MalwareBazaar, чтобы получать свежие индикаторы.",
            10.5f, UI_MUTED
        ))
        signatures.addView(space(4))
        signatures.addView(text(
            "Скачиваются только публичные SHA-256 и названия семейств. APK, содержимое файлов и проверяемые хеши с устройства не отправляются.",
            10f, UI_MUTED
        ))
        signatures.addView(space(9))
        signatures.addView(actionButton(
            if (hasThreatIntelKey) "Обновить базу за последние 7 дней" else "Добавить API-ключ",
            true
        ) {
            if (hasThreatIntelKey) syncThreatIntelDatabase() else showThreatIntelApiKeyDialog()
        }, fullWidth())
        if (hasThreatIntelKey) {
            signatures.addView(space(6))
            signatures.addView(smallButton("Заменить API-ключ") { showThreatIntelApiKeyDialog() }, fullWidth())
            signatures.addView(space(5))
            signatures.addView(smallButton("Удалить API-ключ") {
                AlertDialog.Builder(this)
                    .setTitle("Удалить API-ключ?")
                    .setMessage("Ключ будет удалён с устройства. Уже скачанные индикаторы останутся в локальной базе.")
                    .setNegativeButton("Отмена", null)
                    .setPositiveButton("Удалить") { _, _ ->
                        try {
                            threatIntelStore.clearApiKey()
                            saveHistory("Threat Intelligence", "Удаление API-ключа", "Выполнено", "Локальные индикаторы сохранены.")
                            showTab(TAB_INTELLIGENCE)
                        } catch (error: Exception) {
                            showThreatIntelError(error)
                        }
                    }
                    .show()
            }, fullWidth())
        }

        signatures.addView(space(10))
        signatures.addView(text("ИСТОРИЯ СИНХРОНИЗАЦИЙ", 10f, UI_ACCENT, true))
        val syncEntries = try { threatIntelSyncHistoryStore.entries() } catch (_: Exception) { emptyList() }
        if (syncEntries.isEmpty()) {
            signatures.addView(space(4))
            signatures.addView(text("Запросы ещё не выполнялись.", 10.5f, UI_MUTED))
        } else {
            syncEntries.take(5).forEach { entry ->
                signatures.addView(space(5))
                val statusLabel = when (entry.status) {
                    ThreatIntelSyncStatus.SUCCESS -> "Успешно"
                    ThreatIntelSyncStatus.FAILED -> "Ошибка"
                    ThreatIntelSyncStatus.CANCELLED -> "Отменено"
                }
                signatures.addView(text("${formatDate(entry.timestamp)} · $statusLabel", 10.5f, UI_TEXT, true))
                if (entry.status == ThreatIntelSyncStatus.SUCCESS) {
                    signatures.addView(text(
                        "Получено: ${entry.received} · новых: ${entry.added} · всего: ${entry.totalStored}",
                        10f, UI_MUTED
                    ))
                }
            }
        }
        if (threatIntelSyncRunning) {
            signatures.addView(space(7))
            signatures.addView(smallButton("Отменить синхронизацию") {
                if (threatIntelStore.cancelCurrentSync()) {
                    AlertDialog.Builder(this)
                        .setMessage("Запрос отменяется. Журнал сохранит только статус отмены и числовые счётчики.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            }, fullWidth())
        }
        
        page.addView(signatures)
        page.addView(space(8))
        buildThreatFindingsManager(page)
        page.addView(space(8))
        buildThreatTrendPanel(page)
    }


    private fun showThreatIntelApiKeyDialog() {
        val input = EditText(this).apply {
            hint = "API-ключ MalwareBazaar"
            textSize = 15f
            inputType = InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            privateImeOptions = "noPersonalizedLearning"
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            maxLines = 1
            setSingleLine(true)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(UI_BACKGROUND, UI_BORDER, 13)
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(5), dp(18), dp(5))
            addView(text(
                "Ключ используется только для запроса списка недавних обнаружений MalwareBazaar. Он хранится зашифрованным через Android Keystore. Не отправляй его в чат и не добавляй в исходный код.",
                11f, UI_MUTED
            ))
            addView(space(10))
            addView(input, fullWidth())
        }
        AlertDialog.Builder(this)
            .setTitle("Ключ Threat Intelligence")
            .setView(content)
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Сохранить") { _, _ ->
                try {
                    threatIntelStore.saveApiKey(input.text?.toString().orEmpty())
                    saveHistory("Threat Intelligence", "Сохранение API-ключа", "Выполнено", "Ключ сохранён локально в зашифрованном виде.")
                    showTab(TAB_INTELLIGENCE)
                } catch (error: Exception) {
                    showThreatIntelError(error)
                }
            }
            .show()
    }

    private fun syncThreatIntelDatabase() {
        if (isBusy) return
        val networkEnabled = preferences.getBoolean(
            ThreatIntelNetworkPolicy.PREFERENCE_KEY,
            ThreatIntelNetworkPolicy.DEFAULT_ENABLED
        )
        if (!ThreatIntelNetworkPolicy.canStartManualSync(networkEnabled)) {
            AlertDialog.Builder(this)
                .setTitle("Сетевые обновления выключены")
                .setMessage("Открой «Ещё» → «Центр приватности» и разреши ручные HTTPS-запросы, чтобы обновить локальную базу угроз.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        if (!threatIntelStore.hasApiKey()) {
            showThreatIntelApiKeyDialog()
            return
        }
        threatIntelSyncRunning = true
        setBusy(true)
        thread(name = "shield-threat-intel-sync") {
            try {
                val result = threatIntelStore.syncRecentDetections(168)
                runOnUiThread {
                    try {
                        threatIntelSyncHistoryStore.record(
                            ThreatIntelSyncHistoryEntry(
                                timestamp = System.currentTimeMillis(),
                                status = ThreatIntelSyncStatus.SUCCESS,
                                received = result.received,
                                added = result.added,
                                totalStored = result.totalStored
                            )
                        )
                    } catch (_: Exception) { }
                    threatIntelSyncRunning = false
                    setBusy(false)
                    saveHistory(
                        "Threat Intelligence",
                        "Обновление MalwareBazaar",
                        "Получено: ${result.received} · новых: ${result.added}",
                        "Локальная база: ${result.totalStored} SHA-256. Файлы с устройства не отправлялись."
                    )
                    AlertDialog.Builder(this)
                        .setTitle("База угроз обновлена")
                        .setMessage(
                            "Получено индикаторов: ${result.received}\n" +
                                "Новых индикаторов: ${result.added}\n" +
                                "Всего локально: ${result.totalStored}\n\n" +
                                "Теперь локальные проверки выбранных файлов и APK в доступной общей памяти смогут сверять SHA-256 с этой базой."
                        )
                        .setPositiveButton("ОК") { _, _ -> showTab(TAB_INTELLIGENCE) }
                        .show()
                    showTab(TAB_INTELLIGENCE)
                }
            } catch (error: Exception) {
                val cancelled = error is ThreatIntelSyncCancelledException
                runOnUiThread {
                    try {
                        threatIntelSyncHistoryStore.record(
                            ThreatIntelSyncHistoryEntry(
                                timestamp = System.currentTimeMillis(),
                                status = if (cancelled) ThreatIntelSyncStatus.CANCELLED else ThreatIntelSyncStatus.FAILED
                            )
                        )
                    } catch (_: Exception) { }
                    threatIntelSyncRunning = false
                    setBusy(false)
                    showTab(TAB_INTELLIGENCE)
                    if (cancelled) {
                        AlertDialog.Builder(this)
                            .setTitle("Синхронизация отменена")
                            .setMessage("Запрос остановлен. В локальном журнале сохранён только статус отмены без текста ошибки, ключа или данных запроса.")
                            .setPositiveButton("ОК", null)
                            .show()
                    } else {
                        showThreatIntelError(error)
                    }
                }
            }
        }
        showTab(TAB_INTELLIGENCE)
    }

    private fun showThreatIntelError(error: Exception) {
        AlertDialog.Builder(this)
            .setTitle("Threat Intelligence недоступен")
            .setMessage(error.message ?: "Не удалось сохранить ключ или обновить базу.")
            .setPositiveButton("ОК", null)
            .show()
    }

    private fun buildPersonalAntiDox(page: LinearLayout) {
        buildHeader(page, "PERSONAL ANTI-DOX PROFILE")
        page.addView(space(12))
        page.addView(messageCard(
            "ЛИЧНЫЙ ПРОФИЛЬ ЗАЩИТЫ",
            "Добавляй только собственные сведения, которые хочешь проверять перед публикацией. Профиль хранится в зашифрованном файле в закрытой памяти приложения; данные не отправляются на сайты, боты или серверы."
        ))
        page.addView(space(8))

        val profile = try {
            personalProtectionProfileStore.load()
        } catch (error: Exception) {
            showAntiDoxStorageError(error)
            emptyMap()
        }
        val fields = antiDoxFieldLabels()
        val summary = card()
        summary.addView(text("ЗАЩИЩЁННЫЕ КАТЕГОРИИ", 10f, UI_ACCENT, true))
        summary.addView(space(5))
        summary.addView(text("${profile.size} из ${fields.size} категорий сохранено", 13f, UI_TEXT, true))
        summary.addView(space(4))
        summary.addView(text("Значения скрыты в интерфейсе. Для изменения введи новое значение.", 10.5f, UI_MUTED))
        page.addView(summary)
        page.addView(space(8))

        fields.forEach { (key, label) ->
            val saved = profile[key].orEmpty().isNotBlank()
            val item = card()
            val header = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            header.addView(text(label, 13f, UI_TEXT, true), LinearLayout.LayoutParams(0, -2, 1f))
            header.addView(statusBadge(if (saved) "ЗАШИФРОВАНО" else "ПУСТО", saved))
            item.addView(header)
            item.addView(space(7))
            item.addView(text(
                if (saved) "Личное значение сохранено и скрыто." else "Значение ещё не добавлено.",
                10.5f, UI_MUTED
            ))
            item.addView(space(7))
            val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            actions.addView(smallButton(if (saved) "Заменить" else "Добавить") {
                showAntiDoxFieldDialog(key, label)
            }, LinearLayout.LayoutParams(0, dp(42), 1f))
            if (saved) {
                actions.addView(spaceHorizontal(7))
                actions.addView(smallButton("Удалить") {
                    AlertDialog.Builder(this)
                        .setTitle("Удалить значение?")
                        .setMessage("Значение категории «${label}» будет удалено из локального зашифрованного профиля.")
                        .setNegativeButton("Отмена", null)
                        .setPositiveButton("Удалить") { _, _ ->
                            try {
                                val updated = personalProtectionProfileStore.load().toMutableMap()
                                updated.remove(key)
                                personalProtectionProfileStore.save(updated)
                                showTab(TAB_ANTIDOX)
                            } catch (error: Exception) {
                                showAntiDoxStorageError(error)
                            }
                        }
                        .show()
                }, LinearLayout.LayoutParams(0, dp(42), 1f))
            }
            item.addView(actions)
            page.addView(item)
            page.addView(space(6))
        }

        val checker = card()
        checker.addView(text("ПРОВЕРКА ТЕКСТА ПЕРЕД ПУБЛИКАЦИЕЙ", 10f, UI_ACCENT, true))
        checker.addView(space(6))
        checker.addView(text(
            "Вставь сюда черновик поста или описания. Проверка сравнит его с твоими сохранёнными значениями прямо на телефоне. Текст проверки не сохраняется.",
            10.5f, UI_MUTED
        ))
        checker.addView(space(8))
        val draftInput = EditText(this).apply {
            hint = "Вставь текст для локальной проверки"
            textSize = 13f
            setTextColor(UI_TEXT)
            setHintTextColor(UI_MUTED)
            gravity = Gravity.TOP or Gravity.START
            minLines = 4
            maxLines = 8
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            privateImeOptions = "noPersonalizedLearning"
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(UI_BACKGROUND, UI_BORDER, 13)
        }
        checker.addView(draftInput, fullWidth())
        checker.addView(space(8))
        checker.addView(actionButton("Проверить локально", true) {
            val draft = draftInput.text?.toString().orEmpty()
            if (draft.isBlank()) {
                AlertDialog.Builder(this)
                    .setMessage("Сначала вставь текст для проверки.")
                    .setPositiveButton("ОК", null)
                    .show()
            } else {
                try {
                    val currentProfile = personalProtectionProfileStore.load()
                    if (currentProfile.isEmpty()) {
                        AlertDialog.Builder(this)
                            .setMessage("Сначала добавь хотя бы одно собственное значение в профиль защиты.")
                            .setPositiveButton("ОК", null)
                            .show()
                    } else {
                        val matches = findAntiDoxMatches(draft, currentProfile)
                        val message = if (matches.isEmpty()) {
                            "Совпадений с сохранёнными значениями не найдено. Это не гарантирует безопасность текста: проверяются только точные локальные совпадения с заполненными категориями."
                        } else {
                            "В черновике найдены совпадения с категориями:\n\n" +
                                matches.joinToString("\n") { "• $it" } +
                                "\n\nУдали или измени эти сведения перед публикацией."
                        }
                        AlertDialog.Builder(this)
                            .setTitle(if (matches.isEmpty()) "Совпадений нет" else "Найдены личные данные")
                            .setMessage(message)
                            .setPositiveButton("ОК", null)
                            .show()
                    }
                } catch (error: Exception) {
                    showAntiDoxStorageError(error)
                }
            }
        }, fullWidth())
        page.addView(checker)
        page.addView(space(8))
        page.addView(messageCard(
            "ВАЖНО",
            "Этот модуль не ищет людей в интернете и не отправляет твои данные поисковым ботам. Он пока проверяет только вставленный текст на совпадения с твоим локальным профилем. Не добавляй пароли, PIN-коды, банковские данные или номера документов."
        ))
        page.addView(space(8))
        page.addView(smallButton("Удалить весь профиль") {
            AlertDialog.Builder(this)
                .setTitle("Удалить профиль защиты?")
                .setMessage("Все сохранённые значения и ключ шифрования будут удалены с этого устройства. Отменить это действие нельзя.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Удалить всё") { _, _ ->
                    try {
                        personalProtectionProfileStore.deleteAll()
                        showTab(TAB_ANTIDOX)
                    } catch (error: Exception) {
                        showAntiDoxStorageError(error)
                    }
                }
                .show()
        }, fullWidth())
    }

    private fun antiDoxFieldLabels(): List<Pair<String, String>> = listOf(
        "full_name" to "ФИО / имя",
        "address_area" to "Адрес или район",
        "phone" to "Номер телефона",
        "email" to "Email",
        "usernames" to "Никнеймы",
        "school_work" to "Школа или место работы",
        "profile_links" to "Ссылки на собственные профили"
    )

    private fun showAntiDoxFieldDialog(key: String, label: String) {
        val input = EditText(this).apply {
            hint = "Введи своё значение"
            textSize = 16f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            privateImeOptions = "noPersonalizedLearning"
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            filters = arrayOf(InputFilter.LengthFilter(220))
            maxLines = 1
            setSingleLine(true)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = rounded(UI_BACKGROUND, UI_BORDER, 13)
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(4), dp(18), dp(4))
            addView(text(
                "Значение будет храниться только в локальном зашифрованном профиле. Сохранённое значение не показывается на экране.",
                11f, UI_MUTED
            ))
            addView(space(9))
            addView(input, fullWidth())
        }
        AlertDialog.Builder(this)
            .setTitle("Защитить: $label")
            .setView(content)
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Сохранить") { _, _ ->
                val value = input.text?.toString()?.trim().orEmpty()
                if (value.length < 3) {
                    AlertDialog.Builder(this)
                        .setMessage("Добавь значение длиной не менее 3 символов.")
                        .setPositiveButton("ОК", null)
                        .show()
                    return@setPositiveButton
                }
                try {
                    val updated = personalProtectionProfileStore.load().toMutableMap()
                    updated[key] = value
                    personalProtectionProfileStore.save(updated)
                    showTab(TAB_ANTIDOX)
                } catch (error: Exception) {
                    showAntiDoxStorageError(error)
                }
            }
            .show()
    }

    private fun findAntiDoxMatches(draft: String, profile: Map<String, String>): List<String> {
        val normalizedDraft = normalizeAntiDoxText(draft)
        val digitDraft = draft.filter { it.isDigit() }
        val labels = antiDoxFieldLabels().toMap()
        return profile.mapNotNull { (key, value) ->
            val normalizedValue = normalizeAntiDoxText(value)
            val matched = if (key == "phone") {
                val digits = value.filter { it.isDigit() }
                digits.length >= 7 && digitDraft.contains(digits)
            } else {
                normalizedValue.length >= 3 && normalizedDraft.contains(normalizedValue)
            }
            if (matched) labels[key] else null
        }.distinct()
    }

    private fun normalizeAntiDoxText(value: String): String =
        value.lowercase(Locale.ROOT)
            .replace(Regex("[^\\p{L}\\p{N}]+"), " ")
            .trim()
            .replace(Regex("\\s+"), " ")

    private fun showAntiDoxStorageError(error: Exception) {
        AlertDialog.Builder(this)
            .setTitle("Профиль не изменён")
            .setMessage(error.message ?: "Не удалось прочитать или сохранить зашифрованный профиль.")
            .setPositiveButton("ОК", null)
            .show()
    }

    private fun buildMore(page: LinearLayout) {
        buildHeader(page, "Ещё")
        page.addView(space(16))
        sectionHeading(page, "Защита", "")
        addQuickAction(page, "⌘", "Device Guard", "Состояние телефона") { showTab(TAB_DEVICE) }
        addQuickAction(page, "◷", "История", "Все события") { showTab(TAB_HISTORY) }
        addQuickAction(page, "◈", "Центр приватности", "Данные на устройстве и сетевые запросы") { showTab(TAB_PRIVACY_CENTER) }
        addQuickAction(page, "⌘", "Консоль защиты", "Приватность и блокировка") { showTab(TAB_CONSOLE) }
        addQuickAction(page, "✧", "ANTI-DOX PROFILE", "Твои данные · зашифровано локально") { showTab(TAB_ANTIDOX) }
        addQuickAction(page, "▤", "Личное хранилище", "Зашифрованные файлы") { showTab(TAB_VAULT) }
        addQuickAction(page, "◉", "Безопасные фото", "Очистить метаданные") { chooseSafePhoto() }
        addQuickAction(page, "▣", "Карантин", "Изолированные копии") { showTab(TAB_QUARANTINE) }
        addQuickAction(page, "✧", "Анализ угроз", "Локальный движок и ML") { showTab(TAB_INTELLIGENCE) }
        page.addView(space(12))
        sectionHeading(page, "Настройки", "")
        buildNotificationAccessPanel(page)
        page.addView(space(8))
        buildStorageAccessPanel(page)
        page.addView(space(8))
        page.addView(actionButton("Настройки безопасности Android", false) {
            openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        page.addView(space(8))
        page.addView(text("Shield Protect $APP_VERSION", 10f, UI_MUTED))
    }

    private fun buildPrivacyCenter(page: LinearLayout) {
        buildHeader(page, "Центр приватности")
        page.addView(space(7))
        page.addView(text(
            "Управляй тем, какие локальные сведения хранит Shield Protect, и разрешай или запрещай ручные сетевые обновления.",
            11.5f, UI_MUTED
        ))

        page.addView(space(12))
        sectionHeading(page, "Сетевые обращения", "")
        val networkCard = card()
        networkCard.addView(text("ОБНОВЛЕНИЕ БАЗЫ УГРОЗ", 10f, UI_ACCENT, true))
        networkCard.addView(space(5))
        val networkEnabled = preferences.getBoolean(
            ThreatIntelNetworkPolicy.PREFERENCE_KEY,
            ThreatIntelNetworkPolicy.DEFAULT_ENABLED
        )
        val networkStatus = text(
            if (networkEnabled) "Разрешено ручное обновление MalwareBazaar." else "Сетевые обновления отключены в Shield Protect.",
            10.5f, UI_MUTED
        )
        val networkSwitch = Switch(this).apply {
            text = "Разрешить ручные HTTPS-запросы"
            textSize = 12f
            setTextColor(UI_TEXT)
            isChecked = networkEnabled
        }
        networkSwitch.setOnCheckedChangeListener { _, enabled ->
            preferences.edit()
                .putBoolean(ThreatIntelNetworkPolicy.PREFERENCE_KEY, enabled)
                .apply()
            networkStatus.text = if (enabled) {
                "Разрешено ручное обновление MalwareBazaar."
            } else {
                "Сетевые обновления отключены. Новые запросы не будут запускаться."
            }
        }
        networkCard.addView(networkSwitch, fullWidth())
        networkCard.addView(space(4))
        networkCard.addView(networkStatus)
        networkCard.addView(space(8))
        networkCard.addView(text(
            "Переключатель управляет только будущими запросами к базе угроз. Обновление запускается вручную на экране «Анализ»; фоновой синхронизации нет. Уже начавшийся запрос может завершиться.",
            10f, UI_MUTED
        ))
        page.addView(networkCard)

        page.addView(space(8))
        val trafficCard = card()
        addPrivacyDataRow(trafficCard, "Сервер", ThreatIntelNetworkPolicy.API_HOST)
        addPrivacyDataRow(trafficCard, "Транспорт", "HTTPS · POST")
        addPrivacyDataRow(
            trafficCard,
            "Отправляется",
            "Auth-Key MalwareBazaar и параметры запроса recent_detections / 168 часов."
        )
        addPrivacyDataRow(
            trafficCard,
            "Не отправляется этим запросом",
            "Код запроса не добавляет APK и другие файлы, их содержимое, имена файлов, локальные SHA-256 или ID устройства."
        )
        addPrivacyDataRow(
            trafficCard,
            "Защита соединения",
            "В манифесте запрещён cleartext-трафик. Проверенный сетевой модуль использует HTTPS."
        )
        page.addView(trafficCard)

        page.addView(space(14))
        sectionHeading(page, "Локально сохранённые данные", "")
        val profilePresent = try { personalProtectionProfileStore.hasStoredProfile() } catch (_: Exception) { false }
        val intelKeyPresent = try { threatIntelStore.hasApiKey() } catch (_: Exception) { false }
        val intelCount = try { threatIntelStore.indicatorCount().toString() } catch (_: Exception) { "недоступна" }
        val scanCount = try { scanHistoryStore.entries().size } catch (_: Exception) { 0 }
        val eventCount = try { historyEntries().size } catch (_: Exception) { 0 }
        val intelSyncHistoryCount = try { threatIntelSyncHistoryStore.entries().size } catch (_: Exception) { 0 }
        val trendHistoryCount = try { threatTrendStore.snapshots().size } catch (_: Exception) { 0 }
        val dataCard = card()
        addPrivacyDataRow(
            dataCard,
            "Anti-Dox профиль",
            if (profilePresent) "Зашифрованный файл есть на устройстве." else "Личный профиль не сохранён."
        )
        addPrivacyDataRow(
            dataCard,
            "Threat Intelligence",
            "${if (intelKeyPresent) "API-ключ сохранён" else "API-ключ не сохранён"} · индикаторов: $intelCount."
        )
        addPrivacyDataRow(dataCard, "История синхронизаций Threat Intelligence", "$intelSyncHistoryCount записей (до 30 последних запросов).")
        addPrivacyDataRow(dataCard, "История динамики угроз", "$trendHistoryCount локальных сводок (до 30 на тип проверки).")
        addPrivacyDataRow(dataCard, "История сканирований", "$scanCount записей.")
        addPrivacyDataRow(dataCard, "Журнал событий", "$eventCount записей.")
        addPrivacyDataRow(
            dataCard,
            "Хранилище и карантин",
            "Зашифрованные файлы и карантин управляются отдельно и этим экраном не удаляются."
        )
        page.addView(dataCard)
        page.addView(space(5))
        page.addView(text(
            "Записи журнала из старых версий могли содержать имена файлов, SHA-256 и названия приложений. Очисти историю, чтобы удалить ранее сохранённые записи.",
            10f, UI_MUTED
        ))

        page.addView(space(12))
        sectionHeading(page, "Удаление данных", "выбирай отдельно")
        page.addView(actionButton("Очистить историю и результаты сканирования", false) {
            confirmClearScanData()
        }, fullWidth())
        page.addView(space(6))
        page.addView(actionButton("Удалить личный Anti-Dox профиль", false) {
            confirmClearPersonalProfile()
        }, fullWidth())
        page.addView(space(6))
        page.addView(actionButton("Удалить API-ключ и базу угроз", false) {
            confirmClearThreatIntel()
        }, fullWidth())
        page.addView(space(6))
        page.addView(actionButton("Очистить журнал синхронизаций Threat Intelligence", false) {
            confirmClearThreatIntelHistory()
        }, fullWidth())
        page.addView(space(6))
        page.addView(actionButton("Очистить историю динамики угроз", false) {
            confirmClearThreatTrendHistory()
        }, fullWidth())
        page.addView(space(9))
        page.addView(text(
            "Удаление профиля, ключа или истории необратимо. Исходные файлы на устройстве, зашифрованное личное хранилище, карантин и настройки мониторинга не затрагиваются.",
            10f, UI_MUTED
        ))
    }

    private fun addPrivacyDataRow(parent: LinearLayout, label: String, value: String) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(5), 0, dp(5))
        }
        row.addView(text(label.uppercase(Locale.getDefault()), 9f, UI_ACCENT, true))
        row.addView(space(2))
        row.addView(text(value, 10.5f, UI_TEXT))
        parent.addView(row, fullWidth())
    }

    private fun confirmClearScanData() {
        if (isBusy) {
            AlertDialog.Builder(this)
                .setMessage("Сначала заверши текущую проверку, затем очисти её сохранённые результаты.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Очистить историю проверок?")
            .setMessage(
                "Будут удалены история сканирований, общий журнал событий, сохранённые результаты последних проверок и временная копия выбранного файла внутри приложения. Исходные файлы не удаляются. Личный профиль, API-ключ, карантин и защищённое хранилище останутся."
            )
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Очистить") { _, _ ->
                preferences.edit()
                    .remove(KEY_HISTORY)
                    .remove(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN)
                    .remove(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED)
                    .remove(ScheduledSecurityScanWorker.KEY_AUTO_LAST_FINDINGS)
                    .remove(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SUMMARY)
                    .remove(ScheduledSecurityScanWorker.KEY_AUTO_FINDINGS_JSON)
                    .remove(ScheduledSecurityScanWorker.KEY_AUTO_NOTIFIED)
                    .remove(SharedStorageScanWorker.KEY_LAST_SCAN)
                    .remove(SharedStorageScanWorker.KEY_LAST_SUMMARY)
                    .remove(SharedStorageScanWorker.KEY_LAST_APKS)
                    .remove(SharedStorageScanWorker.KEY_LAST_FINDINGS)
                    .remove(SharedStorageScanWorker.KEY_LAST_FINDINGS_JSON)
                    .remove(SharedStorageScanWorker.KEY_NOTIFIED)
                    .apply()
                scanHistoryStore.clear()
                findingReviewStore.clear()
                threatTrendStore.clear()
                pendingSelectedFile?.delete()
                pendingSelectedFile = null
                pendingSelectedFileName = "selected-file"
                lastFileReport = null
                lastFileScanTime = 0L
                appFindings = emptyList()
                checkedAppCount = 0
                displayedInstalledScanTime = 0L
                val notificationManager = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
                notificationManager.cancel(ScheduledSecurityScanWorker.AUTO_SCAN_NOTIFICATION_ID)
                notificationManager.cancel(SharedStorageScanWorker.NOTIFICATION_ID)
                showTab(TAB_PRIVACY_CENTER)
                AlertDialog.Builder(this)
                    .setMessage("История и сохранённые результаты сканирования очищены.")
                    .setPositiveButton("ОК", null)
                    .show()
            }
            .show()
    }

    private fun confirmClearPersonalProfile() {
        if (!personalProtectionProfileStore.hasStoredProfile()) {
            AlertDialog.Builder(this)
                .setMessage("Личный Anti-Dox профиль уже пуст.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Удалить Anti-Dox профиль?")
            .setMessage(
                "Зашифрованный файл профиля и соответствующий ключ Android Keystore будут удалены. Восстановить значения после удаления нельзя."
            )
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Удалить") { _, _ ->
                try {
                    personalProtectionProfileStore.deleteAll()
                    showTab(TAB_PRIVACY_CENTER)
                    AlertDialog.Builder(this)
                        .setMessage("Личный профиль и его ключ удалены.")
                        .setPositiveButton("ОК", null)
                        .show()
                } catch (error: Exception) {
                    showAntiDoxStorageError(error)
                }
            }
            .show()
    }

    private fun confirmClearThreatTrendHistory() {
        if (isBusy) {
            AlertDialog.Builder(this)
                .setMessage("Сначала дождись завершения текущей проверки.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Очистить историю динамики?")
            .setMessage("Будут удалены только локальные сводки и необратимые идентификаторы для сравнения. Результаты текущей проверки, API-ключ и база угроз не затрагиваются.")
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Очистить") { _, _ ->
                try {
                    threatTrendStore.clear()
                    showTab(TAB_PRIVACY_CENTER)
                } catch (error: Exception) {
                    AlertDialog.Builder(this)
                        .setMessage(error.message ?: "Не удалось очистить историю динамики.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            }
            .show()
    }

    private fun confirmClearThreatIntelHistory() {
        if (isBusy) {
            AlertDialog.Builder(this)
                .setMessage("Сначала дождись завершения текущей операции.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Очистить журнал синхронизаций?")
            .setMessage("Будут удалены только локальные записи времени, статуса и числовых счётчиков последних запросов. API-ключ и база индикаторов останутся.")
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Очистить") { _, _ ->
                try {
                    threatIntelSyncHistoryStore.clear()
                    showTab(TAB_PRIVACY_CENTER)
                } catch (error: Exception) {
                    AlertDialog.Builder(this)
                        .setMessage(error.message ?: "Не удалось очистить журнал.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            }
            .show()
    }

    private fun confirmClearThreatIntel() {
        if (isBusy) {
            AlertDialog.Builder(this)
                .setMessage("Сначала дождись завершения текущей операции.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Удалить данные Threat Intelligence?")
            .setMessage(
                "Будут удалены сохранённый API-ключ MalwareBazaar, локальный кэш SHA-256 и ключ Android Keystore для API-ключа. Для следующих обновлений ключ придётся добавить заново."
            )
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Удалить") { _, _ ->
                try {
                    threatIntelStore.clearAllData()
                    showTab(TAB_PRIVACY_CENTER)
                    AlertDialog.Builder(this)
                        .setMessage("API-ключ и локальная база угроз удалены.")
                        .setPositiveButton("ОК", null)
                        .show()
                } catch (error: Exception) {
                    showThreatIntelError(error)
                }
            }
            .show()
    }

    private fun sectionHeading(page: LinearLayout, title: String, subtitle: String = "") {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(text(title, 17f, UI_TEXT, true), LinearLayout.LayoutParams(0, -2, 1f))
        if (subtitle.isNotBlank()) row.addView(text(subtitle, 10.5f, UI_MUTED))
        page.addView(row)
        page.addView(space(8))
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
            setPadding(dp(13), dp(11), dp(12), dp(11))
            background = rounded(UI_SURFACE, UI_BORDER, 19)
            elevation = dp(2).toFloat()
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }
        val icon = TextView(this).apply {
            text = glyph
            gravity = Gravity.CENTER
            textSize = 20f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(UI_ACCENT)
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 14)
        }
        row.addView(icon, LinearLayout.LayoutParams(dp(42), dp(42)))
        val labels = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, dp(6), 0)
        }
        labels.addView(text(title, 13.5f, UI_TEXT, true))
        labels.addView(space(2))
        labels.addView(text(description, 10.5f, UI_MUTED))
        row.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        row.addView(text("›", 22f, UI_MUTED, true))
        page.addView(row, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(7) })
    }


    private fun buildThreatFindingsManager(page: LinearLayout) {
        sectionHeading(page, "Обнаруженные сигналы", "управление")
        page.addView(text(
            "Сигналы — это основания для ручной проверки, а не подтверждённый диагноз заражения. Отметки сохраняются локально.",
            10.5f, UI_MUTED
        ))
        page.addView(space(7))
        page.addView(text("УРОВЕНЬ РИСКА", 9f, UI_ACCENT, true))
        addFindingFilterRow(page, findingRiskFilter, listOf(
            "all" to "Все",
            "high" to "Высокий",
            "medium" to "Средний",
            "low" to "Низкий"
        )) { findingRiskFilter = it; showTab(currentTab) }
        page.addView(space(5))
        page.addView(text("ТИП", 9f, UI_ACCENT, true))
        addFindingFilterRow(page, findingTypeFilter, listOf(
            "all" to "Все",
            "apps" to "Приложения",
            "files" to "Файлы"
        )) { findingTypeFilter = it; showTab(currentTab) }
        page.addView(space(5))
        page.addView(text("СТАТУС", 9f, UI_ACCENT, true))
        addFindingFilterRow(page, findingStatusFilter, listOf(
            "all" to "Все",
            "new" to "Новые",
            "reviewed" to "Просмотрено",
            "ignored" to "Игнорируется"
        )) { findingStatusFilter = it; showTab(currentTab) }

        val discoveredAt = displayedInstalledScanTime.takeIf { it > 0L } ?: System.currentTimeMillis()
        val appItems = appFindings.map { finding ->
            val key = appFindingReviewKey(finding)
            val state = findingReviewStore.register(key, FindingReviewType.APP, discoveredAt)
            Triple(finding, key, state)
        }
        val visibleApps = appItems.filter { (finding, _, state) ->
            findingTypeFilter != "files" &&
                matchesFindingRisk(finding.score, false) &&
                matchesFindingStatus(state.status)
        }
        val fileReport = lastFileReport?.takeIf { it.score > 0 }
        val fileState = fileReport?.let { report ->
            val key = fileFindingReviewKey(report)
            findingReviewStore.register(
                key,
                FindingReviewType.FILE,
                lastFileScanTime.takeIf { it > 0L } ?: System.currentTimeMillis()
            )
        }
        val showFile = fileReport != null &&
            findingTypeFilter != "apps" &&
            matchesFindingRisk(fileReport.score, fileReport.knownHashMatch) &&
            fileState != null &&
            matchesFindingStatus(fileState.status)

        val count = visibleApps.size + if (showFile) 1 else 0
        page.addView(space(8))
        page.addView(text("Показано: $count", 10.5f, UI_MUTED, true))
        if (count == 0) {
            emptyState(
                page,
                "✧",
                "Подходящих сигналов нет",
                "Измени фильтры или запусти новую проверку приложений/файла."
            )
        } else {
            visibleApps.forEach { (finding, _, _) ->
                page.addView(appFindingCard(finding))
            }
            if (showFile && fileReport != null) {
                page.addView(selectedFileReportCard(fileReport, pendingSelectedFile?.exists() == true))
            }
        }

        page.addView(space(8))
        sectionHeading(page, "История статусов", "последние 12")
        val events = try { findingReviewStore.events().take(12) } catch (_: Exception) { emptyList() }
        if (events.isEmpty()) {
            page.addView(text("Отметки пока не менялись.", 10.5f, UI_MUTED))
        } else {
            events.forEach { event ->
                val typeLabel = if (event.type == FindingReviewType.APP) "Приложение" else "Файл"
                val actionLabel = when (event.action) {
                    FindingReviewAction.MARKED_REVIEWED -> "Отмечено как просмотренное"
                    FindingReviewAction.IGNORED -> "Предупреждение проигнорировано"
                    FindingReviewAction.RESTORED -> "Предупреждение возвращено"
                }
                page.addView(messageCard("$typeLabel · $actionLabel", formatDate(event.timestamp)))
            }
        }
    }

    private fun addFindingFilterRow(
        page: LinearLayout,
        selected: String,
        options: List<Pair<String, String>>,
        onSelect: (String) -> Unit
    ) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        options.forEachIndexed { index, option ->
            val button = smallButton(option.second) { onSelect(option.first) }
            if (selected == option.first) {
                button.setTextColor(Color.rgb(5, 24, 26))
                button.background = rounded(UI_ACCENT_DEEP, UI_ACCENT_STROKE, 13)
            }
            row.addView(button, LinearLayout.LayoutParams(0, -2, 1f).apply {
                if (index > 0) leftMargin = dp(4)
            })
        }
        page.addView(row)
    }

    private fun matchesFindingRisk(score: Int, knownHashMatch: Boolean): Boolean {
        return when (findingRiskFilter) {
            "high" -> knownHashMatch || score >= 8
            "medium" -> !knownHashMatch && score in 4..7
            "low" -> !knownHashMatch && score in 1..3
            else -> true
        }
    }

    private fun matchesFindingStatus(status: FindingReviewStatus): Boolean {
        return when (findingStatusFilter) {
            "new" -> status == FindingReviewStatus.NEW
            "reviewed" -> status == FindingReviewStatus.REVIEWED
            "ignored" -> status == FindingReviewStatus.IGNORED
            else -> true
        }
    }

    private fun appFindingReviewKey(finding: AppFinding): String {
        val categories = ThreatReasonExplainer.categories(finding.reasons).sorted().joinToString("|")
        return FindingReviewStore.keyFor(
            FindingReviewType.APP,
            (finding.packageName.ifBlank { finding.label }) + "|" + categories
        )
    }

    private fun fileFindingReviewKey(report: FileReport): String =
        FindingReviewStore.keyFor(
            FindingReviewType.FILE,
            report.sha256.lowercase(Locale.ROOT) + "|" + report.detectedType
        )

    private fun addFindingReviewControls(
        parent: LinearLayout,
        key: String,
        type: FindingReviewType,
        discoveredAt: Long
    ) {
        val state = findingReviewStore.register(key, type, discoveredAt)
        val label = when (state.status) {
            FindingReviewStatus.NEW -> "Новый сигнал"
            FindingReviewStatus.REVIEWED -> "Просмотрено"
            FindingReviewStatus.IGNORED -> "Игнорируется · можно вернуть"
        }
        parent.addView(text("Статус: $label · обнаружено ${formatDate(state.firstSeenAt)}", 10f, UI_MUTED))
        parent.addView(space(6))
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        fun addAction(label: String, next: FindingReviewStatus) {
            val button = smallButton(label) { updateFindingReviewStatus(key, type, next) }
            row.addView(button, LinearLayout.LayoutParams(0, -2, 1f).apply {
                if (row.childCount > 0) leftMargin = dp(5)
            })
        }
        when (state.status) {
            FindingReviewStatus.NEW -> {
                addAction("Просмотрено", FindingReviewStatus.REVIEWED)
                addAction("Игнорировать", FindingReviewStatus.IGNORED)
            }
            FindingReviewStatus.REVIEWED -> {
                addAction("Сбросить отметку", FindingReviewStatus.NEW)
                addAction("Игнорировать", FindingReviewStatus.IGNORED)
            }
            FindingReviewStatus.IGNORED -> {
                addAction("Вернуть", FindingReviewStatus.NEW)
                addAction("Просмотрено", FindingReviewStatus.REVIEWED)
            }
        }
        parent.addView(row, fullWidth())
    }

    private fun updateFindingReviewStatus(
        key: String,
        type: FindingReviewType,
        status: FindingReviewStatus
    ) {
        try {
            findingReviewStore.setStatus(key, type, status, System.currentTimeMillis())
            showTab(currentTab)
        } catch (error: Exception) {
            AlertDialog.Builder(this)
                .setTitle("Не удалось сохранить отметку")
                .setMessage(error.message ?: "Локальный журнал недоступен.")
                .setPositiveButton("ОК", null)
                .show()
        }
    }

    private fun recheckInstalledFinding(finding: AppFinding) {
        if (isBusy) return
        setBusy(true)
        thread(name = "shield-recheck-app") {
            try {
                val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
                val info = packageManager.getPackageInfo(finding.packageName, flags)
                val app = packageManager.getApplicationInfo(finding.packageName, 0)
                val apk = app.sourceDir?.let { File(it) }
                val known = if (
                    apk != null &&
                    apk.isFile &&
                    apk.length() in 1L..MAX_INSTALLED_APK_HASH_BYTES &&
                    threatIntelStore.indicatorCount() > 0
                ) threatIntelStore.findIndicator(apk) else null
                val updated = evaluateInstalledApp(info, app, known)
                runOnUiThread {
                    appFindings = (
                        appFindings.filterNot { it.packageName == finding.packageName } +
                            listOfNotNull(updated)
                        ).sortedByDescending { it.score }
                    persistInstalledFindingsSnapshot(appFindings)
                    recordInstalledAppTrend(appFindings, System.currentTimeMillis())
                    scanHistoryStore.record(
                        source = "Отдельное приложение",
                        status = "Перепроверено",
                        checkedCount = 1,
                        findingCount = if (updated == null) 0 else 1,
                        reasons = updated?.reasons ?: emptyList()
                    )
                    setBusy(false)
                    showTab(currentTab)
                    AlertDialog.Builder(this)
                        .setTitle("Повторная проверка завершена")
                        .setMessage(
                            if (updated == null) "Прежние сигналы больше не выявлены текущими локальными правилами."
                            else "Сигналы обновлены по текущим данным приложения и локальному кэшу SHA-256. Это не является гарантией безопасности."
                        )
                        .setPositiveButton("ОК", null)
                        .show()
                }
            } catch (_: PackageManager.NameNotFoundException) {
                runOnUiThread {
                    appFindings = appFindings.filterNot { it.packageName == finding.packageName }
                    persistInstalledFindingsSnapshot(appFindings)
                    scanHistoryStore.record(
                        source = "Отдельное приложение",
                        status = "Не установлено",
                        checkedCount = 0,
                        findingCount = 0,
                        reasons = emptyList()
                    )
                    setBusy(false)
                    showTab(currentTab)
                    AlertDialog.Builder(this)
                        .setMessage("Приложение больше не установлено. Его сигнал убран из текущих результатов.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            } catch (error: Exception) {
                runOnUiThread {
                    setBusy(false)
                    showTab(currentTab)
                    AlertDialog.Builder(this)
                        .setTitle("Не удалось перепроверить приложение")
                        .setMessage(error.message ?: "Повторная локальная проверка завершилась ошибкой.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            }
        }
    }

    private fun recheckPendingFile() {
        if (isBusy) return
        val source = pendingSelectedFile
        val report = lastFileReport
        if (source == null || !source.isFile || report == null) {
            AlertDialog.Builder(this)
                .setMessage("Временная копия выбранного файла уже недоступна. Выбери файл заново.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        setBusy(true)
        thread(name = "shield-recheck-file-hash") {
            try {
                val currentHash = sha256(source)
                val known = threatIntelStore.findIndicator(currentHash)
                val reasons = report.reasons.filterNot {
                    it.startsWith("SHA-256 найден в локальной базе MalwareBazaar:")
                }.toMutableList()
                if (known != null) {
                    val family = known.signature.ifBlank { "семейство не указано" }
                    reasons.add("SHA-256 найден в локальной базе MalwareBazaar: $family")
                }
                val score = if (known != null) 100 else report.scoreWithoutHash
                val risk = when {
                    known != null || score >= 8 -> "Высокий индикатор"
                    score >= 4 -> "Повышенное внимание"
                    score >= 1 -> "Низкий индикатор"
                    else -> "Явных индикаторов не найдено"
                }
                runOnUiThread {
                    lastFileReport = report.copy(
                        sha256 = currentHash,
                        reasons = reasons,
                        score = score,
                        risk = risk,
                        knownHashMatch = known != null
                    )
                    lastFileScanTime = System.currentTimeMillis()
                    recordSelectedFileTrend(lastFileReport!!, lastFileScanTime)
                    scanHistoryStore.record(
                        source = "Хеш выбранного файла",
                        status = "Перепроверено",
                        checkedCount = 1,
                        findingCount = if (score > 0) 1 else 0,
                        reasons = reasons
                    )
                    setBusy(false)
                    showTab(currentTab)
                    AlertDialog.Builder(this)
                        .setTitle("Хеш перепроверен")
                        .setMessage("SHA-256 пересчитан и сверён с текущим локальным кэшем. Файл и его содержимое не отправлялись в сеть; эвристический разбор манифеста APK повторно не выполнялся.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            } catch (error: Exception) {
                runOnUiThread {
                    setBusy(false)
                    showTab(currentTab)
                    AlertDialog.Builder(this)
                        .setTitle("Не удалось перепроверить файл")
                        .setMessage(error.message ?: "Не удалось пересчитать SHA-256.")
                        .setPositiveButton("ОК", null)
                        .show()
                }
            }
        }
    }


    private fun buildThreatTrendPanel(page: LinearLayout) {
        sectionHeading(page, "Динамика угроз", "локальная история")
        page.addView(text(
            "Сравниваются только завершённые проверки одного типа. Первая запись служит исходной точкой; ограниченные и незавершённые проверки не трактуются как исчезновение сигналов.",
            10.5f, UI_MUTED
        ))
        val sources = listOf(
            ThreatTrendSource.INSTALLED_APPS,
            ThreatTrendSource.SHARED_STORAGE,
            ThreatTrendSource.SELECTED_FILE
        )
        var hasHistory = false
        sources.forEach { source ->
            val history = try { threatTrendStore.history(source).take(6).asReversed() } catch (_: Exception) { emptyList() }
            val latest = history.lastOrNull() ?: return@forEach
            hasHistory = true
            val box = card()
            val title = when (source) {
                ThreatTrendSource.INSTALLED_APPS -> "Установленные приложения"
                ThreatTrendSource.SHARED_STORAGE -> "Общая память"
                ThreatTrendSource.SELECTED_FILE -> "Выбранные файлы"
            }
            box.addView(text(title, 13f, UI_TEXT, true))
            box.addView(space(3))
            box.addView(text("Последняя проверка: ${formatDate(latest.timestamp)} · сигналов: ${latest.totalCount}", 10f, UI_MUTED))
            box.addView(space(6))
            if (latest.hasPrevious) {
                box.addView(text(
                    "Новые: ${latest.newCount} · исчезли: ${latest.resolvedCount} · без изменений: ${latest.unchangedCount}",
                    11f, UI_TEXT, true
                ))
            } else {
                box.addView(text(
                    "Исходная точка. Сравнение появится после следующей полной проверки этого типа.",
                    10.5f, UI_MUTED
                ))
            }
            box.addView(space(4))
            box.addView(text(
                "Высокий риск: ${latest.highCount} · средний: ${latest.mediumCount} · низкий: ${latest.lowCount}",
                10f, UI_MUTED
            ))
            if (history.size > 1) {
                box.addView(space(9))
                box.addView(text("ИСТОРИЯ · ПОСЛЕДНИЕ ${history.size} ПРОВЕРОК", 9f, UI_ACCENT, true))
                val maxCount = maxOf(1, history.maxOf { it.totalCount })
                history.forEach { snapshot ->
                    val row = LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                    }
                    val date = SimpleDateFormat("dd.MM HH:mm", Locale.getDefault())
                        .format(Date(snapshot.timestamp))
                    row.addView(text(date, 9f, UI_MUTED), LinearLayout.LayoutParams(dp(78), -2))
                    val bar = ProgressBar(
                        this,
                        null,
                        android.R.attr.progressBarStyleHorizontal
                    ).apply {
                        max = maxCount
                        progress = snapshot.totalCount.coerceAtMost(maxCount)
                        isIndeterminate = false
                    }
                    row.addView(bar, LinearLayout.LayoutParams(0, dp(12), 1f).apply {
                        leftMargin = dp(5)
                        rightMargin = dp(7)
                    })
                    row.addView(text(snapshot.totalCount.toString(), 9f, UI_TEXT, true))
                    box.addView(row, fullWidth())
                    box.addView(space(3))
                }
            }
            page.addView(box)
        }
        if (!hasHistory) {
            emptyState(
                page,
                "↗",
                "Истории динамики пока нет",
                "Запусти проверку приложений, общей памяти или выбери файл. Первое завершённое сканирование станет исходной точкой."
            )
        }
    }

    private fun recordInstalledAppTrend(findings: List<AppFinding>, timestamp: Long) {
        try {
            val trendFindings = findings.map { finding ->
                val categories = ThreatReasonExplainer.categories(finding.reasons)
                    .sorted()
                    .joinToString("|")
                ThreatTrendFinding(
                    id = ThreatTrendStore.fingerprint(
                        ThreatTrendSource.INSTALLED_APPS,
                        finding.packageName + "|" + categories
                    ),
                    severity = ThreatTrendStore.severityFor(finding.score)
                )
            }
            threatTrendStore.record(ThreatTrendSource.INSTALLED_APPS, timestamp, trendFindings)
        } catch (_: Exception) {
            // History must not interrupt the actual scan or result display.
        }
    }

    private fun recordSelectedFileTrend(report: FileReport, timestamp: Long) {
        try {
            val findings = if (report.score > 0) {
                listOf(
                    ThreatTrendFinding(
                        id = ThreatTrendStore.fingerprint(
                            ThreatTrendSource.SELECTED_FILE,
                            report.sha256.lowercase(Locale.ROOT) + "|" + report.detectedType
                        ),
                        severity = ThreatTrendStore.severityFor(
                            report.score,
                            report.knownHashMatch
                        )
                    )
                )
            } else {
                emptyList()
            }
            threatTrendStore.record(ThreatTrendSource.SELECTED_FILE, timestamp, findings)
        } catch (_: Exception) {
            // Do not let a trend-history failure interrupt the file report.
        }
    }

    private fun appFindingCard(finding: AppFinding): LinearLayout {
        val box = card()
        val positive = finding.score < 4
        box.addView(statusBadge(
            when {
                finding.score >= 8 -> "СИЛЬНЫЙ РИСК-СИГНАЛ"
                finding.score >= 4 -> "ПРОВЕРИТЬ"
                else -> "НИЗКИЙ СИГНАЛ"
            },
            positive
        ))
        box.addView(space(6))
        box.addView(text(finding.label, 14f, UI_TEXT, true))
        box.addView(text(finding.packageName, 10f, UI_MUTED))
        addFindingReviewControls(
            box,
            appFindingReviewKey(finding),
            FindingReviewType.APP,
            displayedInstalledScanTime.takeIf { it > 0L } ?: System.currentTimeMillis()
        )
        box.addView(space(4))
        box.addView(text("Это эвристический сигнал по разрешениям и компонентам, а не подтверждённое обнаружение вируса. Проверь издателя и источник приложения.", 10f, UI_MUTED))
        finding.reasons.take(3).forEach { reason ->
            box.addView(space(6))
            addFindingExplanation(box, reason)
        }
        box.addView(space(8))
        box.addView(smallButton("Перепроверить приложение") { recheckInstalledFinding(finding) }, fullWidth())
        box.addView(space(5))
        box.addView(smallButton("Настройки приложения") {
            try {
                startActivity(Intent(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + finding.packageName)
                ))
            } catch (_: Exception) {
                AlertDialog.Builder(this)
                    .setMessage("Не удалось открыть настройки.")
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
        val box = card()
        box.addView(text("МОНИТОРИНГ ПАПКИ", 10f, UI_ACCENT, true))
        box.addView(space(7))
        box.addView(text(
            when {
                selectedUri == null -> "Папка не выбрана"
                active -> "Мониторинг включён"
                else -> "Мониторинг выключен"
            }, 14f, UI_TEXT, true
        ))
        box.addView(space(8))
        box.addView(actionButton("Выбрать папку", false) { chooseMonitorFolder() }, fullWidth())
        box.addView(space(5))
        box.addView(actionButton(if (active) "Остановить" else "Включить мониторинг", active) {
            if (active) stopMonitoring() else startMonitoring()
        }, fullWidth())
        page.addView(box)
    }

    private fun buildDeviceSecurity(page: LinearLayout) {
        buildHeader(page, "Device Guard")
        page.addView(space(15))
        val keyguard = getSystemService(KEYGUARD_SERVICE) as KeyguardManager
        val secureLock = keyguard.isDeviceSecure
        deviceStatusCard(page, "Блокировка экрана", if (secureLock) "Защищена" else "Не настроена", secureLock)

        val adbEnabled = try {
            Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) { false }
        deviceStatusCard(page, "USB-отладка", if (adbEnabled) "Включена" else "Выключена", !adbEnabled)

        val developerOptions = try {
            Settings.Global.getInt(contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Exception) { false }
        deviceStatusCard(page, "Параметры разработчика", if (developerOptions) "Включены" else "Выключены", !developerOptions)

        val patch = Build.VERSION.SECURITY_PATCH ?: ""
        val patchAge = securityPatchAgeDays(patch)
        deviceStatusCard(page, "Патч безопасности",
            when {
                patch.isBlank() -> "Неизвестно"
                patchAge == null -> patch
                patchAge > 365 -> "$patch · устарел"
                else -> patch
            }, patchAge != null && patchAge <= 365)

        val rootPaths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/data/adb/magisk"
        )
        val foundRootPaths = rootPaths.filter { File(it).exists() }
        val testKeys = Build.TAGS?.contains("test-keys", ignoreCase = true) == true
        val rootHint = foundRootPaths.isNotEmpty() || testKeys
        deviceStatusCard(page, "Целостность системы",
            when {
                foundRootPaths.isNotEmpty() -> "Есть признаки изменений"
                testKeys -> "Обнаружены test-keys"
                else -> "Простые признаки Root не найдены"
            }, !rootHint)

        page.addView(space(10))
        page.addView(actionButton("Настройки безопасности", true) {
            openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        page.addView(space(6))
        page.addView(actionButton("Параметры разработчика", false) {
            openSystemSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
        }, fullWidth())
    }

    private fun deviceStatusCard(page: LinearLayout, title: String, detail: String, okay: Boolean) {
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text(title, 13f, UI_TEXT, true), LinearLayout.LayoutParams(0, -2, 1f))
        header.addView(statusBadge(if (okay) "НОРМА" else "ПРОВЕРИТЬ", okay))
        box.addView(header)
        box.addView(space(5))
        box.addView(text(detail, 10.5f, UI_MUTED))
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
        buildHeader(page, "Карантин")
        page.addView(space(15))
        val entries = quarantineEntries()
        val summary = card()
        summary.addView(text("ФАЙЛОВ В КАРАНТИНЕ", 10f, UI_MUTED, true))
        summary.addView(space(4))
        summary.addView(text(entries.size.toString(), 30f, UI_TEXT, true))
        page.addView(summary)
        if (entries.isEmpty()) {
            emptyState(page, "▣", "Карантин пуст", "Здесь появятся изолированные копии.")
        } else entries.forEach { entry -> page.addView(quarantineCard(entry)) }
        page.addView(space(6))
        page.addView(text("Хранятся копии. Исходные файлы не удаляются.", 10.5f, UI_MUTED))
    }

    private fun buildHistory(page: LinearLayout) {
        buildHeader(page, "История")
        page.addView(space(13))
        val scanEntries = scanHistoryStore.entries()
        val firstStructuredScan = scanEntries.minOfOrNull { it.time } ?: Long.MAX_VALUE
        val events = historyEntries().filter { entry ->
            !isScanHistoryEvent(entry) || entry.time < firstStructuredScan
        }
        val toolbar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        toolbar.addView(
            text("${scanEntries.size}/100 проверок · ${events.size}/50 событий", 11f, UI_MUTED),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        toolbar.addView(smallButton("Очистить") {
            AlertDialog.Builder(this)
                .setTitle("Очистить историю?")
                .setMessage("Удалить историю сканирований и журнал событий? Файлы и настройки приложения не затрагиваются.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Очистить") { _, _ ->
                    preferences.edit().remove(KEY_HISTORY).apply()
                    scanHistoryStore.clear()
                    showTab(TAB_HISTORY)
                }
                .show()
        })
        page.addView(toolbar)
        page.addView(space(12))

        sectionHeading(page, "История сканирований", "последние 100")
        if (scanEntries.isEmpty()) {
            emptyState(page, "◷", "Пока нет проверок", "Результаты ручного и фонового сканирования появятся здесь.")
        } else {
            scanEntries.forEach { page.addView(scanHistoryCard(it)) }
        }

        page.addView(space(8))
        sectionHeading(page, "Другие события", "до 50")
        if (events.isEmpty()) {
            page.addView(text("Других событий пока нет.", 10.5f, UI_MUTED))
        } else {
            events.forEach { page.addView(historyCard(it)) }
        }
    }

    private fun isScanHistoryEvent(entry: HistoryEntry): Boolean =
        entry.category in setOf("Приложения", "Файл", "Файлы", "Автоскан") ||
            (entry.category == "Ошибка" && entry.title.contains("провер", ignoreCase = true))

    private fun scanHistoryCard(entry: ScanHistoryEntry): LinearLayout {
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(
            text(entry.source.uppercase(Locale.getDefault()), 9f, UI_ACCENT, true),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        header.addView(statusBadge(
            entry.status.uppercase(Locale.getDefault()),
            entry.status == "Завершено" && entry.findingCount == 0
        ))
        box.addView(header)
        box.addView(space(5))
        box.addView(text(formatDate(entry.time), 10f, UI_MUTED))
        box.addView(space(6))
        box.addView(text(
            "Проверено: ${entry.checkedCount} · сигналов: ${entry.findingCount}",
            11.5f, UI_TEXT, true
        ))
        if (entry.categories.isNotEmpty()) {
            box.addView(space(4))
            box.addView(text("Категории: ${entry.categories.joinToString(" · ")}", 10f, UI_MUTED))
        } else if (entry.findingCount == 0 && entry.status == "Завершено") {
            box.addView(space(3))
            box.addView(text("Категорий предупреждений не зафиксировано.", 10f, UI_MUTED))
        }
        return box
    }

    private fun refreshStoredScanResults() {
        val lastScan = preferences.getLong(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN, 0L)
        if (lastScan <= displayedInstalledScanTime) return

        val restored = try {
            val stored = JSONArray(
                preferences.getString(ScheduledSecurityScanWorker.KEY_AUTO_FINDINGS_JSON, "[]")
            )
            buildList {
                for (index in 0 until stored.length()) {
                    val item = stored.optJSONObject(index) ?: continue
                    val reasonArray = item.optJSONArray("reasons")
                    val reasons = if (reasonArray != null) {
                        buildList {
                            for (reasonIndex in 0 until reasonArray.length()) {
                                reasonArray.optString(reasonIndex).takeIf { it.isNotBlank() }?.let { add(it) }
                            }
                        }
                    } else {
                        item.optString("reasons", "")
                            .split(";")
                            .map { it.trim() }
                            .filter { it.isNotBlank() }
                    }
                    add(AppFinding(
                        label = item.optString("label", item.optString("package", "Приложение")),
                        packageName = item.optString("package", ""),
                        reasons = reasons,
                        score = item.optInt("score", 0)
                    ))
                }
            }.sortedByDescending { it.score }
        } catch (_: Exception) {
            emptyList()
        }

        appFindings = restored
        checkedAppCount = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED, 0)
        recordInstalledAppTrend(restored, lastScan)
        displayedInstalledScanTime = lastScan
    }

    private fun persistInstalledFindingsSnapshot(findings: List<AppFinding>) {
        val findingsJson = JSONArray()
        findings.take(30).forEach { finding ->
            findingsJson.put(JSONObject().apply {
                put("label", finding.label)
                put("package", finding.packageName)
                put("score", finding.score)
                put("reasons", JSONArray(finding.reasons))
            })
        }
        preferences.edit()
            .putInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_FINDINGS, findings.size)
            .putString(
                ScheduledSecurityScanWorker.KEY_AUTO_LAST_SUMMARY,
                "Риск-сигналов в сохранённых результатах: ${findings.size}"
            )
            .putString(ScheduledSecurityScanWorker.KEY_AUTO_FINDINGS_JSON, findingsJson.toString())
            .apply()
    }

    private fun persistInstalledScanResults(findings: List<AppFinding>, checked: Int) {
        val scannedAt = System.currentTimeMillis()
        preferences.edit()
            .putLong(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN, scannedAt)
            .putInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED, checked)
            .apply()
        persistInstalledFindingsSnapshot(findings)
        recordInstalledAppTrend(findings, scannedAt)
        displayedInstalledScanTime = scannedAt
    }


    private fun buildFullScanButton(): Button = Button(this).apply {
        text = "СКАНИРОВАТЬ"
        isAllCaps = false
        textSize = 15f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(Color.rgb(5, 24, 26))
        minHeight = 0
        minimumHeight = 0
        minWidth = 0
        minimumWidth = 0
        setPadding(dp(10), dp(10), dp(10), dp(10))
        stateListAnimator = null
        elevation = dp(4).toFloat()
        background = GradientDrawable(
            GradientDrawable.Orientation.TL_BR,
            intArrayOf(0xFF69E1CE.toInt(), 0xFF28B9B0.toInt())
        ).apply {
            cornerRadius = dp(24).toFloat()
            setStroke(dp(2), 0xFF8CF2E6.toInt())
        }
        isEnabled = !fullScanRunning && !isBusy
        alpha = if (isEnabled) 1f else 0.55f
        setOnClickListener { startFullDeviceScan() }
    }

    private fun fullScanProgressCard(): LinearLayout {
        val panel = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text("ПОЛНОЕ СКАНИРОВАНИЕ", 10f, UI_ACCENT, true),
            LinearLayout.LayoutParams(0, -2, 1f))
        val percent = text("$fullScanPercent%", 19f, UI_TEXT, true).apply {
            setTextColor(UI_ACCENT)
        }
        fullScanPercentView = percent
        header.addView(percent)
        panel.addView(header)
        panel.addView(space(8))
        val progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            this.progress = fullScanPercent.coerceIn(0, 100)
            isIndeterminate = false
            progressTintList = android.content.res.ColorStateList.valueOf(UI_ACCENT)
            progressBackgroundTintList = android.content.res.ColorStateList.valueOf(UI_BORDER)
        }
        fullScanProgressBar = progress
        panel.addView(progress, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(9)
        ))
        panel.addView(space(7))
        val stage = text(fullScanStage, 11f, UI_TEXT, true)
        fullScanStageView = stage
        panel.addView(stage)
        val count = text(
            if (fullScanTotal > 0) "$fullScanProcessed из $fullScanTotal объектов обработано"
            else "Составляется список доступных объектов…",
            10f, UI_MUTED
        )
        fullScanCountView = count
        panel.addView(count)
        panel.addView(space(8))
        panel.addView(smallButton("Остановить сканирование") { cancelFullDeviceScan() }, fullWidth())
        return panel
    }

    private fun addFullScanResultCard(page: LinearLayout) {
        val scannedAt = preferences.getLong(FullDeviceScanWorker.KEY_LAST_SCAN_AT, 0L)
        if (scannedAt <= 0L) return

        val apps = preferences.getInt(FullDeviceScanWorker.KEY_APPS_CHECKED, 0)
        val files = preferences.getInt(FullDeviceScanWorker.KEY_FILES_CHECKED, 0)
        val findings = preferences.getInt(FullDeviceScanWorker.KEY_FINDINGS, 0)
        val hashMatches = preferences.getInt(FullDeviceScanWorker.KEY_HASH_MATCHES, 0)
        val skipped = preferences.getInt(FullDeviceScanWorker.KEY_SKIPPED, 0)
        val unreadable = preferences.getInt(FullDeviceScanWorker.KEY_UNREADABLE, 0)
        val protected = preferences.getInt(FullDeviceScanWorker.KEY_PROTECTED_AREAS, 0)
        val indicators = preferences.getInt(FullDeviceScanWorker.KEY_INDICATOR_COUNT, 0)
        val partial = preferences.getBoolean(FullDeviceScanWorker.KEY_PARTIAL, true)

        val result = card()
        result.addView(text("ИТОГ ПОСЛЕДНЕГО СКАНИРОВАНИЯ", 10f, UI_ACCENT, true))
        result.addView(space(7))
        val headline = when {
            hashMatches > 0 -> "СОВПАДЕНИЯ С ИЗВЕСТНЫМИ УГРОЗАМИ"
            findings > 0 -> "ЕСТЬ РИСК-СИГНАЛЫ"
            partial -> "ПРОВЕРКА ВЫПОЛНЕНА ЧАСТИЧНО"
            else -> "СИГНАЛОВ НЕ ОБНАРУЖЕНО"
        }
        result.addView(statusBadge(headline, hashMatches == 0 && findings == 0 && !partial))
        result.addView(space(7))
        result.addView(text(
            "Проверено приложений: $apps · файлов: $files",
            11f, UI_TEXT, true
        ))
        result.addView(text(
            "Риск-сигналов: $findings · совпадений SHA-256: $hashMatches",
            10.5f, UI_MUTED
        ))
        result.addView(text(
            "Недоступно: $unreadable · пропущено: $skipped · защищённых областей Android: $protected",
            10.5f, UI_MUTED
        ))
        result.addView(text("Завершено: ${formatDate(scannedAt)}", 10f, UI_MUTED))
        result.addView(space(5))
        result.addView(text(
            if (indicators > 0) "Локальная база содержит $indicators SHA-256 индикаторов. Обычные файлы сверялись по хешу; APK также анализировались по разрешениям и компонентам."
            else "Локальная база SHA-256 пуста. APK анализировались по разрешениям и компонентам, но сверка файлов с известными сигнатурами не выполнялась.",
            10f, UI_MUTED
        ))
        if (partial) {
            result.addView(space(5))
            result.addView(text(
                "Покрытие неполное: Android закрывает часть папок приложений; крупные, недоступные или не поместившиеся в лимит файлы не считаются проверенными.",
                10f, UI_WARNING
            ))
        }
        if (!hasAllFilesAccess()) {
            result.addView(space(7))
            result.addView(smallButton("Настроить доступ к файлам") {
                openAllFilesAccessSettings()
            }, fullWidth())
        }

        val stored = try {
            JSONArray(preferences.getString(FullDeviceScanWorker.KEY_FINDINGS_JSON, "[]"))
        } catch (_: Exception) {
            JSONArray()
        }
        if (stored.length() > 0) {
            result.addView(space(9))
            result.addView(text("Найденные элементы", 12f, UI_TEXT, true))
            for (index in 0 until minOf(stored.length(), 6)) {
                val item = stored.optJSONObject(index) ?: continue
                result.addView(space(6))
                result.addView(text(
                    "${item.optString("kind", "Файл")} · ${item.optString("label", "Объект")}",
                    11f, UI_TEXT, true
                ))
                result.addView(text(
                    item.optString("reasons", "Требуется ручная проверка"),
                    10f, UI_MUTED
                ))
            }
        }
        page.addView(result)
    }

    private fun startFullDeviceScan() {
        if (fullScanRunning || isBusy) return
        if (!hasAllFilesAccess()) {
            AlertDialog.Builder(this)
                .setTitle("Нужен доступ к общим файлам")
                .setMessage(
                    "Для проверки доступных документов, фото, архивов и APK Android просит отдельно разрешить Shield Protect управление всеми файлами. " +
                        "Без этого можно проверить установленные приложения, но отчёт будет частичным."
                )
                .setPositiveButton("Настроить доступ") { _, _ -> openAllFilesAccessSettings() }
                .setNegativeButton("Продолжить без файлов") { _, _ -> enqueueFullDeviceScan() }
                .show()
            return
        }
        enqueueFullDeviceScan()
    }

    private fun enqueueFullDeviceScan() {
        try {
            val request = OneTimeWorkRequestBuilder<FullDeviceScanWorker>().build()
            fullScanRunning = true
            fullScanPercent = 0
            fullScanProcessed = 0
            fullScanTotal = 0
            fullScanStage = "Ожидание запуска…"
            preferences.edit()
                .putString(KEY_FULL_SCAN_WORK_ID, request.id.toString())
                .apply()
            WorkManager.getInstance(applicationContext).enqueue(request)
            observeFullDeviceScan(request.id)
            showTab(currentTab)
        } catch (_: Exception) {
            fullScanRunning = false
            fullScanStage = "Не удалось запустить сканирование"
            showTab(currentTab)
        }
    }

    private fun attachToSavedFullScan() {
        val rawId = preferences.getString(KEY_FULL_SCAN_WORK_ID, null) ?: return
        val id = runCatching { UUID.fromString(rawId) }.getOrNull() ?: run {
            preferences.edit().remove(KEY_FULL_SCAN_WORK_ID).apply()
            return
        }
        observeFullDeviceScan(id)
    }

    private fun observeFullDeviceScan(id: UUID) {
        if (observedFullScanId == id && fullScanObserver != null) return
        clearFullScanObserver()
        observedFullScanId = id
        val liveData = WorkManager.getInstance(applicationContext).getWorkInfoByIdLiveData(id)
        val observer = Observer<WorkInfo> { info ->
            if (info == null) return@Observer
            val progress = info.progress
            fullScanPercent = progress.getInt(FullDeviceScanWorker.KEY_PROGRESS_PERCENT, fullScanPercent)
                .coerceIn(0, 100)
            fullScanProcessed = progress.getInt(FullDeviceScanWorker.KEY_PROGRESS_PROCESSED, fullScanProcessed)
            fullScanTotal = progress.getInt(FullDeviceScanWorker.KEY_PROGRESS_TOTAL, fullScanTotal)
            fullScanStage = progress.getString(FullDeviceScanWorker.KEY_PROGRESS_STAGE) ?: fullScanStage

            when (info.state) {
                WorkInfo.State.SUCCEEDED -> {
                    fullScanRunning = false
                    fullScanPercent = 100
                    fullScanStage = if (info.outputData.getBoolean(FullDeviceScanWorker.KEY_PARTIAL, true)) {
                        "Завершено частично"
                    } else {
                        "Проверка завершена"
                    }
                    preferences.edit().remove(KEY_FULL_SCAN_WORK_ID).apply()
                    clearFullScanObserver()
                    showTab(currentTab)
                }
                WorkInfo.State.FAILED -> {
                    fullScanRunning = false
                    fullScanStage = "Ошибка сканирования"
                    preferences.edit().remove(KEY_FULL_SCAN_WORK_ID).apply()
                    clearFullScanObserver()
                    showTab(currentTab)
                }
                WorkInfo.State.CANCELLED -> {
                    fullScanRunning = false
                    fullScanStage = "Сканирование остановлено"
                    preferences.edit().remove(KEY_FULL_SCAN_WORK_ID).apply()
                    clearFullScanObserver()
                    showTab(currentTab)
                }
                WorkInfo.State.ENQUEUED, WorkInfo.State.BLOCKED, WorkInfo.State.RUNNING -> {
                    fullScanRunning = true
                }
            }
            updateFullScanProgressViews()
        }
        fullScanLiveData = liveData
        fullScanObserver = observer
        liveData.observeForever(observer)
    }

    private fun updateFullScanProgressViews() {
        runOnUiThread {
            fullScanProgressBar?.progress = fullScanPercent.coerceIn(0, 100)
            fullScanPercentView?.text = "$fullScanPercent%"
            fullScanStageView?.text = fullScanStage
            fullScanCountView?.text = if (fullScanTotal > 0) {
                "$fullScanProcessed из $fullScanTotal объектов обработано"
            } else {
                "Составляется список доступных объектов…"
            }
        }
    }

    private fun cancelFullDeviceScan() {
        val id = observedFullScanId ?: preferences.getString(KEY_FULL_SCAN_WORK_ID, null)
            ?.let { runCatching { UUID.fromString(it) }.getOrNull() }
        if (id != null) WorkManager.getInstance(applicationContext).cancelWorkById(id)
    }

    private fun clearFullScanObserver() {
        val observer = fullScanObserver
        val liveData = fullScanLiveData
        if (observer != null && liveData != null) liveData.removeObserver(observer)
        fullScanObserver = null
        fullScanLiveData = null
        observedFullScanId = null
        fullScanProgressBar = null
        fullScanPercentView = null
        fullScanCountView = null
        fullScanStageView = null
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
                    val installedApk = app.sourceDir?.let { File(it) }
                    val knownThreat = if (
                        threatIntelStore.indicatorCount() > 0 &&
                        installedApk != null &&
                        installedApk.isFile &&
                        installedApk.length() in 1L..MAX_INSTALLED_APK_HASH_BYTES
                    ) threatIntelStore.findIndicator(installedApk) else null
                    evaluateInstalledApp(info, app, knownThreat)?.let { findings.add(it) }
                }
                findings.sortByDescending { it.score }
                runOnUiThread {
                    appFindings = findings
                    checkedAppCount = checked
                    persistInstalledScanResults(findings, checked)
                    scanHistoryStore.record(
                        source = "Установленные приложения",
                        status = "Завершено",
                        checkedCount = checked,
                        findingCount = findings.size,
                        reasons = findings.flatMap { it.reasons }
                    )
                    isBusy = false
                    saveHistory(
                        "Приложения",
                        "Проверка установленных приложений",
                        "Проверено: $checked · замечаний: ${findings.size}",
                        "Подробности доступны на экране результатов; имена приложений и причины не дублируются в журнале."
                    )
                    showTab(currentTab)
                }
            } catch (e: Exception) {
                runOnUiThread {
                    scanHistoryStore.record(
                        source = "Установленные приложения",
                        status = "Ошибка",
                        checkedCount = checked,
                        findingCount = 0,
                        reasons = emptyList()
                    )
                    isBusy = false
                    saveHistory("Ошибка", "Проверка приложений", "Не завершена", "Технические подробности показаны на экране и не сохраняются в журнале.")
                    showTab(currentTab)
                }
            }
        }
        showTab(currentTab)
    }

    private fun evaluateInstalledApp(
        info: PackageInfo,
        app: ApplicationInfo,
        knownThreat: ThreatIntelIndicator? = null
    ): AppFinding? {
        val finding = ThreatEngine.assessInstalledApp(
            packageManager,
            app,
            info,
            PermissionMlModel.get(this),
            knownThreat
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
        pinVerificationInProgress = false

        val outer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(22), dp(24), dp(22), dp(24))
            setBackgroundColor(UI_BACKGROUND)
        }
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(23), dp(25), dp(23), dp(24))
            background = rounded(UI_SURFACE, UI_ACCENT_STROKE, 25)
            elevation = dp(8).toFloat()
        }
        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = "Shield Protect"
        }
        panel.addView(logo, LinearLayout.LayoutParams(dp(62), dp(62)))
        panel.addView(space(15))
        panel.addView(text("SHIELD PROTECT", 10f, UI_ACCENT, true).apply {
            gravity = Gravity.CENTER
        })
        panel.addView(space(8))
        panel.addView(text("Приложение заблокировано", 21f, UI_TEXT, true).apply {
            gravity = Gravity.CENTER
        })
        panel.addView(space(6))
        panel.addView(text(
            "Введи PIN приложения, чтобы продолжить",
            12f, UI_MUTED
        ).apply { gravity = Gravity.CENTER })
        panel.addView(space(19))

        val pinInput = EditText(this).apply {
            hint = "Шестизначный PIN"
            textSize = 18f
            gravity = Gravity.CENTER
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            filters = arrayOf(InputFilter.LengthFilter(6))
            maxLines = 1
            setSingleLine(true)
            setTextColor(UI_TEXT)
            setHintTextColor(UI_MUTED)
            setPadding(dp(13), dp(13), dp(13), dp(13))
            background = rounded(UI_BACKGROUND, UI_BORDER, 15)
        }
        panel.addView(pinInput, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(54)
        ))
        panel.addView(space(7))

        val errorLabel = text("", 11f, UI_WARNING).apply {
            gravity = Gravity.CENTER
        }
        panel.addView(errorLabel)
        panel.addView(space(8))

        val unlockButton = actionButton("Открыть Shield Protect", true) {}
        unlockButton.setOnClickListener {
            if (pinVerificationInProgress) return@setOnClickListener
            val candidate = pinInput.text.toString().toCharArray()
            pinInput.text?.clear()
            if (candidate.size != 6) {
                candidate.fill('\u0000')
                errorLabel.text = "Введи шестизначный PIN"
                return@setOnClickListener
            }
            pinVerificationInProgress = true
            unlockButton.isEnabled = false
            unlockButton.text = "Проверка…"
            thread(name = "shield-main-app-pin") {
                val accepted = AppLaunchLockPin.verify(candidate)
                runOnUiThread {
                    if (isFinishing || isDestroyed || !appLocked) return@runOnUiThread
                    pinVerificationInProgress = false
                    if (accepted) {
                        appLocked = false
                        saveHistory(
                            "Защита приложения",
                            "Вход в Shield Protect",
                            "Разблокировано",
                            "Проверка PIN приложения пройдена."
                        )
                        showTab(currentTab)
                        maybePromptAppLaunchAccessibility()
                    } else {
                        errorLabel.text = "Неверный PIN. Попробуй ещё раз."
                        pinInput.requestFocus()
                        unlockButton.text = "Открыть Shield Protect"
                        unlockButton.isEnabled = true
                    }
                }
            }
        }
        panel.addView(unlockButton, fullWidth())
        panel.addView(space(12))
        panel.addView(text(
            "Защищённый экран · предпросмотр скрыт",
            10f, UI_MUTED
        ).apply { gravity = Gravity.CENTER })

        outer.addView(panel, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ))
        contentHost.addView(outer, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT
        ))
        window.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        pinInput.requestFocus()
        pinInput.post {
            val inputManager = getSystemService(INPUT_METHOD_SERVICE) as android.view.inputmethod.InputMethodManager
            inputManager.showSoftInput(pinInput, android.view.inputmethod.InputMethodManager.SHOW_IMPLICIT)
        }
        updateNavigation()
    }

    private fun maybePromptAppLaunchAccessibility() {
        val targets = preferences.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        ) ?: emptySet()
        if (targets.isEmpty() || isAppLaunchLockServiceEnabled() ||
            preferences.getBoolean(KEY_APP_LOCK_ACCESSIBILITY_PROMPT_SHOWN, false)
        ) return

        preferences.edit()
            .putBoolean(KEY_APP_LOCK_ACCESSIBILITY_PROMPT_SHOWN, true)
            .apply()
        window.decorView.post {
            if (isFinishing || isDestroyed || appLocked) return@post
            AlertDialog.Builder(this)
                .setTitle("Включить блокировку выбранных приложений?")
                .setMessage(
                    "Android требует вручную включить службу Shield Protect в системных настройках специальных возможностей. Без этого PIN будет защищать только само приложение Shield Protect; блокировка запуска и экранов удаления других приложений работать не будет."
                )
                .setPositiveButton("Открыть настройки Android") { _, _ ->
                    try {
                        startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    } catch (_: Exception) {
                        AlertDialog.Builder(this)
                            .setMessage("Не удалось открыть специальные возможности Android.")
                            .setPositiveButton("ОК", null)
                            .show()
                    }
                }
                .setNegativeButton("Позже", null)
                .show()
        }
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
        buildHeader(page, "Личное хранилище")
        page.addView(space(13))
        val ready = canAuthenticateUser()
        val summary = card()
        summary.addView(text("AES-256-GCM", 18f, UI_TEXT, true))
        summary.addView(space(3))
        summary.addView(text("Шифрование · Android Keystore", 11f, UI_MUTED))
        summary.addView(space(9))
        summary.addView(statusBadge(if (ready) "ЗАЩИТА ДОСТУПНА" else "НАСТРОЙ БЛОКИРОВКУ", ready))
        page.addView(summary)
        page.addView(actionButton("＋  Добавить файл", true) {
            if (ready) chooseVaultImport() else openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        page.addView(space(13))

        val entries = try {
            secureVault.listEntries()
        } catch (error: Exception) {
            page.addView(messageCard("Ошибка", error.message ?: "Хранилище недоступно."))
            emptyList()
        }
        sectionHeading(page, "Файлы", entries.size.toString())
        if (entries.isEmpty()) {
            emptyState(page, "▤", "Хранилище пусто", "Добавь файл для шифрования.")
        } else {
            entries.forEachIndexed { index, entry ->
                val item = card()
                item.addView(text("ФАЙЛ ${index + 1}", 9.5f, UI_ACCENT, true))
                item.addView(space(4))
                item.addView(text("${formatBytes(entry.encryptedBytes)} · ${formatDate(entry.modifiedAt)}", 11f, UI_TEXT))
                item.addView(space(8))
                val actions = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
                actions.addView(smallButton("Открыть") {
                    exportVaultEntry(entry.id)
                }, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(5) })
                actions.addView(smallButton("Удалить") {
                    authenticateUser(
                        "Удалить личный файл",
                        "Подтверди личность перед удалением",
                        onSuccess = {
                            AlertDialog.Builder(this)
                                .setTitle("Удалить файл?")
                                .setMessage("Удалится только зашифрованная копия.")
                                .setNegativeButton("Отмена", null)
                                .setPositiveButton("Удалить") { _, _ ->
                                    try {
                                        secureVault.delete(entry.id)
                                        saveHistory("Защищённое хранилище", "Удаление личного файла", "Удалено", "")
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
                            AlertDialog.Builder(this).setMessage(message).setPositiveButton("ОК", null).show()
                        }
                    )
                }, LinearLayout.LayoutParams(0, -2, 1f).apply { leftMargin = dp(5) })
                item.addView(actions)
                page.addView(item)
            }
        }
        page.addView(space(7))
        page.addView(text("Оригиналы не удаляются. Экспортированная копия уже не зашифрована.", 10.5f, UI_MUTED))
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



    private fun buildAppLaunchLockPanel(page: LinearLayout) {
        val selected = preferences.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()
        val appNames = appLaunchChoices()
            .filter { it.first in selected }
            .map { it.second }
        val enabled = isAppLaunchLockServiceEnabled()
        val systemPolicy = DevicePolicyUninstallProtection.sync(this)

        val panel = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(
            text("АВТОБЛОКИРОВКА ПРИЛОЖЕНИЙ", 10f, UI_ACCENT, true),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        header.addView(statusBadge(if (enabled) "ВКЛ" else "НУЖНО РАЗРЕШЕНИЕ", enabled))
        panel.addView(header)
        panel.addView(space(8))
        panel.addView(text(
            if (appNames.isEmpty()) "Подходящие приложения пока не найдены"
            else "Автоматически выбраны: " + appNames.joinToString(", "),
            11.5f, UI_TEXT, true
        ))
        panel.addView(space(8))
        panel.addView(text(
            "Список обновляется автоматически. На обычном устройстве PIN-экран Accessibility остаётся дополнительной защитой интерфейса. Только Device Owner может применять системный запрет удаления и запускать управляемое удаление из Shield Protect.",
            10.5f, UI_MUTED
        ))
        panel.addView(space(7))
        val policySummary = when {
            !systemPolicy.isManaged ->
                "Системный запрет удаления: НЕ АКТИВЕН. Android не зарегистрировал Shield Protect как Device Owner или Profile Owner."
            systemPolicy.failedCount > 0 ->
                "Режим управления активен, применено политик: " + systemPolicy.appliedCount +
                    ", ошибок: " + systemPolicy.failedCount + "."
            else ->
                "Системная блокировка активна (" +
                    (if (systemPolicy.isDeviceOwner) "Device Owner" else "Profile Owner") +
                    "). Android получил запреты для " + systemPolicy.appliedCount + " приложений."
        }
        panel.addView(text(policySummary, 11f, if (systemPolicy.isManaged && systemPolicy.failedCount == 0) UI_ACCENT else UI_MUTED, true))
        panel.addView(space(5))
        panel.addView(text(
            if (!systemPolicy.isManaged) {
                "Настоящая блокировка быстрого удаления требует штатного управления устройством. Обычная активация специальных возможностей или администратора этого права не даёт. Настройка Device Owner на уже используемом телефоне может потребовать сброса данных — не делай этого без согласия владельца устройства и резервной копии."
            } else if (systemPolicy.isProfileOwner) {
                "Profile Owner действует только внутри рабочего профиля, не на личной части телефона."
            } else {
                "Shield Protect управляет политикой удаления на уровне всего управляемого устройства."
            },
            10f, UI_MUTED
        ))
        panel.addView(space(10))
        panel.addView(actionButton("Открыть настройки Android", true) {
            try {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            } catch (_: Exception) {
                AlertDialog.Builder(this)
                    .setMessage("Не удалось открыть специальные возможности Android.")
                    .setPositiveButton("ОК", null)
                    .show()
            }
        }, fullWidth())
        page.addView(panel)

        val selfRemovalCard = card()
        selfRemovalCard.addView(text("УПРАВЛЕНИЕ SHIELD PROTECT", 10f, UI_ACCENT, true))
        selfRemovalCard.addView(space(7))
        selfRemovalCard.addView(text(
            "Удаление самого Shield Protect доступно только после повторной проверки собственного PIN. " +
                "Если приложение управляет устройством, Android может ограничить снятие этой роли.",
            10.5f, UI_MUTED
        ))
        selfRemovalCard.addView(space(9))
        selfRemovalCard.addView(actionButton("Удалить Shield Protect", false) {
            showSelfUninstallPinPrompt()
        }, fullWidth())
        page.addView(selfRemovalCard)

        val managedRemovalCard = card()
        managedRemovalCard.addView(text("УДАЛЕНИЕ ПРИЛОЖЕНИЙ ЧЕРЕЗ SHIELD PROTECT", 10f, UI_ACCENT, true))
        managedRemovalCard.addView(space(7))
        managedRemovalCard.addView(text(
            if (systemPolicy.isDeviceOwner) {
                "Выбранные пользовательские приложения можно удалять только из этого раздела после PIN Shield Protect. " +
                    "Запрос отправляется напрямую PackageInstaller. Если Android потребует отдельное действие, " +
                    "оно не скрывается — Shield Protect покажет результат."
            } else {
                "Удаление без обычного системного окна Android доступно только в режиме Device Owner. " +
                    "Обычная установка APK или включение Accessibility этого полномочия не дают."
            },
            10.5f, UI_MUTED
        ))
        managedRemovalCard.addView(space(9))
        managedRemovalCard.addView(actionButton(
            if (systemPolicy.isDeviceOwner) "Удалить выбранное приложение" else "Доступно в режиме Device Owner",
            false
        ) {
            showManagedUninstallPicker()
        }.apply {
            isEnabled = systemPolicy.isDeviceOwner && !isBusy
            alpha = if (systemPolicy.isDeviceOwner) 1f else 0.55f
        }, fullWidth())
        page.addView(managedRemovalCard)
    }

    private fun showSelfUninstallPinPrompt() {
        val pinInput = EditText(this).apply {
            hint = "Шестизначный PIN Shield Protect"
            textSize = 17f
            gravity = Gravity.CENTER
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            filters = arrayOf(InputFilter.LengthFilter(6))
            maxLines = 1
            setSingleLine(true)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = rounded(UI_BACKGROUND, UI_BORDER, 14)
        }
        val status = text("", 11f, UI_WARNING).apply { gravity = Gravity.CENTER }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(4), dp(18), dp(4))
            addView(text("Введи PIN именно Shield Protect. PIN телефона Android не используется.", 12f, UI_MUTED))
            addView(space(10))
            addView(pinInput, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52)
            ))
            addView(space(6))
            addView(status)
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Удалить Shield Protect")
            .setMessage("Сначала подтверди действие собственным PIN приложения.")
            .setView(content)
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Проверить PIN", null)
            .create()

        var verifying = false
        dialog.setOnShowListener {
            val button = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            button.setOnClickListener {
                if (verifying) return@setOnClickListener
                val candidate = pinInput.text.toString().toCharArray()
                pinInput.text?.clear()
                if (candidate.size != 6) {
                    candidate.fill('\u0000')
                    status.text = "Введи шестизначный PIN."
                    return@setOnClickListener
                }
                verifying = true
                button.isEnabled = false
                button.text = "Проверка…"
                thread(name = "shield-self-remove-pin") {
                    val accepted = try {
                        AppLaunchLockPin.verify(candidate)
                    } catch (_: Exception) {
                        candidate.fill('\u0000')
                        false
                    }
                    runOnUiThread {
                        if (isFinishing || isDestroyed || !dialog.isShowing) return@runOnUiThread
                        verifying = false
                        button.isEnabled = true
                        button.text = "Проверить PIN"
                        if (accepted) {
                            dialog.dismiss()
                            continueSelfUninstallAfterPin()
                        } else {
                            status.text = "Неверный PIN Shield Protect."
                            pinInput.requestFocus()
                        }
                    }
                }
            }
        }
        dialog.show()
    }

    private fun continueSelfUninstallAfterPin() {
        val manager = getSystemService(android.content.Context.DEVICE_POLICY_SERVICE)
            as? android.app.admin.DevicePolicyManager

        when {
            manager?.isDeviceOwnerApp(packageName) == true -> {
                AlertDialog.Builder(this)
                    .setTitle("Освободить устройство?")
                    .setMessage(
                        "Shield Protect зарегистрирован как Device Owner. Android помечает снятие " +
                            "этой роли из приложения как устаревший тестовый способ. Часть политик " +
                            "может сохраниться, операция может быть запрещена прошивкой. Это действие " +
                            "не выполняет сброс телефона и не гарантирует успешное удаление. " +
                            "Продолжай только на своём устройстве, с согласия его владельца и после резервного копирования."
                    )
                    .setNegativeButton("Отмена", null)
                    .setPositiveButton("Попробовать освободить") { _, _ ->
                        val result = DevicePolicyUninstallProtection.releaseDeviceOwnerForUninstall(this)
                        if (result.released) {
                            openAndroidSelfUninstaller()
                        } else {
                            AlertDialog.Builder(this)
                                .setTitle("Устройство не освобождено")
                                .setMessage(result.message)
                                .setPositiveButton("ОК", null)
                                .show()
                        }
                    }
                    .show()
            }
            manager?.isProfileOwnerApp(packageName) == true -> {
                AlertDialog.Builder(this)
                    .setTitle("Управляемый профиль")
                    .setMessage(
                        "Shield Protect зарегистрирован как Profile Owner. Приложение не будет " +
                            "самостоятельно удалять рабочий профиль: это может стереть все данные " +
                            "профиля, а не только Shield Protect. Обратись к владельцу профиля."
                    )
                    .setPositiveButton("ОК", null)
                    .show()
            }
            else -> openAndroidSelfUninstaller()
        }
    }

    private fun openAndroidSelfUninstaller() {
        preferences.edit()
            .putLong(
                AppLaunchLockPrefs.KEY_SELF_UNINSTALL_AUTHORIZED_UNTIL,
                System.currentTimeMillis() + 30_000L
            )
            .apply()
        externalPickerActive = true
        try {
            startActivity(Intent(
                Intent.ACTION_DELETE,
                Uri.fromParts("package", packageName, null)
            ))
        } catch (_: Exception) {
            externalPickerActive = false
            preferences.edit()
                .remove(AppLaunchLockPrefs.KEY_SELF_UNINSTALL_AUTHORIZED_UNTIL)
                .apply()
            AlertDialog.Builder(this)
                .setMessage("Android не смог открыть системное окно удаления Shield Protect.")
                .setPositiveButton("ОК", null)
                .show()
        }
    }

    private fun showManagedUninstallPicker() {
        val manager = getSystemService(android.content.Context.DEVICE_POLICY_SERVICE)
            as? android.app.admin.DevicePolicyManager
        if (manager?.isDeviceOwnerApp(packageName) != true) {
            AlertDialog.Builder(this)
                .setTitle("Нужно управление Device Owner")
                .setMessage(
                    "Без Device Owner Android не предоставляет Shield Protect право на системное удаление без стандартного диалога. " +
                        "Системное подтверждение не будет обходиться."
                )
                .setPositiveButton("ОК", null)
                .show()
            return
        }

        val selected = preferences.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()

        // Limit the removal picker to user-installed apps explicitly selected in Shield Protect.
        // Preinstalled/system packages (including Settings and Google Play) cannot be removed here.
        val removable = appLaunchChoices().mapNotNull { (target, label) ->
            if (target == packageName || target !in selected) return@mapNotNull null
            val info = try {
                packageManager.getApplicationInfo(target, 0)
            } catch (_: Exception) {
                return@mapNotNull null
            }
            val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
            if ((info.flags and systemFlags) != 0) null else target to label
        }

        if (removable.isEmpty()) {
            AlertDialog.Builder(this)
                .setTitle("Нет доступных приложений")
                .setMessage(
                    "В списке PIN нет устанавливаемых пользователем приложений для удаления. " +
                        "Предустановленные системные приложения, включая Настройки и Google Play, " +
                        "этой функцией не удаляются."
                )
                .setPositiveButton("ОК", null)
                .show()
            return
        }

        val labels = removable.map { (target, label) -> "$label · $target" }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Удалить приложение")
            .setMessage("Выбери приложение, которое нужно удалить через Shield Protect.")
            .setItems(labels) { _, which ->
                val chosen = removable[which]
                showManagedUninstallPinPrompt(chosen.first, chosen.second)
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showManagedUninstallPinPrompt(targetPackage: String, targetLabel: String) {
        val pinInput = EditText(this).apply {
            hint = "Шестизначный PIN Shield Protect"
            textSize = 17f
            gravity = Gravity.CENTER
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            filters = arrayOf(InputFilter.LengthFilter(6))
            maxLines = 1
            setSingleLine(true)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = rounded(UI_BACKGROUND, UI_BORDER, 14)
        }
        val status = text("", 11f, UI_WARNING).apply { gravity = Gravity.CENTER }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(4), dp(18), dp(4))
            addView(text(
                "Для удаления $targetLabel введи PIN Shield Protect. PIN телефона Android не используется.",
                12f, UI_MUTED
            ))
            addView(space(10))
            addView(pinInput, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52)
            ))
            addView(space(6))
            addView(status)
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Подтвердить удаление")
            .setView(content)
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Проверить PIN", null)
            .create()

        var verifying = false
        dialog.setOnShowListener {
            val button = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            button.setOnClickListener {
                if (verifying) return@setOnClickListener
                val candidate = pinInput.text.toString().toCharArray()
                pinInput.text?.clear()
                if (candidate.size != 6) {
                    candidate.fill('\u0000')
                    status.text = "Введи шестизначный PIN."
                    return@setOnClickListener
                }
                verifying = true
                button.isEnabled = false
                button.text = "Проверка…"
                thread(name = "shield-managed-uninstall-pin") {
                    val accepted = try {
                        AppLaunchLockPin.verify(candidate)
                    } catch (_: Exception) {
                        candidate.fill('\u0000')
                        false
                    }
                    runOnUiThread {
                        if (isFinishing || isDestroyed || !dialog.isShowing) return@runOnUiThread
                        verifying = false
                        button.isEnabled = true
                        button.text = "Проверить PIN"
                        if (accepted) {
                            dialog.dismiss()
                            confirmManagedUninstall(targetPackage, targetLabel)
                        } else {
                            status.text = "Неверный PIN Shield Protect."
                            pinInput.requestFocus()
                        }
                    }
                }
            }
        }
        dialog.show()
    }

    private fun confirmManagedUninstall(targetPackage: String, targetLabel: String) {
        AlertDialog.Builder(this)
            .setTitle("Удалить $targetLabel?")
            .setMessage(
                "Shield Protect отправит системный запрос на удаление этого приложения. " +
                    "Данные, хранящиеся внутри приложения, могут быть удалены. " +
                    "Остальные приложения останутся под прежней защитой."
            )
            .setNegativeButton("Не удалять", null)
            .setPositiveButton("Удалить") { _, _ ->
                requestManagedUninstall(targetPackage)
            }
            .show()
    }

    private fun requestManagedUninstall(targetPackage: String) {
        val manager = getSystemService(android.content.Context.DEVICE_POLICY_SERVICE)
            as? android.app.admin.DevicePolicyManager
        if (manager?.isDeviceOwnerApp(packageName) != true) {
            AlertDialog.Builder(this)
                .setMessage("Режим Device Owner больше не активен. Удаление не запущено.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }

        val selected = preferences.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()
        if (targetPackage !in selected || targetPackage == packageName) {
            AlertDialog.Builder(this)
                .setMessage("Это приложение больше не находится в списке защищённых приложений.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }

        val info = try {
            packageManager.getApplicationInfo(targetPackage, 0)
        } catch (_: Exception) {
            AlertDialog.Builder(this)
                .setMessage("Приложение уже не установлено.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }
        val systemFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
        if ((info.flags and systemFlags) != 0) {
            AlertDialog.Builder(this)
                .setMessage("Предустановленные системные приложения этой функцией не удаляются.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }

        try {
            // Keep uninstallBlocked=true. The Device Owner's direct PackageInstaller
            // request is distinct from a user uninstall attempt in Settings/Play Store.
            val admin = android.content.ComponentName(
                this,
                ShieldDeviceAdminReceiver::class.java
            )
            manager.setUninstallBlocked(admin, targetPackage, true)

            val callbackIntent = Intent(this, PackageRemovalStatusReceiver::class.java).apply {
                action = PackageRemovalStatusReceiver.ACTION_UNINSTALL_RESULT
                putExtra(PackageRemovalStatusReceiver.EXTRA_TARGET_PACKAGE, targetPackage)
            }
            val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or
                (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
            val callback = PendingIntent.getBroadcast(
                this,
                targetPackage.hashCode(),
                callbackIntent,
                pendingFlags
            )
            packageManager.packageInstaller.uninstall(targetPackage, callback.intentSender)
            android.widget.Toast.makeText(
                this,
                "Запрос на удаление отправлен Android. Остальные блокировки не изменены.",
                android.widget.Toast.LENGTH_LONG
            ).show()
        } catch (error: SecurityException) {
            AlertDialog.Builder(this)
                .setTitle("Нет системного разрешения")
                .setMessage(
                    "Android не разрешил удалить приложение через PackageInstaller: " +
                        (error.message ?: "недостаточно полномочий.")
                )
                .setPositiveButton("ОК", null)
                .show()
        } catch (error: Exception) {
            AlertDialog.Builder(this)
                .setTitle("Не удалось запустить удаление")
                .setMessage(error.message ?: error.javaClass.simpleName)
                .setPositiveButton("ОК", null)
                .show()
        }
    }

    private fun appLaunchChoices(): List<Pair<String, String>> {
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val choices = packageManager.queryIntentActivities(launcher, PackageManager.MATCH_ALL)
            .mapNotNull { resolved ->
                val info = resolved.activityInfo ?: return@mapNotNull null
                if (info.packageName == packageName) null
                else info.packageName to resolved.loadLabel(packageManager).toString()
            }.toMutableList()

        // Ensure these two exact apps are visible/selectable even on OEM launchers
        // that omit their launcher activities from the standard query.
        listOf("com.android.settings", "com.android.vending").forEach { protectedPackage ->
            if (choices.none { it.first == protectedPackage }) {
                try {
                    val info = packageManager.getApplicationInfo(protectedPackage, 0)
                    choices.add(
                        protectedPackage to packageManager.getApplicationLabel(info).toString()
                    )
                } catch (_: Exception) {
                    // The package is not installed on this device.
                }
            }
        }

        return choices
            .distinctBy { it.first }
            .sortedBy { it.second.lowercase(Locale.getDefault()) }
    }

    private fun isAppLaunchLockServiceEnabled(): Boolean {
        val component = android.content.ComponentName(
            this,
            AppLockAccessibilityService::class.java
        ).flattenToString()
        val enabledServices = Settings.Secure.getString(
            contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ).orEmpty()
        return enabledServices.split(':').any { it.equals(component, ignoreCase = true) }
    }

    private fun showAppLaunchLockPicker() {
        val apps = appLaunchChoices()
        if (apps.isEmpty()) {
            AlertDialog.Builder(this)
                .setMessage("Не удалось получить список приложений с ярлыками запуска.")
                .setPositiveButton("ОК", null)
                .show()
            return
        }

        val configured = preferences.getBoolean(AppLaunchLockPrefs.KEY_CONFIGURED, false)
        val stored = preferences.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toSet() ?: emptySet()
        val selected = if (configured) {
            stored.toMutableSet()
        } else {
            apps.filter { isDefaultAppLockTarget(it.first, it.second) }
                .map { it.first }
                .toMutableSet()
        }
        val checked = BooleanArray(apps.size) { index -> apps[index].first in selected }
        val changed = selected.toMutableSet()
        val labels = apps.map { it.second + " · " + it.first }.toTypedArray()

        AlertDialog.Builder(this)
            .setTitle("Приложения под PIN")
            .setMessage("Выбери приложения, при открытии которых нужен PIN-код.")
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                val packageName = apps[which].first
                if (isChecked) changed.add(packageName) else changed.remove(packageName)
            }
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Сохранить") { _, _ ->
                preferences.edit()
                    .putStringSet(AppLaunchLockPrefs.KEY_SELECTED_PACKAGES, changed.toSet())
                    .putBoolean(AppLaunchLockPrefs.KEY_CONFIGURED, true)
                    .apply()
                DevicePolicyUninstallProtection.sync(this)
                saveHistory(
                    "Защита приложений",
                    "Список приложений под PIN",
                    "Сохранено",
                    changed.size.toString() + " приложений"
                )
                showTab(currentTab)
            }
            .show()
    }

    private fun refreshDefaultAppLaunchTargets() {
        val selected = preferences.getStringSet(
            AppLaunchLockPrefs.KEY_SELECTED_PACKAGES,
            emptySet()
        )?.toMutableSet() ?: mutableSetOf()
        val defaults = appLaunchChoices()
            .filter { isDefaultAppLockTarget(it.first, it.second) }
            .map { it.first }
        selected.addAll(defaults)
        // Add the requested core apps by exact package ID only.
        // No other Google package is included by this rule.
        selected.addAll(
            listOf("com.android.settings", "com.android.vending")
                .filter { protectedPackage -> appLaunchChoices().any { it.first == protectedPackage } }
        )
        preferences.edit()
            .putStringSet(AppLaunchLockPrefs.KEY_SELECTED_PACKAGES, selected.toSet())
            .putBoolean(AppLaunchLockPrefs.KEY_CONFIGURED, true)
            .apply()
        DevicePolicyUninstallProtection.sync(this)
    }

    private fun isDefaultAppLockTarget(packageName: String, label: String): Boolean {
        // Exact package matches only: Settings and Google Play, not Google apps/services.
        if (packageName == "com.android.settings" || packageName == "com.android.vending") {
            return true
        }
        val value = (packageName + " " + label).lowercase(Locale.getDefault())
        val words = value.split(Regex("[^a-zа-я0-9]+"))
        return listOf(
            "sber", "сбер", "sberbank", "yandex", "яндекс",
            "google play", "play store", "tiktok", "тикток",
            "tele2", "теле2"
        ).any { value.contains(it) } || "t2" in words
    }

    private fun buildPrivacyConsole(page: LinearLayout) {
        buildHeader(page, "Консоль защиты")
        page.addView(space(13))
        buildAppLaunchLockPanel(page)
        page.addView(space(8))

        val appLockCard = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(
            text("БЛОКИРОВКА SHIELD PROTECT", 10f, UI_ACCENT, true),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        header.addView(statusBadge("PIN АКТИВЕН", true))
        appLockCard.addView(header)
        appLockCard.addView(space(7))
        appLockCard.addView(text(
            "Отдельный PIN приложения запрашивается автоматически при каждом новом входе.",
            11.5f, UI_TEXT
        ))
        appLockCard.addView(space(6))
        appLockCard.addView(text("Снимки экрана и предпросмотр заблокированы.", 10.5f, UI_MUTED))
        page.addView(appLockCard)

        page.addView(space(8))
        val alerts = card()
        alerts.addView(text("ОПОВЕЩЕНИЯ ПРИВАТНОСТИ", 10f, UI_ACCENT, true))
        alerts.addView(space(7))
        val alertSwitch = Switch(this).apply {
            text = "Предупреждать о метаданных фото"
            textSize = 12f
            setTextColor(UI_TEXT)
            isChecked = preferences.getBoolean(KEY_PRIVACY_ALERTS_ENABLED, true)
            setOnCheckedChangeListener { _, checked ->
                preferences.edit().putBoolean(KEY_PRIVACY_ALERTS_ENABLED, checked).apply()
            }
        }
        alerts.addView(alertSwitch)
        page.addView(alerts)

        page.addView(space(8))
        addQuickAction(page, "▤", "Личное хранилище", "Зашифрованные файлы") {
            showTab(TAB_VAULT)
        }
        addQuickAction(page, "◉", "Безопасные фото", "Очистка EXIF перед публикацией") {
            chooseSafePhoto()
        }
        page.addView(space(10))
        page.addView(smallButton("Настройки уведомлений") {
            if (!hasNotificationRuntimePermission()) requestNotificationAccess(REQUEST_APP_NOTIFICATIONS)
            else openNotificationSettings()
        }, fullWidth())

        page.addView(space(13))
        sectionHeading(page, "Последние события", "")
        val events = historyEntries().filter {
            it.category == "Приватность" ||
                it.category == "Защита приложения" ||
                it.category == "Защищённое хранилище"
        }.take(8)
        if (events.isEmpty()) {
            emptyState(page, "◷", "Нет событий", "Здесь появятся события защиты.")
        } else events.forEach { page.addView(historyCard(it)) }
        page.addView(space(5))
        page.addView(text("Локальные проверки фото и файлов. Не мониторит соцсети.", 10f, UI_MUTED))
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
                val knownIndicator = threatIntelStore.findIndicator(hash)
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

                    val scoreWithoutHash = score
                    val knownHashMatch = knownIndicator != null
                    if (knownHashMatch) {
                        val family = knownIndicator?.signature?.ifBlank { "семейство не указано" } ?: "семейство не указано"
                        reasons.add("SHA-256 найден в локальной базе MalwareBazaar: $family")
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
                        isApk = true,
                        scoreWithoutHash = scoreWithoutHash
                    )
                } else {
                    val extension = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
                    val executable = detectedType.contains("исполняемый", ignoreCase = true) ||
                        extension in setOf("exe", "dll", "so", "dex", "jar", "sh", "bat", "cmd", "ps1", "vbs", "js")
                    val scoreWithoutHash = if (executable) 1 else 0
                    val knownHashMatch = knownIndicator != null
                    val reasons = mutableListOf<String>()
                    if (executable) {
                        reasons.add("Файл имеет исполняемый или сценарный формат. Сам по себе этот формат не означает заражение.")
                    }
                    if (knownHashMatch) {
                        val family = knownIndicator?.signature?.ifBlank { "семейство не указано" } ?: "семейство не указано"
                        reasons.add("SHA-256 найден в локальной базе MalwareBazaar: $family")
                    }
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
                        isApk = false,
                        scoreWithoutHash = scoreWithoutHash
                    )
                }

                runOnUiThread {
                    pendingSelectedFile?.delete()
                    pendingSelectedFile = tempFile
                    pendingSelectedFileName = fileName
                    stagingForCleanup = null
                    lastFileReport = report
                    lastFileScanTime = System.currentTimeMillis()
                    recordSelectedFileTrend(report, lastFileScanTime)
                    scanHistoryStore.record(
                        source = "Выбранный файл",
                        status = "Завершено",
                        checkedCount = 1,
                        findingCount = if (report.score > 0) 1 else 0,
                        reasons = report.reasons
                    )
                    isBusy = false
                    saveHistory(
                        "Файл",
                        "Проверка выбранного файла",
                        "Тип: ${report.detectedType} · ${report.risk}",
                        "Имя и SHA-256 файла не дублируются в журнале событий."
                    )
                    showTab(TAB_SCANNER)
                }
            } catch (e: Exception) {
                stagingForCleanup?.delete()
                runOnUiThread {
                    scanHistoryStore.record(
                        source = "Выбранный файл",
                        status = "Ошибка",
                        checkedCount = 0,
                        findingCount = 0,
                        reasons = emptyList()
                    )
                    isBusy = false
                    saveHistory("Ошибка", "Проверка файла", "Не завершена", "Технические подробности показаны на экране и не сохраняются в журнале.")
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

    private fun addFindingExplanation(parent: LinearLayout, reason: String) {
        val explanation = ThreatReasonExplainer.explain(reason)
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(10), dp(8), dp(10), dp(8))
            background = rounded(UI_BUTTON, UI_BORDER, 12)
        }
        panel.addView(text(explanation.category, 10.5f, UI_WARNING, true))
        panel.addView(space(2))
        panel.addView(text(reason, 10f, UI_TEXT))
        panel.addView(space(3))
        panel.addView(text(explanation.context, 10f, UI_MUTED))
        parent.addView(panel, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(2) })
    }

    private fun selectedFileReportCard(report: FileReport, canQuarantine: Boolean): LinearLayout {
        val box = card()
        val tone = when {
            report.knownHashMatch || report.score >= 8 -> UI_WARNING
            report.score >= 4 -> 0xFFFFD18B.toInt()
            report.score >= 1 -> 0xFF8CCBFF.toInt()
            else -> UI_ACCENT
        }
        box.addView(statusBadge(report.risk.uppercase(Locale.getDefault()), report.score < 4 && !report.knownHashMatch))
        box.addView(space(7))
        box.addView(text(report.fileName, 15f, UI_TEXT, true))
        box.addView(space(4))
        box.addView(text("${report.detectedType} · ${formatBytes(report.sizeBytes)}", 11f, UI_MUTED))
        if (report.isApk) {
            box.addView(space(4))
            box.addView(text("${report.packageName} · ${report.version}", 10.5f, UI_MUTED))
        }
        if (report.score > 0) {
            addFindingReviewControls(
                box,
                fileFindingReviewKey(report),
                FindingReviewType.FILE,
                lastFileScanTime.takeIf { it > 0L } ?: System.currentTimeMillis()
            )
        }
        if (report.reasons.isNotEmpty()) {
            box.addView(space(9))
            box.addView(text("ЧТО НАЙДЕНО", 9f, tone, true))
            report.reasons.take(4).forEach { reason ->
                box.addView(space(6))
                addFindingExplanation(box, reason)
            }
        } else {
            box.addView(space(8))
            box.addView(text("Явных индикаторов в рамках проверки нет.", 10.5f, UI_MUTED))
        }
        box.addView(space(9))
        box.addView(text("SHA-256", 9f, UI_MUTED, true))
        box.addView(text(report.sha256, 9.5f, UI_TEXT))
        if (pendingSelectedFile?.isFile == true) {
            box.addView(space(8))
            box.addView(smallButton("Перепроверить SHA-256") { recheckPendingFile() }, fullWidth())
        }
        if (canQuarantine) {
            box.addView(space(10))
            box.addView(actionButton("В карантин", false) { quarantinePendingFile() }, fullWidth())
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
            saveHistory("Карантин", "Копия помещена в карантин", "Сохранено в закрытой папке приложения", "Имя файла и SHA-256 доступны только на экране карантина.")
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
        box.addView(text(entry.originalName, 14f, UI_TEXT, true))
        box.addView(space(4))
        box.addView(text("${entry.packageName} · ${formatDate(entry.createdAt)}", 10.5f, UI_MUTED))
        box.addView(space(5))
        box.addView(text("SHA-256  ${entry.sha256.take(20)}…", 9.5f, UI_MUTED))
        box.addView(space(8))
        box.addView(smallButton("Экспортировать копию") { exportQuarantinedFile(entry) }, fullWidth())
        box.addView(space(4))
        box.addView(smallButton("Удалить из карантина") {
            AlertDialog.Builder(this)
                .setTitle("Удалить копию?")
                .setMessage("Исходный файл не затрагивается.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Удалить") { _, _ ->
                    quarantineFile(entry).delete()
                    writeQuarantineEntries(quarantineEntries().filterNot { it.id == entry.id })
                    saveHistory("Карантин", "Копия удалена", "Удалено из карантина", "Имя файла и SHA-256 не дублируются в журнале событий.")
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
                    saveHistory("Карантин", "Экспорт копии", "Передана через системный диалог", "")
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
        box.addView(text(
            entry.category.uppercase(Locale.getDefault()) + " · " + formatDate(entry.time),
            9f, UI_ACCENT, true
        ))
        box.addView(space(5))
        box.addView(text(entry.title, 13f, UI_TEXT, true))
        box.addView(space(3))
        box.addView(text(entry.outcome, 11f, UI_TEXT))
        if (entry.details.isNotBlank()) {
            box.addView(space(4))
            box.addView(text(entry.details, 10f, UI_MUTED))
        }
        return box
    }

    private fun statCard(label: String, value: String, footer: String): Pair<LinearLayout, TextView> {
        val box = card()
        box.addView(text(label, 9f, UI_MUTED, true))
        box.addView(space(5))
        val number = text(value, 28f, UI_TEXT, true)
        box.addView(number)
        box.addView(space(2))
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
            textSize = 12.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (primary) Color.rgb(5, 24, 26) else UI_TEXT)
            minHeight = dp(48)
            minimumHeight = dp(48)
            stateListAnimator = null
            elevation = if (primary) dp(2).toFloat() else 0f
            background = rounded(
                if (primary) UI_ACCENT_DEEP else UI_BUTTON,
                if (primary) UI_ACCENT_STROKE else UI_BORDER,
                15
            )
            setPadding(dp(14), dp(7), dp(14), dp(7))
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
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(UI_ACCENT)
            minHeight = dp(42)
            minimumHeight = dp(42)
            stateListAnimator = null
            elevation = 0f
            background = rounded(UI_ACCENT_CONTAINER, UI_ACCENT_STROKE, 13)
            setPadding(dp(10), dp(5), dp(10), dp(5))
            setOnClickListener { onClick() }
        }
        if (params != null) button.layoutParams = params
        return button
    }

    private fun statusBadge(label: String, positive: Boolean): TextView =
        TextView(this).apply {
            text = label
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (positive) UI_ACCENT else UI_WARNING)
            setPadding(dp(9), dp(6), dp(9), dp(6))
            background = rounded(
                if (positive) UI_ACCENT_CONTAINER else UI_WARNING_CONTAINER,
                if (positive) UI_ACCENT_STROKE else UI_WARNING_STROKE,
                20
            )
        }

    private fun messageCard(title: String, body: String): LinearLayout {
        val box = card()
        box.addView(text(title, 10f, UI_ACCENT, true))
        box.addView(space(5))
        box.addView(text(body, 11.5f, UI_TEXT))
        return box
    }

    private fun card(): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            background = rounded(UI_SURFACE, UI_BORDER, 21)
            elevation = dp(2).toFloat()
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
            includeFontPadding = false
            if (bold) typeface = Typeface.create("sans-serif", Typeface.BOLD)
            else typeface = Typeface.create("sans-serif", Typeface.NORMAL)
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
        val isApk: Boolean,
        val scoreWithoutHash: Int = score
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

    private val UI_BACKGROUND = Color.rgb(9, 13, 21)
    private val UI_NAV = Color.rgb(16, 23, 34)
    private val UI_SURFACE = Color.rgb(20, 29, 43)
    private val UI_NAV_SELECTED = Color.rgb(24, 58, 59)
    private val UI_BUTTON = Color.rgb(27, 39, 55)
    private val UI_ACCENT_CONTAINER = Color.rgb(20, 58, 57)
    private val UI_ACCENT_DEEP = Color.rgb(111, 224, 194)
    private val UI_ACCENT_STROKE = Color.rgb(57, 135, 119)
    private val UI_BORDER = Color.rgb(39, 51, 68)
    private val UI_ACCENT = Color.rgb(118, 231, 201)
    private val UI_TEXT = Color.rgb(241, 245, 249)
    private val UI_MUTED = Color.rgb(153, 166, 184)
    private val UI_WARNING = Color.rgb(255, 188, 121)
    private val UI_WARNING_CONTAINER = Color.rgb(63, 43, 30)
    private val UI_WARNING_STROKE = Color.rgb(129, 82, 45)

    companion object {
        private const val APP_VERSION = "1.36"
        private const val TAB_HOME = "home"
        private const val TAB_SCANNER = "scanner"
        private const val TAB_INTELLIGENCE = "intelligence"
        private const val TAB_QUARANTINE = "quarantine"
        private const val TAB_CONSOLE = "privacy_console"
        private const val TAB_VAULT = "secure_vault"
        private const val TAB_HISTORY = "history"
        private const val TAB_DEVICE = "device"
        private const val TAB_ANTIDOX = "anti_dox_profile"
        private const val TAB_PRIVACY_CENTER = "privacy_center"
        private const val TAB_MORE = "more"
        private const val PREFS_NAME = "shield_local_data"
        private const val KEY_FULL_SCAN_WORK_ID = "full_device_scan_work_id"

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
        private const val KEY_APP_LOCK_ACCESSIBILITY_PROMPT_SHOWN = "app_lock_accessibility_prompt_shown"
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
        private const val MAX_INSTALLED_APK_HASH_BYTES = 64L * 1024L * 1024L
        private const val MAX_HISTORY = 50
    }
}
