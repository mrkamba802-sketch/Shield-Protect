package com.shieldprotect.app

import android.app.Activity
import android.Manifest
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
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
        checkedAppCount = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_CHECKED, 0)
        if (preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)) {
            ScanScheduler.enable(this)
        }
        window.statusBarColor = Color.rgb(5, 16, 31)
        window.navigationBarColor = Color.rgb(5, 16, 31)
        buildAppShell()
        maybePromptAllFilesAccess()
    }

    override fun onResume() {
        super.onResume()
        if (this::contentHost.isInitialized) {
            if (preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)) {
                ScanScheduler.enable(this)
            }
            showTab(currentTab)
        }
    }

    override fun onDestroy() {
        pendingSelectedFile?.delete()
        super.onDestroy()
    }

    private fun buildAppShell() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(0xFF07172B.toInt())
        }

        contentHost = FrameLayout(this)
        root.addView(contentHost, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
        ))

        val nav = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(6), dp(6), dp(6), dp(8))
            background = rounded(0xFF091D32.toInt(), 0xFF173650.toInt(), 0)
        }

        val buttons = linkedMapOf<String, Button>()
        listOf(
            TAB_HOME to "⌂\nГлавная",
            TAB_SCANNER to "⌕\nСканер",
            TAB_QUARANTINE to "▣\nКарантин",
            TAB_HISTORY to "◷\nИстория",
            TAB_DEVICE to "⚙\nУстройство"
        ).forEach { (tab, label) ->
            val button = Button(this).apply {
                text = label
                isAllCaps = false
                textSize = 9.5f
                minHeight = dp(54)
                minWidth = 0
                setPadding(dp(2), dp(3), dp(2), dp(3))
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
        showTab(TAB_HOME)
    }

    private fun showTab(tab: String) {
        currentTab = tab
        contentHost.removeAllViews()

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            clipToPadding = false
            setBackgroundColor(0xFF07172B.toInt())
        }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(17), dp(18), dp(17), dp(25))
        }
        scroll.addView(page)
        contentHost.addView(scroll)

        when (tab) {
            TAB_HOME -> buildHome(page)
            TAB_SCANNER -> buildScanner(page)
            TAB_QUARANTINE -> buildQuarantine(page)
            TAB_HISTORY -> buildHistory(page)
            TAB_DEVICE -> buildDeviceSecurity(page)
        }
        updateNavigation()
    }

    private fun updateNavigation() {
        navButtons.forEach { (tab, button) ->
            val selected = tab == currentTab
            button.setTextColor(if (selected) Color.WHITE else 0xFF8DA8C2.toInt())
            button.background = rounded(
                if (selected) 0xFF155184.toInt() else 0x00000000,
                if (selected) 0xFF3B9BD6.toInt() else 0x00000000,
                12
            )
            button.isEnabled = !isBusy
            button.alpha = if (isBusy && !selected) 0.65f else 1f
        }
    }

    private fun buildHeader(page: LinearLayout, subtitle: String) {
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val logo = ImageView(this).apply {
            setImageResource(R.mipmap.ic_launcher)
            scaleType = ImageView.ScaleType.CENTER_CROP
            contentDescription = "Значок Shield Protect"
        }
        header.addView(logo, LinearLayout.LayoutParams(dp(54), dp(54)))
        val titles = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), 0, 0, 0)
        }
        titles.addView(text("Shield Protect", 21f, Color.WHITE, true))
        titles.addView(text(subtitle, 12f, 0xFFA8BCD3.toInt()))
        header.addView(titles, LinearLayout.LayoutParams(0, -2, 1f))
        val version = TextView(this).apply {
            text = "1.5"
            textSize = 11f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(0xFF82DCC0.toInt())
            setPadding(dp(9), dp(6), dp(9), dp(6))
            background = rounded(0xFF12352F.toInt(), 0xFF1F6859.toInt(), 25)
        }
        header.addView(version)
        page.addView(header)
    }

    private fun buildHome(page: LinearLayout) {
        buildHeader(page, "Личный центр безопасности")
        page.addView(space(18))

        val hero = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(19), dp(18), dp(19))
            background = GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xFF0D3A68.toInt(), 0xFF102746.toInt(), 0xFF0D203A.toInt())
            ).apply {
                cornerRadius = dp(21).toFloat()
                setStroke(dp(1), 0xFF27669A.toInt())
            }
        }
        hero.addView(text("ВАШ ЛОКАЛЬНЫЙ ЩИТ", 10f, 0xFF8EE6C7.toInt(), true))
        hero.addView(space(9))
        hero.addView(text("Безопасность начинается с проверки", 20f, Color.WHITE, true))
        hero.addView(space(8))
        hero.addView(text(
            "Проверяй файлы перед открытием, отслеживай новые APK в выбранной папке и проверяй базовые настройки защиты телефона.",
            13f, 0xFFD0DFEF.toInt()
        ))
        hero.addView(space(13))
        hero.addView(text("🔒  Анализ выполняется на устройстве", 12f, 0xFFBDEBDD.toInt()))
        page.addView(hero)

        page.addView(space(16))
        val stats = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val checked = statCard("ПРИЛОЖЕНИЙ", if (checkedAppCount == 0) "—" else checkedAppCount.toString(), "Последняя проверка")
        val persistedFindings = preferences.getInt(ScheduledSecurityScanWorker.KEY_AUTO_LAST_FINDINGS, 0)
        val currentFindings = if (appFindings.isNotEmpty()) appFindings.size else persistedFindings
        val flagged = statCard("НА ПРОВЕРКУ", if (checkedAppCount == 0) "—" else currentFindings.toString(), "Не диагноз вируса")
        stats.addView(checked.first, LinearLayout.LayoutParams(0, -2, 1f).apply { rightMargin = dp(5) })
        stats.addView(flagged.first, LinearLayout.LayoutParams(0, -2, 1f).apply { leftMargin = dp(5) })
        page.addView(stats)

        page.addView(space(12))
        buildAutoScanPanel(page)
        page.addView(space(12))
        buildIntelligencePanel(page)
        page.addView(space(10))
        buildStorageAccessPanel(page)

        page.addView(space(18))
        page.addView(text("Быстрый доступ", 18f, Color.WHITE, true))
        page.addView(space(9))
        page.addView(actionButton("⌕   Проверить установленные приложения", true) {
            showTab(TAB_SCANNER)
            startInstalledScan()
        }, fullWidth())
        page.addView(space(8))
        page.addView(actionButton("▣   Проверить выбранный файл", false) {
            showTab(TAB_SCANNER)
            chooseFile()
        }, fullWidth())

        page.addView(space(14))
        page.addView(messageCard(
            "Последняя проверка",
            historyEntries().firstOrNull()?.let { "${it.title}\n${it.outcome}\n${it.details}" }
                ?: "Проверок пока нет. Результаты будут сохраняться здесь и в разделе «История»."
        ))

        page.addView(space(5))
        page.addView(messageCard(
            "Что умеет защита",
            "Проверка выбранных файлов и APK, мониторинг новых APK в выбранной папке, закрытый карантин, история и аудит настроек безопасности устройства."
        ))
        page.addView(space(5))
        page.addView(messageCard(
            "Честные ограничения",
            "Мониторинг папки не охватывает весь телефон. База подтверждённых вирусных хешей пока не подключена, эвристики не подтверждают заражение, а аудит настроек не блокирует эксплойты. Системную защиту Android/EMUI нужно оставить включённой."
        ))
    }

    private fun buildScanner(page: LinearLayout) {
        buildHeader(page, "Сканирование и анализ")
        page.addView(space(15))
        buildAutoScanPanel(page)
        page.addView(space(9))
        buildIntelligencePanel(page)
        page.addView(space(9))
        buildStorageAccessPanel(page)
        page.addView(space(14))

        page.addView(text("Проверка устройства", 18f, Color.WHITE, true))
        page.addView(space(7))
        page.addView(messageCard(
            "Установленные приложения",
            "Проверяются сочетания рискованных функций. Обычные разрешения камеры, микрофона, контактов или неизвестный магазин сами по себе не считаются угрозой."
        ))
        page.addView(actionButton(
            if (isBusy) "Проверка выполняется…" else "⌕   Проверить установленные приложения",
            true
        ) { startInstalledScan() }, fullWidth())

        page.addView(space(17))
        page.addView(text("Проверить выбранный файл", 18f, Color.WHITE, true))
        page.addView(space(7))
        page.addView(messageCard(
            "Выбрать и проверить файл",
            "Выбери APK, PDF, архив, изображение или другой файл через системный проводник. Shield Protect определит формат, размер и SHA-256. Для APK дополнительно проверит разрешения, службы и подпись. Файл не запускается и не устанавливается."
        ))
        page.addView(actionButton("▣   Выбрать и проверить файл", false) {
            chooseFile()
        }, fullWidth())

        page.addView(space(17))
        buildRealtimeSection(page)

        if (isBusy) {
            page.addView(space(12))
            page.addView(progressCard("Выполняется локальная проверка…"))
        }

        if (checkedAppCount > 0) {
            page.addView(space(16))
            page.addView(text("Результат проверки приложений", 17f, Color.WHITE, true))
            page.addView(space(7))
            page.addView(messageCard(
                "Проверено: $checkedAppCount · серьёзных индикаторов: ${appFindings.size}",
                "Проверка специально не отмечает Telegram, VK, TikTok и другие обычные приложения только за набор распространённых разрешений. Любой сигнал требует ручной проверки."
            ))
            appFindings.forEach { page.addView(appFindingCard(it)) }
            if (appFindings.isEmpty()) {
                page.addView(messageCard(
                    "Сильных индикаторов не найдено",
                    "Это не гарантия чистоты устройства: сканер не имеет полной базы сигнатур и не видит закрытые данные других приложений."
                ))
            }
        }

        lastFileReport?.let { report ->
            page.addView(space(16))
            page.addView(text("Последний анализ файла", 17f, Color.WHITE, true))
            page.addView(space(7))
            page.addView(selectedFileReportCard(report, pendingSelectedFile?.exists() == true))
        }
    }

    private fun buildAutoScanPanel(page: LinearLayout) {
        val enabled = preferences.getBoolean(KEY_AUTO_SCAN_ENABLED, false)
        val lastScan = preferences.getLong(ScheduledSecurityScanWorker.KEY_AUTO_LAST_SCAN, 0L)
        val summary = preferences.getString(
            ScheduledSecurityScanWorker.KEY_AUTO_LAST_SUMMARY,
            "Автоматические проверки ещё не запускались."
        ) ?: "Автоматические проверки ещё не запускались."
        val lastText = if (lastScan > 0L) {
            SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(lastScan))
        } else {
            "Пока нет данных"
        }

        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text("АВТОМАТИЧЕСКОЕ СКАНИРОВАНИЕ", 10f, 0xFF8EE6C7.toInt(), true),
            LinearLayout.LayoutParams(0, -2, 1f))
        val status = TextView(this).apply {
            text = if (enabled) "ВКЛЮЧЕНО" else "ВЫКЛЮЧЕНО"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (enabled) 0xFF8EE6C7.toInt() else 0xFFFFC078.toInt())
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
            if (enabled) "Приложения проверяются примерно каждые 6 часов; общие файлы — раз в сутки при выданном доступе. После установки приложения запускается дополнительная проверка."
            else "Включи плановые проверки установленных приложений. Проверка выполняется локально.",
            11.5f, 0xFFD0DFEF.toInt()
        ))
        box.addView(space(8))
        box.addView(text("Последний запуск: $lastText", 10.5f, 0xFF9FB5CB.toInt()))
        box.addView(text(summary, 11f, 0xFFB8C9DC.toInt()))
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
            saveHistory("Автоскан", "Ручной запуск фоновой проверки", "Запущена задача WorkManager", "Результат появится после выполнения Android-задачи.")
            AlertDialog.Builder(this)
                .setTitle("Проверка поставлена в очередь")
                .setMessage("Android запустит локальную проверку в ближайшее время. Фоновая задача может быть отложена системой.")
                .setPositiveButton("ОК") { _, _ -> showTab(currentTab) }
                .show()
        }, fullWidth())
        page.addView(box)
    }

    private fun hasAllFilesAccess(): Boolean {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.R || Environment.isExternalStorageManager()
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
        header.addView(
            text("ДОСТУП К ФАЙЛАМ", 10f, 0xFF8EE6C7.toInt(), true),
            LinearLayout.LayoutParams(0, -2, 1f)
        )
        val badge = TextView(this).apply {
            text = if (granted) "РАЗРЕШЁН" else "НЕ ВЫДАН"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (granted) 0xFF8EE6C7.toInt() else 0xFFFFC078.toInt())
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
                "Разрешён просмотр общей памяти. Shield Protect ищет APK в доступных пользовательских папках. Приватные каталоги других приложений Android не доступны."
            } else {
                "Для автоматического поиска APK в общей памяти можно разрешить доступ в системных настройках. Выбор отдельных файлов и папок работает и без этого доступа."
            },
            11.5f, 0xFFD0DFEF.toInt()
        ))
        box.addView(space(7))
        box.addView(text("Последняя проверка: $lastText", 10.5f, 0xFF9FB5CB.toInt()))
        box.addView(text(summary, 10.5f, 0xFFB8C9DC.toInt()))
        box.addView(space(9))
        box.addView(actionButton(
            if (granted) "Сканировать APK в общей памяти" else "Предоставить доступ к файлам",
            granted
        ) {
            if (hasAllFilesAccess()) {
                ScanScheduler.scanSharedStorageNow(this)
                saveHistory(
                    "Файлы",
                    "Сканирование общей памяти",
                    "Поставлено в очередь",
                    "Проверка APK в доступных общих папках. Android может отложить фоновую задачу."
                )
                AlertDialog.Builder(this)
                    .setTitle("Сканирование поставлено в очередь")
                    .setMessage("Shield Protect проверит доступные APK в общей памяти. На время проверки приложение не устанавливает и не запускает файлы.")
                    .setPositiveButton("ОК") { _, _ -> showTab(currentTab) }
                    .show()
            } else {
                openAllFilesAccessSettings()
            }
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
            "Локальный движок сравнивает сочетания функций приложения и показывает причины оценки. Обычные разрешения и неизвестный магазин не считаются угрозой сами по себе. Нейросетевая модель пока не подключена: мы не называем правила искусственным интеллектом и не выдаём неподтверждённые догадки за обнаруженный вирус.",
            11.5f, 0xFFB8C9DC.toInt()
        ))
        page.addView(box)
    }

    private fun setAutoScanEnabled(enabled: Boolean) {
        if (enabled) {
            ScanScheduler.enable(this)
            ScanScheduler.runNow(this)
            preferences.edit().putBoolean(KEY_AUTO_SCAN_ENABLED, true).apply()
            if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                requestPermissions(
                    arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                    REQUEST_AUTO_SCAN_NOTIFICATIONS
                )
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
        buildHeader(page, "Базовая защита устройства")
        page.addView(space(15))
        page.addView(messageCard(
            "Проверка настроек безопасности",
            "Shield Protect проверяет несколько доступных системных настроек и локальные признаки Root. Это аудит конфигурации, а не гарантия защиты от взлома или эксплойтов."
        ))

        val keyguard = getSystemService(KEYGUARD_SERVICE) as KeyguardManager
        val secureLock = keyguard.isDeviceSecure
        deviceStatusCard(
            page,
            "Блокировка экрана",
            if (secureLock) "Защищена PIN-кодом, паролем или биометрией" else "Не обнаружен защищённый способ блокировки",
            secureLock
        )

        val adbEnabled = try {
            Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) { false }
        deviceStatusCard(
            page,
            "Отладка USB",
            if (adbEnabled) "Включена. Отключи её, если не используешь разработку через USB." else "Отключена",
            !adbEnabled
        )

        val developerOptions = try {
            Settings.Global.getInt(contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Exception) { false }
        deviceStatusCard(
            page,
            "Параметры разработчика",
            if (developerOptions) "Включены. Проверь, нужны ли они сейчас." else "Отключены",
            !developerOptions
        )

        val patch = Build.VERSION.SECURITY_PATCH ?: ""
        val patchAge = securityPatchAgeDays(patch)
        val patchText = when {
            patch.isBlank() -> "Система не сообщила дату патча безопасности"
            patchAge == null -> "Последний патч: $patch"
            patchAge > 365 -> "Последний патч: $patch · дата старше года"
            else -> "Последний патч: $patch"
        }
        deviceStatusCard(
            page,
            "Обновление безопасности Android",
            patchText,
            patchAge != null && patchAge <= 365
        )

        val rootPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/app/Superuser.apk",
            "/data/adb/magisk"
        )
        val foundRootPaths = rootPaths.filter { File(it).exists() }
        val testKeys = Build.TAGS?.contains("test-keys", ignoreCase = true) == true
        val rootHint = foundRootPaths.isNotEmpty() || testKeys
        deviceStatusCard(
            page,
            "Признаки Root / изменённой системы",
            when {
                foundRootPaths.isNotEmpty() -> "Найдены системные пути, которые могут быть связаны с Root: ${foundRootPaths.joinToString()}"
                testKeys -> "Сборка помечена test-keys. Это может встречаться на тестовых или изменённых прошивках."
                else -> "Простые признаки Root не найдены. Это не доказывает, что устройство не рутировано."
            },
            !rootHint
        )

        page.addView(space(8))
        page.addView(text("Полезные настройки", 17f, Color.WHITE, true))
        page.addView(space(7))
        page.addView(actionButton("Открыть настройки безопасности", false) {
            openSystemSettings(Settings.ACTION_SECURITY_SETTINGS)
        }, fullWidth())
        page.addView(space(7))
        page.addView(actionButton("Открыть параметры разработчика", false) {
            openSystemSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
        }, fullWidth())

        page.addView(space(10))
        page.addView(messageCard(
            "Рекомендации",
            "Используй блокировку экрана, устанавливай обновления EMUI/Android, держи USB-отладку выключенной без необходимости и устанавливай приложения из источников, которым доверяешь. Не выдавай специальные возможности и права администратора неизвестным приложениям."
        ))
    }

    private fun deviceStatusCard(page: LinearLayout, title: String, detail: String, okay: Boolean) {
        val box = card()
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        header.addView(text(title, 13f, Color.WHITE, true), LinearLayout.LayoutParams(0, -2, 1f))
        val badge = TextView(this).apply {
            text = if (okay) "НОРМА" else "ПРОВЕРИТЬ"
            textSize = 9f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (okay) 0xFF8EE6C7.toInt() else 0xFFFFC078.toInt())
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
        box.addView(text(detail, 11.5f, 0xFFB8C9DC.toInt()))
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
        buildHeader(page, "Изолированные файлы")
        page.addView(space(15))
        page.addView(messageCard(
            "Как работает карантин",
            "Карантин хранит выбранные файлы в закрытой внутренней папке Shield Protect. Исходный файл не удаляется. Это локальное хранение копии, а не системная изоляция: карантин не отключает уже установленное приложение."
        ))
        val entries = quarantineEntries()
        page.addView(text("Файлов в карантине: ${entries.size}", 18f, Color.WHITE, true))
        page.addView(space(8))
        if (entries.isEmpty()) {
            page.addView(messageCard(
                "Карантин пуст",
                "После проверки любого файла можно выбрать «Поместить копию в карантин»."
            ))
        } else {
            entries.forEach { entry -> page.addView(quarantineCard(entry)) }
        }
    }

    private fun buildHistory(page: LinearLayout) {
        buildHeader(page, "Локальный журнал проверок")
        page.addView(space(15))
        val entries = historyEntries()
        val top = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        top.addView(text("Записей: ${entries.size}", 18f, Color.WHITE, true),
            LinearLayout.LayoutParams(0, -2, 1f))
        top.addView(smallButton("Очистить историю") {
            AlertDialog.Builder(this)
                .setTitle("Очистить историю?")
                .setMessage("Записи истории на этом устройстве будут удалены. Файлы в карантине не затрагиваются.")
                .setNegativeButton("Отмена", null)
                .setPositiveButton("Очистить") { _, _ ->
                    preferences.edit().remove(KEY_HISTORY).apply()
                    showTab(TAB_HISTORY)
                }
                .show()
        })
        page.addView(top)
        page.addView(space(10))
        if (entries.isEmpty()) {
            page.addView(messageCard("История пока пуста", "Результаты сканирования будут появляться здесь."))
        } else {
            entries.forEach { page.addView(historyCard(it)) }
        }
        page.addView(space(10))
        page.addView(messageCard(
            "Конфиденциальность",
            "История хранится локально в настройках Shield Protect. Она не отправляется в интернет. Удаление приложения Android удалит и эти данные."
        ))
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
        val finding = ThreatEngine.assessInstalledApp(packageManager, app, info) ?: return null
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
        startActivityForResult(intent, REQUEST_FILE)
    }

    private fun chooseMonitorFolder() {
        if (isBusy) return
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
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
                    .setPositiveButton("ОК", null)
                    .show()
            }
        }
    }

    @Deprecated("Uses the platform document picker for broad Android compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data?.data == null) return
        val uri = data.data!!
        when (requestCode) {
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
            9.5f, 0xFF82DCC0.toInt(), true))
        box.addView(space(5))
        box.addView(text(entry.title, 14f, Color.WHITE, true))
        box.addView(space(4))
        box.addView(text(entry.outcome, 12f, 0xFFD0DFEF.toInt()))
        if (entry.details.isNotBlank()) {
            box.addView(space(5))
            box.addView(text(entry.details, 10.5f, 0xFF9FB5CB.toInt()))
        }
        return box
    }

    private fun appFindingCard(finding: AppFinding): LinearLayout {
        val box = card()
        val badge = when {
            finding.score >= 8 -> "ВЫСОКИЙ ИНДИКАТОР"
            finding.score >= 4 -> "ПРОВЕРИТЬ"
            else -> "НИЗКИЙ ИНДИКАТОР"
        }
        val color = if (finding.score >= 8) 0xFFFF7777.toInt()
            else if (finding.score >= 4) 0xFFFFC078.toInt() else 0xFF8CCBFF.toInt()
        box.addView(text(badge, 10f, color, true))
        box.addView(space(5))
        box.addView(text(finding.label, 14f, Color.WHITE, true))
        box.addView(space(4))
        box.addView(text(finding.packageName, 10f, 0xFF8EAAC5.toInt()))
        box.addView(space(7))
        finding.reasons.forEach {
            box.addView(text("•  $it", 11.5f, 0xFFD2DFEC.toInt()))
        }
        box.addView(space(7))
        box.addView(smallButton("Открыть настройки приложения") {
            try {
                startActivity(Intent(
                    android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + finding.packageName)
                ))
            } catch (_: Exception) { }
        }, fullWidth())
        return box
    }

    private fun statCard(label: String, value: String, footer: String): Pair<LinearLayout, TextView> {
        val box = card()
        box.addView(text(label, 9.5f, 0xFF8FAAC6.toInt(), true))
        box.addView(space(5))
        val number = text(value, 24f, Color.WHITE, true)
        box.addView(number)
        box.addView(space(3))
        box.addView(text(footer, 10.5f, 0xFF9FB5CB.toInt()))
        return Pair(box, number)
    }

    private fun progressCard(label: String): LinearLayout {
        val box = card()
        box.addView(text(label, 12f, Color.WHITE, true))
        box.addView(space(7))
        box.addView(ProgressBar(this).apply { isIndeterminate = true })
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
            textSize = 13.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            minHeight = dp(53)
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                if (primary) intArrayOf(0xFF087FC4.toInt(), 0xFF075A9D.toInt())
                else intArrayOf(0xFF183B5D.toInt(), 0xFF102A46.toInt())
            ).apply {
                cornerRadius = dp(15).toFloat()
                setStroke(dp(1), if (primary) 0xFF35A7E6.toInt() else 0xFF315574.toInt())
            }
            setPadding(dp(12), dp(9), dp(12), dp(9))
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
            setTextColor(0xFFBBDCF4.toInt())
            minHeight = dp(39)
            background = rounded(0xFF142E49.toInt(), 0xFF315574.toInt(), 11)
            setOnClickListener { onClick() }
        }
        if (params != null) button.layoutParams = params
        return button
    }

    private fun messageCard(title: String, body: String): LinearLayout {
        val box = card()
        box.addView(text(title, 13.5f, Color.WHITE, true))
        box.addView(space(5))
        box.addView(text(body, 11.5f, 0xFFB8C9DC.toInt()))
        return box
    }

    private fun card(): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(14), dp(13), dp(14), dp(13))
            background = rounded(0xFF0D223A.toInt(), 0xFF1E3D5A.toInt(), 16)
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

    companion object {
        private const val TAB_HOME = "home"
        private const val TAB_SCANNER = "scanner"
        private const val TAB_QUARANTINE = "quarantine"
        private const val TAB_HISTORY = "history"
        private const val TAB_DEVICE = "device"
        private const val PREFS_NAME = "shield_local_data"
        private const val KEY_HISTORY = "history_json"
        private const val KEY_QUARANTINE = "quarantine_json"
        private const val KEY_MONITOR_URI = "monitor_tree_uri"
        private const val KEY_MONITOR_ACTIVE = "monitor_active"
        private const val KEY_AUTO_SCAN_ENABLED = "auto_scan_enabled"
        private const val KEY_FILE_ACCESS_PROMPT_SHOWN = "file_access_prompt_shown"
        private const val REQUEST_AUTO_SCAN_NOTIFICATIONS = 2045
        private const val REQUEST_FILE = 2041
        private const val REQUEST_EXPORT = 2042
        private const val REQUEST_FOLDER = 2043
        private const val REQUEST_NOTIFICATIONS = 2044
        private const val MAX_FILE_BYTES = 150L * 1024L * 1024L
        private const val MAX_HISTORY = 50
    }
}
